// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using System.Collections.Concurrent;
using System.IO;
using System.Management;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;

namespace optiSCAN.Services
{
    /// <summary>
    /// Surveillance des créations de processus (WMI) — complète la RTP fichier
    /// en analysant les exécutables et hôtes de scripts au lancement.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public sealed class ProcessStartMonitor : IDisposable
    {
        private static readonly Regex QuotedPathRegex = new(
            // Tout chemin absolu entre guillemets (lecteur ou UNC), quelle que soit l'extension :
            // le contenu est ensuite filtré (extension listée ou en-tête PE).
            @"[""']((?:[A-Za-z]:\\|\\\\)[^""']+)[""']",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private readonly ScanOrchestrator _orchestrator;
        private readonly QuarantineManager _quarantineManager;
        private readonly INotificationSink _notifications;
        private readonly ConcurrentDictionary<string, DateTime> _recentScans = new(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _scanSemaphore = new(2, 2);
        private readonly Func<bool> _isSuspended;

        // Start, Stop et Dispose notent seulement l'état voulu sous ce verrou, puis rendent la main :
        // un abonnement WMI peut prendre plusieurs minutes quand le service WMI est lent, et
        // l'interface appelle Start au démarrage. Aucun appel WMI n'a lieu sous le verrou.
        // Un seul fil d'arrière-plan (_worker) crée et libère l'abonnement jusqu'à l'état voulu :
        // il n'y a donc jamais deux abonnements, quel que soit l'ordre des appels.
        private readonly object _lifecycleLock = new();
        private Subscription? _subscription;
        private Task? _worker;
        private int _startRequest;
        private volatile bool _wanted;
        private volatile bool _disposed;

        /// <summary>Attente maximale de la libération WMI à la fermeture ; au-delà, le fil d'arrière-plan finit seul.</summary>
        internal static readonly TimeSpan DisposeWait = TimeSpan.FromSeconds(2);

        public event EventHandler<ThreatInfo>? ThreatDetected;

        private readonly IUserPreferencesAccessor _prefs;
        private readonly IExclusionSettingsAccessor _exclusions;
        private readonly ScanLogManager? _logger;
        private readonly IUiEventBus? _uiEvents;

        public ProcessStartMonitor(
            ScanOrchestrator orchestrator,
            QuarantineManager quarantineManager,
            INotificationSink notifications,
            Func<bool>? isSuspended = null,
            IUserPreferencesAccessor? preferences = null,
            IExclusionSettingsAccessor? exclusions = null,
            ScanLogManager? logger = null,
            IUiEventBus? uiEvents = null)
        {
            _logger = logger;
            _uiEvents = uiEvents;
            _prefs = preferences ?? new DefaultUserPreferencesAccessor();
            _exclusions = exclusions ?? new DefaultExclusionSettingsAccessor();
            _orchestrator = orchestrator;
            _quarantineManager = quarantineManager;
            _notifications = notifications;
            _isSuspended = isSuspended ?? (() => false);
        }

        /// <summary>
        /// Demande la surveillance et rend la main sans attendre WMI. Sans effet si elle est déjà
        /// demandée. Si WMI refuse l'abonnement, un prochain appel réessaie.
        /// </summary>
        public void Start()
        {
            lock (_lifecycleLock)
            {
                if (_wanted || _disposed)
                    return;
                _wanted = true;
                _startRequest++;
                EnsureWorkerUnderLock();
            }
        }

        internal const string TraceQuery = "SELECT * FROM Win32_ProcessStartTrace";

        internal const string PollingQuery =
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'";

        /// <summary>Vrai si l'abonnement sans interrogation (<see cref="TraceQuery"/>) est actif.</summary>
        internal bool UsesStartTrace
        {
            get
            {
                lock (_lifecycleLock)
                    return _wanted && _subscription is { } active
                        && string.Equals(active.Query, TraceQuery, StringComparison.Ordinal);
            }
        }

        /// <summary>
        /// Arrête la surveillance et rend la main sans attendre WMI. Les événements reçus ensuite
        /// sont ignorés ; un abonnement en cours de création est abandonné dès qu'il répond.
        /// </summary>
        public void Stop()
        {
            lock (_lifecycleLock)
            {
                if (!_wanted)
                    return;
                StopUnderLock();
            }
        }

        private void StopUnderLock()
        {
            _wanted = false;
            _recentScans.Clear();
            if (_subscription != null)
            {
                AppLogger.Info("ProcessStartMonitor", "Surveillance des processus désactivée");
                EnsureWorkerUnderLock();
            }
        }

        /// <summary>Vrai si un abonnement WMI est actif et toujours voulu.</summary>
        internal bool IsRunning
        {
            get { lock (_lifecycleLock) return _wanted && _subscription != null; }
        }

        /// <summary>Travail WMI en cours, ou tâche terminée si l'état voulu est atteint.</summary>
        internal Task PendingWork
        {
            get { lock (_lifecycleLock) return _worker ?? Task.CompletedTask; }
        }

        private void EnsureWorkerUnderLock()
        {
            // LongRunning : un fil dédié, pour ne pas occuper le pool pendant plusieurs minutes.
            _worker ??= Task.Factory.StartNew(
                ReconcileSubscription,
                CancellationToken.None,
                TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach,
                TaskScheduler.Default);
        }

        /// <summary>Crée ou libère l'abonnement jusqu'à ce qu'il corresponde à l'état voulu.</summary>
        private void ReconcileSubscription()
        {
            while (true)
            {
                Subscription? toRelease = null;
                int request;
                lock (_lifecycleLock)
                {
                    if (_wanted == (_subscription != null))
                    {
                        _worker = null;
                        return;
                    }

                    request = _startRequest;
                    if (!_wanted)
                    {
                        toRelease = _subscription;
                        _subscription = null;
                    }
                }

                if (toRelease != null)
                {
                    Release(toRelease);
                    continue;
                }

                var created = Subscribe();
                lock (_lifecycleLock)
                {
                    // Un arrêt demandé entre-temps est traité au tour suivant, qui libère l'abonnement.
                    _subscription = created;
                    if (created != null && _wanted)
                        AppLogger.Info("ProcessStartMonitor", "Surveillance des processus activée (" + created.Description + ")");
                    // Échec : on n'insiste pas, sauf si Stop puis Start ont été appelés pendant l'essai.
                    else if (created == null && request == _startRequest)
                        _wanted = false;
                }
            }
        }

        private Subscription? Subscribe()
        {
            // Win32_ProcessStartTrace : événement émis par le noyau à chaque création, sans
            // interrogation, donc aussi pour un processus qui ne vit qu'une fraction de seconde
            // (audit V3). Réservé aux administrateurs : disponible dans l'hôte SYSTEM et une
            // interface élevée. Sinon, repli sur __InstanceCreationEvent, qui interroge la liste
            // des processus chaque seconde et ne voit pas les processus plus courts.
            var subscription = TrySubscribe(TraceQuery, "événements de démarrage du noyau");
            if (subscription != null || !_wanted)
                return subscription;
            return TrySubscribe(PollingQuery, "interrogation WMI chaque seconde ; processus courts non vus");
        }

        private Subscription? TrySubscribe(string wql, string description)
        {
            try
            {
                return new Subscription(wql, description, OpenSubscription(wql));
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("ProcessStartMonitor", "Abonnement refusé (" + description + ")", ex);
                return null;
            }
        }

        private IDisposable OpenSubscription(string wql)
        {
#if OPTISCAN_TEST_HOOKS
            if (SubscribeForTests is { } open)
                return open(wql);
#endif
            return new WmiWatch(wql, SurProcessDemarre);
        }

#if OPTISCAN_TEST_HOOKS
        /// <summary>Tests seulement : remplace l'abonnement WMI (requête reçue, abonnement à libérer rendu).</summary>
        internal Func<string, IDisposable>? SubscribeForTests { get; set; }
#endif

        private static void Release(Subscription subscription)
        {
            try { subscription.Watch.Dispose(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ProcessStartMonitor", "Arrêt de l'abonnement WMI", ex); }
        }

        private sealed record Subscription(string Query, string Description, IDisposable Watch);

        /// <summary>Abonnement WMI démarré à la construction, arrêté et libéré par <see cref="Dispose"/>.</summary>
        private sealed class WmiWatch : IDisposable
        {
            private readonly ManagementEventWatcher _watcher;
            private readonly EventArrivedEventHandler _handler;

            public WmiWatch(string wql, EventArrivedEventHandler handler)
            {
                _handler = handler;
                _watcher = new ManagementEventWatcher(new WqlEventQuery(wql));
                _watcher.EventArrived += handler;
                try
                {
                    _watcher.Start();
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    _watcher.EventArrived -= handler;
                    _watcher.Dispose();
                    throw;
                }
            }

            public void Dispose()
            {
                _watcher.EventArrived -= _handler;
                try { _watcher.Stop(); }
                finally { _watcher.Dispose(); }
            }
        }

        private void SurProcessDemarre(object sender, EventArrivedEventArgs e)
        {
            // Arrêt demandé : l'abonnement peut encore livrer des événements avant d'être libéré.
            if (!_wanted || _isSuspended())
                return;

            try
            {
                var ev = e.NewEvent;
                if (ev == null)
                    return;

                string? processName;
                int pid;
                string? commandLine;
                string? image;
                if (string.Equals(ev.ClassPath?.ClassName, "Win32_ProcessStartTrace", StringComparison.OrdinalIgnoreCase))
                {
                    // L'événement du noyau ne porte ni l'image complète ni la ligne de commande.
                    processName = ev["ProcessName"]?.ToString();
                    pid = Convert.ToInt32(ev["ProcessID"], System.Globalization.CultureInfo.InvariantCulture);
                    (image, commandLine) = TryGetProcessDetails(pid);
                    // Processus déjà terminé (ou protégé) : son image n'est plus lisible. Il est vu,
                    // mais pas analysé ; la trace rend cette lacune visible.
                    if (image == null && RiskyFileExtensions.IsScriptHostProcess(processName ?? string.Empty))
                        AppLogger.Debug("ProcessStartMonitor", $"Hôte {processName} ({pid}) terminé avant lecture de sa ligne de commande : non analysé");
                }
                else
                {
                    if (ev["TargetInstance"] is not ManagementBaseObject target)
                        return;
                    processName = target["Name"]?.ToString();
                    pid = Convert.ToInt32(target["ProcessId"], System.Globalization.CultureInfo.InvariantCulture);
                    commandLine = target["CommandLine"]?.ToString();
                    image = target["ExecutablePath"]?.ToString();
                }

                if (string.IsNullOrWhiteSpace(processName))
                    return;

                var paths = ResolvePathsToScan(processName, image, commandLine);
                foreach (var path in paths)
                    Track(HandlePathAsync(path, pid));
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("ProcessStartMonitor", "SurProcessDemarre", ex);
            }
        }

        private static IEnumerable<string> ResolvePathsToScan(string processName, string? image, string? commandLine)
        {
            var results = new List<string>();

            // L'image d'un processus lancé est un exécutable, quelle que soit son extension
            // (un PE renommé en .dat se lance par CreateProcess) : extension listée ou en-tête PE.
            // Le filtre lexical refuse les chemins réseau avant accès. L'existence et l'en-tête
            // sont vérifiés ensuite sur le flux ouvert sous le jeton du processus, jamais SYSTEM.
            if (!string.IsNullOrWhiteSpace(image) && IsLocalCandidatePath(image))
                results.Add(image);

            if (RiskyFileExtensions.IsScriptHostProcess(processName) && !string.IsNullOrWhiteSpace(commandLine))
            {
                foreach (var candidate in ExtractCommandLineCandidates(commandLine))
                {
                    if (IsLocalCandidatePath(candidate))
                        results.Add(candidate);
                }
            }

            return results.Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxCandidatesPerProcess);
        }

        /// <summary>
        /// Chemins candidats dans la ligne de commande d'un hôte de scripts : chemins entre
        /// guillemets (avec espaces) et jetons séparés par des espaces. Sans accès disque.
        /// </summary>
        internal static IReadOnlyList<string> ExtractCommandLineCandidates(string commandLine)
        {
            var candidates = new List<string>();
            foreach (Match match in QuotedPathRegex.Matches(commandLine))
                candidates.Add(match.Groups[1].Value);
            foreach (var token in commandLine.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                var trimmed = token.Trim('"', '\'');
                if (trimmed.Length > 0)
                    candidates.Add(trimmed);
            }
            // rundll32 x.dat,Entry : le fichier est avant la virgule.
            foreach (var candidate in candidates.ToList())
            {
                var comma = candidate.IndexOf(',');
                if (comma > 0)
                    candidates.Add(candidate[..comma].Trim('"', '\''));
            }
            return candidates.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        /// <summary>
        /// Chemin absolu sur un lecteur local (<c>C:\…</c>) : jamais UNC (<c>\\hôte\…</c>,
        /// <c>\\hôte@80\…</c> en WebDAV), chemin de périphérique (<c>\\?\</c>, <c>\\.\</c>) ni lecteur
        /// réseau. Décidé sans accès disque ni réseau.
        /// </summary>
        internal static bool IsLocalCandidatePath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Length < 3)
                return false;
            if (!char.IsAsciiLetter(path[0]) || path[1] != ':' || (path[2] != '\\' && path[2] != '/'))
                return false;
            // Pas de second chemin glissé plus loin (« C:\x\..\\hôte » n'existe pas, mais « : » ou
            // un préfixe de périphérique au milieu signale un jeton mal découpé).
            if (path.IndexOf(':', 2) >= 0 || path.Contains(@"\\", StringComparison.Ordinal)
                || path.Contains("//", StringComparison.Ordinal))
                return false;
            if (!OperatingSystem.IsWindows())
                return true;
            try
            {
                var type = new DriveInfo(path[..3]).DriveType;
                return type is DriveType.Fixed or DriveType.Removable or DriveType.CDRom or DriveType.Ram;
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        /// <summary>Image et ligne de commande d'un processus encore vivant (une seule requête WMI).</summary>
        private static (string? Image, string? CommandLine) TryGetProcessDetails(int processId)
        {
            try
            {
                using var searcher = new ManagementObjectSearcher(
                    $"SELECT ExecutablePath, CommandLine FROM Win32_Process WHERE ProcessId = {processId}");
                foreach (ManagementObject obj in searcher.Get())
                {
                    using (obj)
                        return (obj["ExecutablePath"]?.ToString(), obj["CommandLine"]?.ToString());
                }
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                /* accès refusé ou processus terminé */
            }

            return (null, null);
        }

        private static readonly TimeSpan DedupWindow = TimeSpan.FromSeconds(45);
        private const long MaxProcessImageScanBytes = 256L * 1024 * 1024;
        private const int MaxCandidatesPerProcess = 32;

        /// <summary>Au-delà, les entrées expirées sont purgées (le service tourne des semaines).</summary>
        internal const int RecentScansPruneThreshold = 512;

        /// <summary>
        /// Plafond absolu : même si toutes les entrées sont récentes (rafale de lancements), le
        /// dictionnaire ne dépasse pas cette taille. Les plus anciennes sont alors retirées ;
        /// au pire, un fichier évincé est réanalysé à son prochain lancement.
        /// </summary>
        internal const int MaxRecentScans = 2048;

        /// <summary>Retire les entrées expirées, puis les plus anciennes au-delà de <see cref="MaxRecentScans"/>.</summary>
        internal void PruneRecentScans(DateTime nowUtc)
        {
            if (_recentScans.Count < RecentScansPruneThreshold)
                return;
            foreach (var kvp in _recentScans)
            {
                if (nowUtc - kvp.Value >= DedupWindow)
                    _recentScans.TryRemove(kvp.Key, out _);
            }

            if (_recentScans.Count <= MaxRecentScans)
                return;
            // Rafale : on redescend à la moitié du plafond en gardant les plus récentes.
            var excess = _recentScans.Count - MaxRecentScans / 2;
            foreach (var kvp in _recentScans.ToArray().OrderBy(k => k.Value).Take(excess))
                _recentScans.TryRemove(kvp.Key, out _);
        }

        internal int RecentScansCount => _recentScans.Count;

        internal void RecordRecentScanForTest(string path, DateTime whenUtc) => _recentScans[path] = whenUtc;

        // Tâches lancées par les événements WMI, attendues par Dispose avant de libérer le
        // sémaphore : sinon une tâche en cours appelait Release() sur un objet libéré.
        private readonly ConcurrentDictionary<Task, byte> _inflight = new();
        private readonly CancellationTokenSource _lifetime = new();

        private void Track(Task task)
        {
            _inflight.TryAdd(task, 0);
            _ = task.ContinueWith(t => _inflight.TryRemove(t, out _), TaskScheduler.Default);
        }

        internal int InflightCount => _inflight.Count;

        // internal : les tests déclenchent le traitement d'un lancement sans passer par WMI.
        internal async Task HandlePathAsync(string filePath, int processId)
        {
            if (_disposed)
                return;
            var lifetime = _lifetime.Token;
            var now = DateTime.UtcNow;
            if (_recentScans.TryGetValue(filePath, out var last) && (now - last) < DedupWindow)
                return;
            _recentScans[filePath] = now;
            PruneRecentScans(now);

            try
            {
                await Task.Delay(400, lifetime).ConfigureAwait(false);
                if (_exclusions.Current.IsFileExcluded(filePath))
                    return;
                await _scanSemaphore.WaitAsync(lifetime).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
            {
                return; // arrêt en cours : rien n'a été réservé
            }

            try
            {
                ScanResult result;
                string? analyzedSha256 = null;
                using (var source = NamedPipeClientAccess.OpenForProcess(processId, filePath))
                {
                    if (source == null)
                        return;
                    if (source.Length > MaxProcessImageScanBytes)
                    {
                        AppLogger.Info("ProcessStartMonitor", "Fichier trop volumineux pour le scan depuis le processus : " + PathRedaction.RedactPath(filePath));
                        return;
                    }

                    // Extension ou en-tête PE : le flux est ouvert sous le jeton du processus
                    // déclencheur, jamais sous SYSTEM, avant toute lecture de contenu.
                    if (!RiskyFileExtensions.IsRiskyOrExecutable(filePath, source))
                        return;
                    source.Position = 0;

                    using var staged = ScanStaging.Stage(source, Path.GetFileName(filePath));
                    analyzedSha256 = staged.Sha256;
                    result = await _orchestrator.ScanFileAsync(staged.Path).ConfigureAwait(false);
                    result.TargetPath = filePath;
                    foreach (var threat in result.Threats)
                    {
                        threat.FilePath = filePath;
                        if (source.CanSeek)
                            threat.FileSize = source.Length;
                    }
                }

                DetectionHistoryRecorder.Record(_logger, _uiEvents, result, filePath);
                foreach (var threat in result.Threats)
                {
                    _notifications.ShowThreatDetected(threat);
                    if (_exclusions.Current.AutoQuarantineEnabled)
                    {
                        if (!_quarantineManager.IsAvailable)
                            AppLogger.Warn("ProcessStartMonitor", "Quarantaine indisponible, fichier laissé en place : " + threat.FileName);
                        else if (_quarantineManager.Quarantine(threat, result.SessionId, analyzedSha256))
                            _notifications.ShowQuarantined(threat);
                    }

                    ThreatDetected?.Invoke(this, threat);
                }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("ProcessStartMonitor", $"Scan {PathRedaction.RedactPath(filePath)}", ex);
            }
            finally
            {
                _scanSemaphore.Release();
            }
        }

        public void Dispose()
        {
            lock (_lifecycleLock)
            {
                if (_disposed)
                    return;
                _disposed = true;
                StopUnderLock();
            }

            // WMI peut mettre des minutes à répondre : la fermeture ne l'attend pas au-delà de
            // DisposeWait. Le fil d'arrière-plan libère l'abonnement dès que WMI répond.
            if (!PendingWork.Wait(DisposeWait))
                AppLogger.Warn("ProcessStartMonitor", "Arrêt : WMI n'a pas encore répondu, abonnement libéré en arrière-plan");

            // Hors du verrou : les tâches en attente abandonnent, celles qui scannent vont jusqu'au
            // bout et libèrent leur place ; le sémaphore n'est libéré qu'une fois toutes terminées.
            _lifetime.Cancel();
            var pending = _inflight.Keys.ToArray();
            var drained = pending.Length == 0;
            if (!drained)
            {
                try { drained = Task.WaitAll(pending, TimeSpan.FromSeconds(10)); }
                catch (AggregateException) { drained = pending.All(t => t.IsCompleted); }
            }

            // _lifetime n'est pas libéré : une tâche lancée pendant l'arrêt peut encore lire son jeton.
            if (drained)
                _scanSemaphore.Dispose();
            else
            {
                AppLogger.Warn("ProcessStartMonitor", "Arrêt : un scan est encore en cours, sémaphore laissé en place");
            }
        }
    }
}
