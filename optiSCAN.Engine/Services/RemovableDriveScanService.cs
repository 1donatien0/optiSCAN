// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Management;
using System.Runtime.Versioning;
using optiSCAN.Localization;
using optiSCAN.Models;

namespace optiSCAN.Services
{
    /// <summary>
    /// Détecte le branchement de lecteurs amovibles (USB, carte SD…) et lance un scan
    /// en arrière-plan via <see cref="ScanOrchestrator"/>.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public sealed class RemovableDriveScanService : IDisposable
    {
        private const int MountSettleDelayMs = 2000;
        private const int PollIntervalMs = 4000;
        private static readonly TimeSpan QuickScanTimeout = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan DetailedScanTimeout = TimeSpan.FromMinutes(45);
        private static readonly TimeSpan RiskyFileEnumTimeout = TimeSpan.FromSeconds(90);
        private const int WmiDeviceArrival = 2;
        private const int WmiDeviceRemoval = 3;

        private readonly ScanOrchestrator _orchestrator;
        private readonly QuarantineManager _quarantine;
        private readonly INotificationSink _notifications;
        private readonly ScanLogManager _logger;
        private readonly IUiEventBus _uiEvents;
        private readonly IUserPreferencesAccessor _prefs;
        private readonly IExclusionSettingsAccessor _exclusions;
        private readonly HashSet<string> _knownRoots = new(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _scanLock = new(1, 1);
        private readonly object _lifecycleLock = new();

        // Démarrage en cours ou actif ; remplacé à chaque Start, donc un démarrage resté bloqué dans
        // WMI après un arrêt voit qu'il n'est plus le courant et abandonne.
        private Session? _session;
        private Task _release = Task.CompletedTask;
        private int _checkingDrives;
        private int _removals;
        private bool _disposed;

        public event EventHandler<ThreatInfo>? ThreatDetected;

        /// <summary>Émis au début et à la fin d'une analyse USB (thread pool — marshaler vers l'UI).</summary>
        public event EventHandler<RemovableDriveScanStatusEventArgs>? ScanStatusChanged;

        public RemovableDriveScanService(
            ScanOrchestrator orchestrator,
            QuarantineManager quarantine,
            INotificationSink notifications,
            ScanLogManager logger,
            IUiEventBus uiEvents,
            IUserPreferencesAccessor? preferences = null,
            IExclusionSettingsAccessor? exclusions = null)
        {
            _orchestrator = orchestrator;
            _quarantine = quarantine;
            _notifications = notifications;
            _logger = logger;
            _uiEvents = uiEvents;
            _prefs = preferences ?? new DefaultUserPreferencesAccessor();
            _exclusions = exclusions ?? new DefaultExclusionSettingsAccessor();
        }

        /// <summary>
        /// Demande la surveillance et rend la main sans attendre WMI, qui peut mettre plusieurs
        /// minutes à répondre : l'interface appelle Start au démarrage.
        /// </summary>
        public void Start()
        {
            lock (_lifecycleLock)
            {
                if (_session != null || _disposed) return;
                var session = new Session();
                _session = session;
                session.Startup = Task.Factory.StartNew(
                    () => BeginWatching(session),
                    CancellationToken.None,
                    TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach,
                    TaskScheduler.Default);
            }
        }

        private void BeginWatching(Session session)
        {
            var alreadyPresent = FindRootsPresentAtStartup();
            lock (_lifecycleLock)
            {
                if (_session != session) return;
                lock (_knownRoots)
                {
                    foreach (var root in alreadyPresent)
                        _knownRoots.Add(root);
                }

                // Le polling d'abord : il suffit à voir une clé, même si l'abonnement WMI tarde.
                session.PollTimer = new System.Threading.Timer(
                    _ => PollForNewDrives(),
                    null,
                    PollIntervalMs,
                    PollIntervalMs);
                AppLogger.Info("RemovableDriveScan", "Surveillance des lecteurs amovibles démarrée.");
            }

            var watch = TryOpenVolumeWatch();
            lock (_lifecycleLock)
            {
                if (_session == session)
                {
                    session.VolumeWatch = watch;
                    return;
                }
            }

            // Arrêt demandé pendant l'abonnement.
            ReleaseWatch(watch);
        }

        /// <summary>
        /// Lecteurs amovibles branchés avant le démarrage : connus, donc pas analysés. La liste des
        /// lettres est prise avant les requêtes WMI : une clé branchée pendant ces requêtes n'est
        /// pas confondue avec un lecteur déjà présent, et le polling l'analyse.
        /// </summary>
        private List<string> FindRootsPresentAtStartup()
        {
            try
            {
                var present = new HashSet<string>(MountedRoots(), StringComparer.OrdinalIgnoreCase);
                return ReadyRoots().Where(present.Contains).ToList();
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("RemovableDriveScan", "Lecteurs présents au démarrage", ex);
                return [];
            }
        }

        public void Stop()
        {
            lock (_lifecycleLock)
            {
                if (_session is not { } session) return;
                _session = null;
                session.PollTimer?.Dispose();
                if (session.VolumeWatch is { } watch)
                    _release = Task.Run(() => ReleaseWatch(watch));
            }
        }

        /// <summary>Démarrage en cours ou libération WMI en cours ; terminée sinon.</summary>
        internal Task PendingWork
        {
            get
            {
                lock (_lifecycleLock)
                    return Task.WhenAll(_session?.Startup ?? Task.CompletedTask, _release);
            }
        }

        private static void ReleaseWatch(IDisposable? watch)
        {
            try { watch?.Dispose(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("RemovableDriveScan", "Arrêt de l'abonnement WMI", ex); }
        }

        private sealed class Session
        {
            public Task Startup { get; set; } = Task.CompletedTask;
            public System.Threading.Timer? PollTimer { get; set; }
            public IDisposable? VolumeWatch { get; set; }
        }

#if OPTISCAN_TEST_HOOKS
        /// <summary>Tests seulement : remplace la liste des lettres montées (sans WMI).</summary>
        internal Func<IReadOnlyList<string>>? MountedRootsForTests { get; set; }

        /// <summary>Tests seulement : remplace la recherche des lecteurs amovibles (avec WMI).</summary>
        internal Func<IReadOnlyList<string>>? ReadyRootsForTests { get; set; }

        /// <summary>Tests seulement : remplace l'abonnement WMI aux volumes.</summary>
        internal Func<IDisposable>? OpenVolumeWatchForTests { get; set; }
#endif

        private IReadOnlyList<string> MountedRoots()
        {
#if OPTISCAN_TEST_HOOKS
            if (MountedRootsForTests is { } mounted)
                return mounted();
#endif
            return RemovableDriveDiscovery.GetMountedRoots();
        }

        private IReadOnlyList<string> ReadyRoots()
        {
#if OPTISCAN_TEST_HOOKS
            if (ReadyRootsForTests is { } ready)
                return ready();
#endif
            return RemovableDriveDiscovery.GetReadyRemovableRoots();
        }

        public void Dispose()
        {
            if (_disposed) return;
            Stop();
            _scanLock.Dispose();
            _disposed = true;
        }

        private IDisposable? TryOpenVolumeWatch()
        {
            try
            {
#if OPTISCAN_TEST_HOOKS
                if (OpenVolumeWatchForTests is { } open)
                    return open();
#endif
                return new VolumeWatch(OnVolumeChange);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("RemovableDriveScan", "WMI Win32_VolumeChangeEvent indisponible — repli sur polling.", ex);
                return null;
            }
        }

        /// <summary>Abonnement WMI démarré à la construction, arrêté et libéré par <see cref="Dispose"/>.</summary>
        private sealed class VolumeWatch : IDisposable
        {
            private readonly ManagementEventWatcher _watcher;

            public VolumeWatch(Action<EventArrivedEventArgs> onChange)
            {
                _watcher = new ManagementEventWatcher(new WqlEventQuery(
                    "SELECT * FROM Win32_VolumeChangeEvent WHERE EventType = 2 OR EventType = 3"));
                _watcher.EventArrived += (_, e) => onChange(e);
                try
                {
                    _watcher.Start();
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    _watcher.Dispose();
                    throw;
                }
            }

            public void Dispose()
            {
                try { _watcher.Stop(); }
                finally { _watcher.Dispose(); }
            }
        }

        private void OnVolumeChange(EventArrivedEventArgs e)
        {
            try
            {
                var props = e.NewEvent?.Properties;
                if (props == null) return;

                var eventType = Convert.ToInt32(props["EventType"]?.Value ?? 0);
                var driveName = props["DriveName"]?.Value as string;

                if (eventType == WmiDeviceRemoval && !string.IsNullOrWhiteSpace(driveName))
                {
                    var root = RemovableDriveDiscovery.NormalizeRootFromDriveName(driveName);
                    if (root != null)
                        ForgetRoot(root);
                    return;
                }

                if (eventType == WmiDeviceArrival)
                    _ = ScheduleScanNewDrivesAsync();
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("RemovableDriveScan", "OnVolumeChange", ex);
            }
        }

        internal void ForgetRoot(string root)
        {
            lock (_knownRoots)
            {
                _knownRoots.Remove(root);
                _removals++;
            }
        }

        /// <summary>
        /// Réclame les lecteurs qui viennent d'apparaître. Chacun n'est rendu qu'une fois. Une seule
        /// recherche à la fois : quand WMI est lent, les passages suivants du minuteur sont ignorés
        /// au lieu de bloquer un fil chacun.
        /// </summary>
        internal IReadOnlyList<string> ClaimNewRoots()
        {
            if (Interlocked.Exchange(ref _checkingDrives, 1) == 1)
                return [];
            try
            {
                int removals;
                lock (_knownRoots)
                    removals = _removals;

                // WMI hors du verrou : un retrait signalé entre-temps n'attend pas cette recherche.
                var ready = ReadyRoots();

                lock (_knownRoots)
                {
                    // Lecteur retiré pendant la recherche : la liste est périmée et pourrait faire
                    // passer une clé rebranchée pour déjà analysée. Le prochain passage recommence.
                    if (removals != _removals)
                        return [];

                    // Le polling retire aussi les racines absentes : un retrait WMI manqué,
                    // ou WMI indisponible, ne doit pas laisser la lettre « connue » pour toujours.
                    // Une racine encore présente n'est réclamée qu'une fois, sous ce verrou.
                    var claimed = RemovableDriveDiscovery.ReconcileKnownRoots(ready, _knownRoots).ToList();
                    foreach (var root in claimed)
                        _knownRoots.Add(root);
                    return claimed;
                }
            }
            finally
            {
                Volatile.Write(ref _checkingDrives, 0);
            }
        }

        private void PollForNewDrives() =>
            _ = ScheduleScanNewDrivesAsync();

        private async Task ScheduleScanNewDrivesAsync()
        {
            if (!_prefs.Current.RemovableDriveScanEnabled)
                return;

            try
            {
                await Task.Delay(MountSettleDelayMs).ConfigureAwait(false);

                // Le minuteur (toutes les 4 s) et l'événement WMI arrivent sur des fils différents :
                // un lecteur est « réclamé » sous verrou, une seule fois, avant son analyse.
                // Sans verrou, le HashSet pouvait être corrompu et une clé analysée deux fois.
                var claimed = ClaimNewRoots();

                foreach (var root in claimed)
                    await ScanRootIfEligibleAsync(root).ConfigureAwait(false);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("RemovableDriveScan", "ScheduleScanNewDrivesAsync", ex);
            }
        }

        private async Task ScanRootIfEligibleAsync(string root)
        {
            if (!_prefs.Current.RemovableDriveScanEnabled)
                return;

            if (!RemovableDriveDiscovery.TryGetDriveInfo(root, out var drive))
                return;

            if (!RemovableDriveDiscovery.IsWithinSizeLimit(drive.TotalSize, _prefs.Current.RemovableDriveMaxSizeGb))
            {
                AppLogger.Info("RemovableDriveScan", $"Lecteur ignoré (taille) : {root}");
                return;
            }

            if (_exclusions.Current.IsFolderExcluded(root))
            {
                AppLogger.Info("RemovableDriveScan", $"Lecteur exclu : {root}");
                return;
            }

            if (!_orchestrator.IsClamAvAvailable && !_orchestrator.IsYaraAvailable)
            {
                AppLogger.Warn("RemovableDriveScan", "Aucun moteur disponible — scan USB ignoré.");
                return;
            }

            await _scanLock.WaitAsync().ConfigureAwait(false);
            try
            {
                await RunScanAsync(root).ConfigureAwait(false);
            }
            finally
            {
                _scanLock.Release();
            }
        }

        private async Task RunScanAsync(string root)
        {
            var driveLabel = RemovableDriveDiscovery.GetDriveDisplayLabel(root);
            var detailed = _prefs.Current.RemovableDriveScanDetailed;
            AppLogger.Info("RemovableDriveScan", $"Analyse du lecteur {root}… (mode {(detailed ? "complet" : "rapide")})");

            NotifyScanStatus(RemovableDriveScanPhase.Started, root, driveLabel, 0, 0);

            if (_prefs.Current.ActionNotificationsEnabled)
                _notifications.ShowRemovableDriveScanStarted(driveLabel);

            ScanResult? result = null;
            var scanSucceeded = false;

            // Le temps réel et la surveillance des processus restent actifs pendant l'analyse :
            // les lire ne déclenche aucun événement, et les couper laissait la machine sans
            // protection jusqu'à 45 min à chaque insertion (audit V2).
            try
            {
                using var cts = new CancellationTokenSource(detailed ? DetailedScanTimeout : QuickScanTimeout);
                try
                {
                    result = detailed
                        ? await ScanDetailedAsync(root, cts.Token).ConfigureAwait(false)
                        : await ScanQuickAsync(root, cts.Token).ConfigureAwait(false);
                    scanSucceeded = result.Status is ScanStatus.Completed or ScanStatus.Cancelled;
                }
                catch (OperationCanceledException)
                {
                    AppLogger.Warn("RemovableDriveScan", $"Analyse {root} annulée (délai dépassé).");
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    AppLogger.Error("RemovableDriveScan", $"Échec scan {root}", ex);
                }

                if (scanSucceeded && result != null)
                {
                    _logger.SaveScanResult(result);
                    _prefs.Current.IncrementScanCount(ScanType.RemovableDrive);
                    _uiEvents.RequestScanHistoryViewsRefresh();

                    if (result.Threats.Count > 0)
                    {
                        if (_exclusions.Current.AutoQuarantineEnabled)
                        {
                            int n = 0;
                            foreach (var threat in result.Threats.ToList())
                            {
                                if (_quarantine.Quarantine(threat, result.SessionId))
                                {
                                    n++;
                                    _logger.TryRemoveThreatFromSession(result.SessionId, threat.FilePath);
                                }
                            }
                            if (n > 0)
                            {
                                AppLogger.Info("RemovableDriveScan", $"{n} fichier(s) mis en quarantaine sur {root}.");
                                _uiEvents.RequestScanHistoryViewsRefresh();
                            }
                        }

                        foreach (var threat in result.Threats)
                            ThreatDetected?.Invoke(this, threat);
                    }

                    if (_prefs.Current.ActionNotificationsEnabled)
                        _notifications.ShowRemovableDriveScanCompleted(
                            driveLabel, result.Threats.Count, result.FilesScanned);
                }
            }
            finally
            {
                var phase = scanSucceeded ? RemovableDriveScanPhase.Completed : RemovableDriveScanPhase.Failed;
                var threats = result?.Threats.Count ?? 0;
                var files = result?.FilesScanned ?? 0;
                NotifyScanStatus(phase, root, driveLabel, threats, files);
            }
        }

        private async Task<ScanResult> ScanDetailedAsync(string root, CancellationToken ct)
        {
            var result = await _orchestrator.ScanFolderBackgroundAsync(root, ScanType.RemovableDrive, ct).ConfigureAwait(false);
            result.Type = ScanType.RemovableDrive;
            return result;
        }

        /// <summary>
        /// Scan USB rapide : extensions à risque, plafonnées, moteurs en série (évite les verrous USB).
        /// Repli sur scan dossier si la liste de fichiers échoue.
        /// </summary>
        private async Task<ScanResult> ScanQuickAsync(string root, CancellationToken ct)
        {
            var files = await Task.Run(
                () => RemovableDriveDiscovery.CollectRiskyFiles(
                    root,
                    RemovableDriveDiscovery.QuickScanMaxFiles,
                    ct,
                    RiskyFileEnumTimeout,
                    _exclusions),
                ct).ConfigureAwait(false);

            AppLogger.Info("RemovableDriveScan",
                $"Mode rapide {root} — {files.Count} fichier(s) à risque.");

            ScanResult result;
            if (files.Count > 0)
            {
                result = await _orchestrator.ScanFileListAsync(
                    files,
                    root,
                    ScanType.RemovableDrive,
                    progress: null,
                    ct,
                    scanEnginesSequentially: true).ConfigureAwait(false);

                if (result.Status is ScanStatus.Error or ScanStatus.Cancelled)
                {
                    AppLogger.Warn("RemovableDriveScan",
                        $"Scan liste {root} interrompu ({result.Status}) — repli scan récursif.");
                    result = await _orchestrator.ScanFolderBackgroundAsync(root, ScanType.RemovableDrive, ct)
                        .ConfigureAwait(false);
                }
            }
            else
            {
                var now = DateTime.Now;
                result = new ScanResult
                {
                    Type = ScanType.RemovableDrive,
                    TargetPath = root,
                    StartedAt = now,
                    FinishedAt = now,
                    Status = ScanStatus.Completed,
                    FilesScanned = 0,
                };
            }

            result.Type = ScanType.RemovableDrive;
            return result;
        }

        private void NotifyScanStatus(
            RemovableDriveScanPhase phase,
            string root,
            string driveLabel,
            int threatsFound,
            int filesScanned)
        {
            try
            {
                ScanStatusChanged?.Invoke(this, new RemovableDriveScanStatusEventArgs(
                    phase, root, driveLabel, threatsFound, filesScanned));
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("RemovableDriveScan", "ScanStatusChanged", ex);
            }
        }
    }

    public enum RemovableDriveScanPhase
    {
        Started,
        Completed,
        Failed
    }

    public sealed class RemovableDriveScanStatusEventArgs : EventArgs
    {
        public RemovableDriveScanStatusEventArgs(
            RemovableDriveScanPhase phase,
            string root,
            string driveLabel,
            int threatsFound,
            int filesScanned)
        {
            Phase = phase;
            Root = root;
            DriveLabel = driveLabel;
            ThreatsFound = threatsFound;
            FilesScanned = filesScanned;
        }

        public RemovableDriveScanPhase Phase { get; }
        public string Root { get; }
        public string DriveLabel { get; }
        public int ThreatsFound { get; }
        public int FilesScanned { get; }
    }

    /// <summary>Détection et filtrage des lecteurs amovibles (testable).</summary>
    internal static class RemovableDriveDiscovery
    {
        public const int QuickScanMaxFiles = 4000;
        /// <summary>Lecteurs locaux montés, tous types confondus. Sans WMI, donc immédiat.</summary>
        public static IReadOnlyList<string> GetMountedRoots()
        {
            var list = new List<string>();
            foreach (var drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType is DriveType.Removable or DriveType.Fixed && drive.IsReady)
                    list.Add(drive.Name);
            }
            return list;
        }

        public static IReadOnlyList<string> GetReadyRemovableRoots()
        {
            var list = new List<string>();
            foreach (var d in DriveInfo.GetDrives())
            {
                if (TryNormalizeRoot(d, out var root))
                    list.Add(root);
            }
            return list;
        }

        public static IReadOnlyList<string> FindNewRemovableRoots(ISet<string> knownRoots) =>
            ReconcileKnownRoots(GetReadyRemovableRoots(), knownRoots);

        /// <summary>
        /// Retire de <paramref name="knownRoots"/> les racines qui ne sont plus présentes,
        /// puis renvoie celles qui viennent d'apparaître. La comparaison ignore la casse.
        /// L'appelant réclame ensuite les racines renvoyées en les ajoutant à l'ensemble.
        /// </summary>
        public static IReadOnlyList<string> ReconcileKnownRoots(
            IReadOnlyCollection<string> currentRoots,
            ISet<string> knownRoots)
        {
            var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var root in currentRoots)
            {
                if (!string.IsNullOrWhiteSpace(root))
                    present.Add(root);
            }

            foreach (var known in knownRoots.ToArray())
            {
                if (!present.Contains(known))
                    knownRoots.Remove(known);
            }

            var claimed = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var root in currentRoots)
            {
                if (string.IsNullOrWhiteSpace(root) || !seen.Add(root))
                    continue;
                if (!ContainsKnown(knownRoots, root))
                    claimed.Add(root);
            }
            return claimed;
        }

        private static bool ContainsKnown(ISet<string> knownRoots, string root)
        {
            if (knownRoots.Contains(root))
                return true;
            foreach (var known in knownRoots)
            {
                if (string.Equals(known, root, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        public static string? NormalizeRootFromDriveName(string driveName)
        {
            if (string.IsNullOrWhiteSpace(driveName))
                return null;
            var trimmed = driveName.Trim().TrimEnd('\\');
            if (trimmed.Length == 2 && trimmed[1] == ':')
                return trimmed + "\\";
            return null;
        }

        public static bool IsWithinSizeLimit(long totalBytes, int maxSizeGb)
        {
            if (maxSizeGb <= 0)
                return true;
            if (totalBytes <= 0)
                return true;
            return totalBytes <= (long)maxSizeGb * 1024L * 1024L * 1024L;
        }

        public static bool TryGetDriveInfo(string root, out DriveInfo drive)
        {
            drive = null!;
            try
            {
                var letter = root.TrimEnd('\\');
                if (letter.Length < 2)
                    return false;
                drive = new DriveInfo(letter);
                return drive.IsReady && IsEligibleForAutoScan(drive);
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return false;
            }
        }

        public static string GetDriveDisplayLabel(string root)
        {
            try
            {
                var letter = root.TrimEnd('\\');
                if (letter.Length < 2)
                    return root;
                var drive = new DriveInfo(letter);
                if (drive.IsReady && !string.IsNullOrWhiteSpace(drive.VolumeLabel))
                    return $"{letter} ({drive.VolumeLabel})";
                return letter;
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return root.TrimEnd('\\');
            }
        }

        /// <summary>Tous les fichiers du volume (pas seulement les extensions RTP), plafonnés.</summary>
        public static IEnumerable<string> EnumerateAllFiles(string root, int maxFiles)
        {
            if (!Directory.Exists(root))
                yield break;

            var stack = new Stack<string>();
            stack.Push(root);
            var count = 0;

            while (stack.Count > 0 && count < maxFiles)
            {
                var dir = stack.Pop();
                IEnumerable<string> subDirs;
                IEnumerable<string> files;
                try
                {
                    subDirs = Directory.EnumerateDirectories(dir);
                    files = Directory.EnumerateFiles(dir);
                }
                catch (Exception ignored) when (!ignored.IsFatal())
                {
                    continue;
                }

                foreach (var sub in subDirs)
                {
                    try
                    {
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0)
                            continue;
                    }
                    catch (Exception ignored) when (!ignored.IsFatal()) { continue; }
                    stack.Push(sub);
                }

                foreach (var file in files)
                {
                    yield return file;
                    count++;
                    if (count >= maxFiles)
                        yield break;
                }
            }
        }

        /// <summary>Fichiers à risque uniquement (même critère que la protection temps réel).</summary>
        public static IEnumerable<string> EnumerateRiskyFiles(string root, int maxFiles) =>
            CollectRiskyFiles(root, maxFiles, CancellationToken.None);

        /// <summary>
        /// Collecte les fichiers à analyser sur un support amovible, en un seul parcours :
        /// extension listée (<see cref="RiskyFileExtensions"/>) ou contenu PE quelle que soit
        /// l'extension. Les exécutables passent en premier, pour qu'un support rempli de PDF ou
        /// d'archives ne repousse pas un <c>.exe</c> au-delà de <paramref name="maxFiles"/>.
        /// Respecte <paramref name="maxFiles"/>, le jeton d'annulation et un délai max d'énumération.
        /// </summary>
        public static List<string> CollectRiskyFiles(
            string root,
            int maxFiles,
            CancellationToken ct,
            TimeSpan? enumerationTimeout = null,
            IExclusionSettingsAccessor? exclusions = null)
        {
            if (!Directory.Exists(root) || maxFiles <= 0)
                return new List<string>();

            var deadline = enumerationTimeout.HasValue
                ? DateTime.UtcNow + enumerationTimeout.Value
                : DateTime.MaxValue;
            var excl = (exclusions ?? new DefaultExclusionSettingsAccessor()).Current;

            var executables = new List<string>(Math.Min(maxFiles, 256));
            var others = new List<string>(Math.Min(maxFiles, 256));

            IEnumerable<string> candidates;
            try
            {
                // Sans suivre de jonction : une clé NTFS peut en contenir une vers C:\Windows
                // ou un autre profil, que le service SYSTEM parcourrait sinon. Un dossier
                // illisible n'interrompt pas le parcours.
                candidates = Directory.EnumerateFiles(root, "*", SafeDirectoryCleaner.WithoutLinks);
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return new List<string>();
            }

            try
            {
                foreach (var file in candidates)
                {
                    if (executables.Count >= maxFiles || ct.IsCancellationRequested || DateTime.UtcNow >= deadline)
                        break;
                    if (ShouldSkipUsbScanPath(file) || excl.IsFileExcluded(file))
                        continue;

                    if (RiskyFileExtensions.IsExecutable(file))
                        executables.Add(file);
                    else if (RiskyFileExtensions.IsRisky(file))
                    {
                        if (others.Count < maxFiles)
                            others.Add(file);
                    }
                    else if (ExecutableSniffer.IsPortableExecutable(file))
                        executables.Add(file);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Support retiré pendant le parcours : on garde ce qui a été trouvé.
            }

            return executables.Concat(others).Take(maxFiles).ToList();
        }

        internal static bool ShouldSkipUsbScanPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return true;

            // Les corbeilles d'une clé ($RECYCLE.BIN, RECYCLER, RECYCLED) sont analysées : c'est
            // la cachette classique des vers USB. Seul le dossier système du volume est ignoré.
            var parts = path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            foreach (var part in parts)
            {
                if (part.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Lecteur amovible classique ou clé USB souvent exposée en <see cref="DriveType.Fixed"/> par Windows.
        /// </summary>
        internal static bool IsEligibleForAutoScan(DriveInfo drive)
        {
            if (!drive.IsReady)
                return false;
            if (drive.DriveType is DriveType.Network or DriveType.CDRom or DriveType.NoRootDirectory)
                return false;
            if (drive.DriveType == DriveType.Removable)
                return true;
            if (IsSystemVolume(drive))
                return false;
            if (drive.DriveType == DriveType.Fixed)
                return IsUsbOrRemovableBackingDisk(drive.Name);
            return false;
        }

        private static bool IsSystemVolume(DriveInfo drive)
        {
            try
            {
                var sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                if (sys.Length >= 3)
                {
                    var sysRoot = sys[..3];
                    if (drive.Name.Equals(sysRoot, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
            catch (Exception ignored) when (!ignored.IsFatal()) { /* ignore */ }
            return false;
        }

        private static bool IsUsbOrRemovableBackingDisk(string driveName)
        {
            var deviceId = driveName.TrimEnd('\\');
            if (deviceId.Length < 2)
                return false;

            try
            {
                using var logical = new ManagementObjectSearcher(
                    $"SELECT DriveType FROM Win32_LogicalDisk WHERE DeviceID='{deviceId}'");
                foreach (ManagementObject obj in logical.Get())
                {
                    if (obj["DriveType"] is uint dt && dt == 2)
                        return true;
                }

                using var parts = new ManagementObjectSearcher(
                    $"ASSOCIATORS OF {{Win32_LogicalDisk.DeviceID='{deviceId}'}} WHERE AssocClass=Win32_LogicalDiskToPartition");
                foreach (ManagementObject partition in parts.Get())
                {
                    var partId = partition["DeviceID"]?.ToString();
                    if (string.IsNullOrEmpty(partId))
                        continue;

                    var escaped = partId.Replace(@"\", @"\\");
                    using var disks = new ManagementObjectSearcher(
                        $"ASSOCIATORS OF {{Win32_DiskPartition.DeviceID='{escaped}'}} WHERE AssocClass=Win32_DiskDriveToDiskPartition");
                    foreach (ManagementObject disk in disks.Get())
                    {
                        var iface = disk["InterfaceType"]?.ToString() ?? string.Empty;
                        var media = disk["MediaType"]?.ToString() ?? string.Empty;
                        var pnp = disk["PNPDeviceID"]?.ToString() ?? string.Empty;
                        if (iface.Equals("USB", StringComparison.OrdinalIgnoreCase))
                            return true;
                        if (media.Contains("Removable", StringComparison.OrdinalIgnoreCase))
                            return true;
                        if (pnp.Contains("USB", StringComparison.OrdinalIgnoreCase))
                            return true;
                    }
                }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("RemovableDriveDiscovery", $"WMI lecteur {deviceId}", ex);
            }

            return false;
        }

        private static bool TryNormalizeRoot(DriveInfo drive, out string root)
        {
            root = string.Empty;
            try
            {
                if (!IsEligibleForAutoScan(drive))
                    return false;
                root = drive.RootDirectory.FullName;
                if (!root.EndsWith('\\'))
                    root += '\\';
                return true;
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return false;
            }
        }
    }
}
