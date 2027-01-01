// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.RegularExpressions;
using optiSCAN.Localization;
using optiSCAN.Platform;
using optiSCAN.Strings;

namespace optiSCAN.Services
{
    /// <summary>
    /// Lance freshclam.exe pour mettre à jour la base de signatures ClamAV.
    /// Découverte automatique des chemins selon l'architecture (x64/x86) et
    /// l'installation système.
    /// </summary>
    public class FreshclamUpdater : ISignatureUpdateCanceller, ISignatureAutoUpdateTarget
    {
        // ── Constantes ────────────────────────────────────────────────────────────

        /// <summary>
        /// Délai max d'une mise à jour avant kill automatique.
        /// Premier téléchargement main.cvd + daily + bytecode ≈ 200+ Mo — 5 min est trop court.
        /// </summary>
        private static readonly TimeSpan UpdateTimeout = TimeSpan.FromMinutes(30);

        /// <summary>Âge à partir duquel un verrou freshclam est considéré orphelin.</summary>
        private static readonly TimeSpan StaleLockAge = TimeSpan.FromMinutes(10);

        // ── Chemins ───────────────────────────────────────────────────────────────

        private readonly string _freshclamExe;
        /// <summary>Répertoire inscriptible pour daily/main et les tmp freshclam.</summary>
        private readonly string _databaseDir;
        private readonly string _freshclamConf;
        private readonly string _certsDir;
        /// <summary>Répertoire contenant <c>clamav.crt</c> pour freshclam 1.5+ (souvent LocalAppData si PF en lecture seule).</summary>
        private string _effectiveCvdCertsDir;

        private static readonly Uri ClamAvRootCertUri =
            new(OptiscanStrings.Urls.ClamAvRootCertRaw, UriKind.Absolute);

        private System.Threading.Timer? _autoUpdateTimer;
        private CancellationTokenSource? _currentCts;
        private readonly object _ctsLock = new();
        private readonly SemaphoreSlim _updateGate = new(1, 1);

        // ── Événements et état ────────────────────────────────────────────────────

        /// <summary>Déclenché à chaque ligne de sortie de freshclam.</summary>
        public event EventHandler<string>? UpdateOutput;

        /// <summary>Déclenché à la fin de la mise à jour (succès ou échec).</summary>
        public event EventHandler<UpdateResult>? UpdateCompleted;

        public DateTime? LastUpdateTime { get; private set; }
        public string DatabaseVersion { get; private set; }
        public bool IsUpdating { get; private set; }

        // ── Constructeur ──────────────────────────────────────────────────────────

        public FreshclamUpdater(string? clamavDir = null)
        {
            var dir = clamavDir ?? ClamAvDatabasePaths.ResolveClamAvBinDir("freshclam.exe");

            _freshclamExe = Path.Combine(dir, "freshclam.exe");
#if OPTISCAN_TEST_HOOKS
            // Le jeton élevé redirige la base hors du dossier passé au constructeur.
            // Les tests isolent alors la base pour ne pas toucher celle de la session.
            _databaseDir = DatabaseDirForTests ?? ClamAvDatabasePaths.ResolveWritableDatabaseDir(dir);
#else
            _databaseDir = ClamAvDatabasePaths.ResolveWritableDatabaseDir(dir);
#endif
            _freshclamConf = Path.Combine(dir, "freshclam.conf");
            _certsDir = Path.Combine(dir, "certs");
            _effectiveCvdCertsDir = _certsDir;
            DatabaseVersion = VersionDisplayHelper.UnknownLabel;
        }

        // ── Mise à jour automatique ───────────────────────────────────────────────

        /// <summary>Active les mises à jour automatiques (toutes les 24 h par défaut).</summary>
        public void EnableAutoUpdate(TimeSpan? interval = null)
        {
            var period = interval ?? TimeSpan.FromHours(24);
            _autoUpdateTimer?.Dispose();
            // TimerCallback est void — on ne peut pas utiliser async directement.
            // Task.Run avec catch complet garantit qu'aucune exception ne remonte
            // sur le ThreadPool et ne crashe le processus silencieusement.
            _autoUpdateTimer = new System.Threading.Timer(
                _ =>
                {
                    if (IsUpdating) return;
                    _ = Task.Run(async () =>
                    {
                        try { await UpdateAsync().ConfigureAwait(false); }
                        catch (OperationCanceledException) { /* annulé normalement */ }
                        catch (Exception ex) when (!ex.IsFatal())
                        {
                            AppLogger.Warn("FreshclamUpdater", "Auto-update", ex);
                        }
                    });
                },
                null, period, period);
        }

        /// <summary>Désactive les mises à jour automatiques.</summary>
        public void DisableAutoUpdate()
        {
            _autoUpdateTimer?.Dispose();
            _autoUpdateTimer = null;
        }

        /// <summary>Indique si le timer de mise à jour périodique est actif.</summary>
        public bool IsAutoUpdateEnabled => _autoUpdateTimer != null;

        // ── Annulation ─────────────────────────────────────────────────────────────

        /// <summary>
        /// Annule la mise à jour en cours (tue freshclam.exe).
        /// Sans effet si aucune mise à jour n'est active.
        /// </summary>
        public void CancelUpdate()
        {
            lock (_ctsLock)
            {
                try { _currentCts?.Cancel(); }
                catch (ObjectDisposedException) { /* déjà disposé */ }
            }
        }

        // ── Mise à jour manuelle ──────────────────────────────────────────────────

        /// <summary>
        /// Lance freshclam.exe et retourne le résultat.
        /// Si freshclam.exe est absent, retourne un succès silencieux (signatures locales).
        /// </summary>
        public async Task<UpdateResult> UpdateAsync(CancellationToken ct = default)
        {
            if (!_updateGate.Wait(0))
                return new UpdateResult { Success = false, Message = LocalizationService.GetString("Freshclam_AlreadyUpdating") };

            IsUpdating = true;

            // CTS interne lié au token externe + au timeout global.
            var internalCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            internalCts.CancelAfter(UpdateTimeout);

            lock (_ctsLock) { _currentCts = internalCts; }

            var token = internalCts.Token;
            var result = new UpdateResult { StartedAt = DateTime.Now };

            try
            {
                if (!File.Exists(_freshclamExe))
                {
                    // Moteur de mise à jour absent : ce n'est pas « à jour », les signatures
                    // vieillissent. L'échec est signalé comme tel.
                    result.Success = false;
                    result.Message = LocalizationService.GetString("Freshclam_ExeNotFound");
                    result.AlreadyUpToDate = false;
                    SurSortieFreshclam(LocalizationService.GetString("Freshclam_ExeNotFoundLog"));
                    return result;
                }

                // Instance élevée : freshclam.conf, la base et le journal sont dans le profil de
                // l'utilisateur, modifiables sans élévation (directive OnUpdateExecute, jonction
                // sur la base). Les lancer avec un jeton administrateur contournerait UAC.
                // SYSTEM confine freshclam : le jeton complet ne lance plus le parseur reseau.
                var launch = FreshclamLaunch.Choose(CurrentTrust());
                if (launch == FreshclamLaunchKind.Refused || RefuseElevatedLaunch())
                {
                    result.Success = false;
                    result.Message = LocalizationService.GetString("Freshclam_ElevatedRefused");
                    SurSortieFreshclam(UiLogText.Info(result.Message));
                    return result;
                }

                // Pré-vérification : connectivité réseau (évite un timeout long et opaque).
                if (!IsNetworkAvailable())
                {
                    result.Success = false;
                    result.Message = LocalizationService.GetString("Freshclam_NoNetwork");
                    SurSortieFreshclam(LocalizationService.GetString("Freshclam_NoNetworkLog"));
                    return result;
                }

                // Pré-vérification : nettoyer un éventuel verrou freshclam orphelin.
                CleanupStaleLocks();

                await EnsureCodeSigningCertificatesPresentAsync(token).ConfigureAwait(false);

                // Régénère freshclam.conf si une ancienne version contenait CVDCertsDirectory (ClamAV 1.4.5+).
                _ = EnsureConfExists();

                if (launch == FreshclamLaunchKind.Confined)
                {
                    await RunConfinedUpdateAsync(result, token).ConfigureAwait(false);
                    return result;
                }

                // ArgumentList : pas de concaténation de chaîne ; conf et datadir (chemins avec espaces) sont échappés token par token.
                var psi = new ProcessStartInfo
                {
                    FileName = _freshclamExe,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    // Working dir explicite : freshclam cherche freshclam.conf
                    // dans son cwd si --config-file n'est pas trouvé.
                    WorkingDirectory = Path.GetDirectoryName(_freshclamExe) ?? string.Empty,
                };
                if (HasUsableRootCert())
                {
                    psi.Environment["CVD_CERTS_DIR"] = _effectiveCvdCertsDir;
                }

                BuildArguments(psi.ArgumentList);

                using var proc = new Process
                {
                    StartInfo = psi,
                    EnableRaisingEvents = true,
                };

                var tcs = new TaskCompletionSource<bool>(
                    TaskCreationOptions.RunContinuationsAsynchronously);
                proc.Exited += (_, _) => tcs.TrySetResult(true);

                proc.OutputDataReceived += (_, e) =>
                {
                    if (e.Data == null) return;
                    SurSortieFreshclam(e.Data);
                    if (e.Data.Contains("up-to-date", StringComparison.OrdinalIgnoreCase) ||
                        e.Data.Contains("up to date", StringComparison.OrdinalIgnoreCase))
                        result.AlreadyUpToDate = true;
                };
                proc.ErrorDataReceived += (_, e) =>
                {
                    if (e.Data != null) SurSortieFreshclam($"[ERR] {e.Data}");
                };

                using (token.Register(() =>
                {
                    try
                    {
                        if (!proc.HasExited)
                        {
                            SurSortieFreshclam(UiLogText.Info(LocalizationService.GetString("Freshclam_LogCancelProcess")));
                            proc.Kill(entireProcessTree: true);
                        }
                    }
                    catch (Exception ex) when (!ex.IsFatal())
                    {
                        AppLogger.Warn("FreshclamUpdater", "Kill process", ex);
                    }
                    tcs.TrySetCanceled(token);
                }))
                {
                    proc.Start();
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();
                    await tcs.Task.ConfigureAwait(false);
                }

                // Exited arrive avant la fin de la lecture asynchrone : sans cette attente, la ligne
                // « up-to-date » pouvait être lue après le calcul du résultat.
                try { proc.WaitForExit(); }
                catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Debug("FreshclamUpdater", "Fin de lecture : " + ex.Message); }

                result.ExitCode = proc.ExitCode;
                result.FinishedAt = DateTime.Now;

                // freshclam: 0 = mis à jour, 1 = déjà à jour, >=2 = erreur
                result.Success = proc.ExitCode is 0 or 1;
                result.Message = proc.ExitCode switch
                {
                    0 => LocalizationService.GetString("Freshclam_SuccessUpdated"),
                    1 => LocalizationService.GetString("Freshclam_SuccessUpToDate"),
                    _ => LocalizationService.Format("Freshclam_ErrorExitCode", proc.ExitCode)
                };

                if (result.Success)
                {
                    LastUpdateTime = DateTime.Now;
                    DatabaseVersion = await GetLocalDatabaseVersionAsync().ConfigureAwait(false);
                    result.Version = DatabaseVersion;
                }
            }
            catch (OperationCanceledException)
            {
                result.Success = false;
                // Différencier annulation utilisateur vs timeout global.
                result.Message = ct.IsCancellationRequested
                    ? LocalizationService.GetString("Freshclam_CancelledUser")
                    : LocalizationService.Format("Freshclam_CancelledTimeout", (int)UpdateTimeout.TotalMinutes);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                result.Success = false;
                result.Message = LocalizationService.Format("Vm_ScanError", ex.Message);
                AppLogger.Error("FreshclamUpdater", "UpdateAsync", ex);
            }
            finally
            {
                DatabaseVersion = await GetLocalDatabaseVersionAsync().ConfigureAwait(false);
                lock (_ctsLock)
                {
                    if (ReferenceEquals(_currentCts, internalCts))
                        _currentCts = null;
                }
                internalCts.Dispose();
                IsUpdating = false;
                _updateGate.Release();
                UpdateCompleted?.Invoke(this, result);
            }

            return result;
        }

        /// <summary>Réserve le créneau de mise à jour pour un test d'appels simultanés.</summary>
        internal bool TryHoldUpdateGateForTests() => _updateGate.Wait(0);

        internal void ReleaseUpdateGateForTests() => _updateGate.Release();

        // ── Version locale ─────────────────────────────────────────────────────────

        public async Task<string> GetLocalDatabaseVersionAsync()
        {
            try
            {
                if (!Directory.Exists(_databaseDir))
                    return VersionDisplayHelper.UnknownLabel;

                string[] candidates = {
                    Path.Combine(_databaseDir, "daily.cld"),
                    Path.Combine(_databaseDir, "daily.cvd"),
                    Path.Combine(_databaseDir, "main.cld"),
                    Path.Combine(_databaseDir, "main.cvd")
                };

                foreach (var filePath in candidates)
                {
                    if (!File.Exists(filePath)) continue;
                    try
                    {
                        var header = ReadFileHeader(filePath, 512);

                        var m = Regex.Match(header, @"ClamAV-VDB:[^:]+:(\d+):");
                        if (m.Success && m.Groups[1].Value.All(char.IsDigit))
                            return m.Groups[1].Value;

                        m = Regex.Match(header, @"version:\s*(\d+)", RegexOptions.IgnoreCase);
                        if (m.Success && m.Groups[1].Value.All(char.IsDigit))
                            return m.Groups[1].Value;
                    }
                    catch (Exception ex) when (!ex.IsFatal())
                    {
                        AppLogger.Warn("FreshclamUpdater", $"Lecture {filePath}", ex);
                    }
                }

                // Sous SYSTEM, la version vient de l'en-tete. freshclam --version ne part pas avec le jeton complet.
                if (File.Exists(_freshclamExe) && FreshclamLaunch.Choose(CurrentTrust()) != FreshclamLaunchKind.Confined)
                    return await GetVersionFromProcessAsync().ConfigureAwait(false);

                return VersionDisplayHelper.UnknownLabel;
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("FreshclamUpdater", "GetLocalDatabaseVersion", ex);
                return VersionDisplayHelper.UnknownLabel;
            }
        }

        /// <summary>
        /// Dernière MAJ réussie via freshclam dans cette session, sinon date des bases .cvd/.cld locales
        /// (installateur, CI, fetch-runtime-deps). Aligné avec <see cref="GetLastSignatureChangeDisplay"/>.
        /// </summary>
        public DateTime? GetLastSignatureUpdateTime()
        {
            if (LastUpdateTime.HasValue)
                return LastUpdateTime.Value;
            var utc = GetLatestLocalDatabaseWriteTime();
            return utc?.ToLocalTime();
        }

        /// <summary>
        /// Date du dernier succès freshclam, sinon dernière modification des bases .cld/.cvd.
        /// </summary>
        public string GetLastSignatureChangeDisplay()
        {
            var t = GetLastSignatureUpdateTime();
            return t.HasValue ? t.Value.ToString("g", System.Globalization.CultureInfo.CurrentCulture) : "—";
        }

        private DateTime? GetLatestLocalDatabaseWriteTime()
        {
            try
            {
                if (!Directory.Exists(_databaseDir))
                    return null;
                DateTime? max = null;
                foreach (var name in new[] { "daily.cld", "daily.cvd", "main.cld", "main.cvd" })
                {
                    var p = Path.Combine(_databaseDir, name);
                    if (!File.Exists(p)) continue;
                    var w = File.GetLastWriteTimeUtc(p);
                    if (max == null || w > max.Value) max = w;
                }
                return max;
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return null;
            }
        }

        // ── Helpers privés ─────────────────────────────────────────────────────────

        /// <summary>
        /// Vérifie qu'au moins une interface réseau est UP et non-loopback.
        /// Test rapide local — ne garantit pas que database.clamav.net est joignable
        /// mais évite un timeout long quand l'utilisateur est offline.
        /// </summary>
        private static bool IsNetworkAvailable()
        {
            try { return NetworkInterface.GetIsNetworkAvailable(); }
            catch (Exception ignored) when (!ignored.IsFatal()) { return true; /* en cas de doute, on laisse passer */ }
        }

        /// <summary>
        /// Supprime les verrous freshclam orphelins (mirrors.dat lock, freshclam.pid)
        /// et les dossiers tmp.* laissés par un timeout / crash précédent.
        /// </summary>
        private void CleanupStaleLocks()
        {
            try
            {
                if (!Directory.Exists(_databaseDir)) return;

                // Noms de verrous connus de freshclam selon les versions.
                string[] lockFiles =
                {
                    Path.Combine(_databaseDir, "freshclam.pid"),
                    Path.Combine(_databaseDir, "mirrors.dat.lock"),
                    Path.Combine(_databaseDir, "freshclam.dat.lock"),
                };

                foreach (var lockPath in lockFiles)
                {
                    if (!File.Exists(lockPath)) continue;
                    try
                    {
                        var age = DateTime.UtcNow - File.GetLastWriteTimeUtc(lockPath); // UTC : pas de saut au changement d'heure
                        if (age > StaleLockAge)
                        {
                            File.Delete(lockPath);
                            SurSortieFreshclam(UiLogText.Info(LocalizationService.Format(
                                "Freshclam_LogStaleLockRemoved", Path.GetFileName(lockPath))));
                        }
                    }
                    catch (Exception ex) when (!ex.IsFatal())
                    {
                        AppLogger.Warn("FreshclamUpdater", $"Cleanup {lockPath}", ex);
                    }
                }

                CleanupPartialDownloadDirs();
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("FreshclamUpdater", "CleanupStaleLocks", ex);
            }
        }

        /// <summary>
        /// Un timeout / kill laisse des tmp.* incomplets qui font échouer les MAJ suivantes.
        /// On les retire toujours avant un nouveau freshclam (un seul update à la fois).
        /// </summary>
        private void CleanupPartialDownloadDirs()
        {
            try
            {
                foreach (var dir in Directory.EnumerateDirectories(_databaseDir, "tmp.*"))
                {
                    try
                    {
                        Directory.Delete(dir, recursive: true);
                        SurSortieFreshclam(UiLogText.Info(LocalizationService.Format(
                            "Freshclam_LogStaleLockRemoved", Path.GetFileName(dir))));
                    }
                    catch (Exception ex) when (!ex.IsFatal())
                    {
                        AppLogger.Warn("FreshclamUpdater", $"Cleanup tmp {dir}", ex);
                    }
                }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("FreshclamUpdater", "CleanupPartialDownloadDirs", ex);
            }
        }

        /// <summary>
        /// Remplit <see cref="ProcessStartInfo.ArgumentList"/> (échappement sûr des chemins) au lieu de concaténer une ligne de commande.
        /// .NET gère le quoting Windows pour chaque token.
        ///
        /// IMPORTANT : freshclam exige le format "--option=valeur" (un seul
        /// token, avec '=') et NON "--option valeur" (deux tokens séparés)
        /// pour les options à valeur (--datadir, --config-file). Le format
        /// espacé renvoie freshclam exit code 2 (FCE_CONFIG, erreur de
        /// configuration). On construit donc un seul argument par option.
        /// </summary>
        private void BuildArguments(System.Collections.ObjectModel.Collection<string> args)
        {
            args.Add("--show-progress");
            args.Add("--no-warnings");

            try
            {
                Directory.CreateDirectory(_databaseDir);
                // Toujours passer --datadir : même si le conf contient DatabaseDirectory,
                // freshclam doit pouvoir créer tmp.* dans un dossier inscriptible.
                args.Add($"--datadir={_databaseDir}");
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("FreshclamUpdater", "BuildArguments datadir", ex);
            }

            var conf = EnsureConfExists();
            if (conf != null)
            {
                args.Add($"--config-file={conf}");
            }

            AppLogger.Info("FreshclamUpdater",
                $"Args: {string.Join(" ", args)}");
        }

        /// <summary>
        /// Garantit l'existence d'un freshclam.conf valide.
        ///
        /// Stratégie : on privilégie TOUJOURS un emplacement writable hors
        /// Program Files (LocalAppData), pour deux raisons :
        ///  1. Le fichier dans Program Files peut être en lecture seule sans
        ///     droits admin.
        ///  2. La UAC Virtualization de Windows redirige les écritures dans
        ///     Program Files vers VirtualStore, ce qui peut faire diverger le
        ///     fichier vu par notre process et celui vu par freshclam.exe.
        ///
        /// On tente aussi en best effort de "neutraliser" le conf corrompu
        /// dans Program Files (BOM, ancienne version) pour éviter qu'il soit
        /// chargé si jamais notre --config-file était ignoré.
        /// </summary>
        private string? EnsureConfExists()
        {
            var fallbackDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "optiSCAN", "clamav");
            var fallbackConf = Path.Combine(fallbackDir, "freshclam.conf");

            return FreshclamConfSupport.EnsureWritableConf(
                fallbackConf,
                _freshclamConf,
                _ => BuildConfBytes(),
                path => SurSortieFreshclam(UiLogText.Info(LocalizationService.Format("Freshclam_LogConfRepaired", path))));
        }

        private byte[]? BuildConfBytes()
        {
            try
            {
                Directory.CreateDirectory(_databaseDir);
                var dbDirForConf = FreshclamConfSupport.NormalizePathForConf(_databaseDir);
                var logForConf = FreshclamConfSupport.NormalizePathForConf(ResolveWritableLogPath());

                return FreshclamConfSupport.BuildConfBytes(
                    ProductVersionInfo.ConfMarkerMajor,
                    dbDirForConf,
                    logForConf);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Error("FreshclamUpdater", "BuildConfBytes", ex);
                return null;
            }
        }

        /// <summary>
        /// Détermine un chemin de log inscriptible. Retourne le chemin dans le dossier
        /// base de données s'il est accessible en écriture, sinon une solution de repli dans
        /// LocalAppData (évite les échecs sur Program Files sans admin).
        /// </summary>
        private string ResolveWritableLogPath()
        {
            var primary = Path.Combine(_databaseDir, "freshclam.log");
            try
            {
                Directory.CreateDirectory(_databaseDir);
                using var fs = new FileStream(primary, FileMode.OpenOrCreate, FileAccess.Write, FileShare.ReadWrite);
                return primary;
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                var fallbackDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "optiSCAN", "logs");
                try { Directory.CreateDirectory(fallbackDir); } catch (Exception inner) when (!inner.IsFatal()) { /* approche prudente */ }
                return Path.Combine(fallbackDir, "freshclam.log");
            }
        }

        private static string ReadFileHeader(string path, int maxBytes)
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var buf = new byte[Math.Min(maxBytes, (int)fs.Length)];
            _ = fs.Read(buf, 0, buf.Length);
            return System.Text.Encoding.ASCII.GetString(buf);
        }

        /// <summary>
        /// Mise a jour SYSTEM : freshclam ecrit seulement dans incoming, puis la base vivante
        /// est remplacee si la publication accepte les fichiers.
        /// </summary>
        private async Task RunConfinedUpdateAsync(UpdateResult result, CancellationToken token)
        {
            var incoming = FreshclamPublisher.IncomingDirectory(_databaseDir);
            Directory.CreateDirectory(incoming);
            var conf = Path.Combine(incoming, "freshclam.conf");
            var log = Path.Combine(incoming, "freshclam.log");
            var confBytes = FreshclamConfSupport.BuildConfBytes(
                ProductVersionInfo.ConfMarkerMajor,
                FreshclamConfSupport.NormalizePathForConf(incoming),
                FreshclamConfSupport.NormalizePathForConf(log));
            if (confBytes == null || FreshclamConfSupport.TryWriteConfAt(conf, confBytes) == null)
            {
                result.Success = false;
                result.Message = LocalizationService.Format("Freshclam_ErrorExitCode", 2);
                return;
            }

            var args = new List<string>
            {
                "--show-progress",
                "--no-warnings",
                "--datadir=" + incoming,
                "--config-file=" + conf,
                "--log=" + log,
            };
            var command = ScannerProcess.BuildCommandLine(_freshclamExe, args);
            var certs = HasUsableRootCert() ? _effectiveCvdCertsDir : null;

            ClamdIsolation.ContainedScanner? contained;
#if OPTISCAN_TEST_HOOKS
            if (StartFreshclamForTests != null)
                contained = StartFreshclamForTests(_freshclamExe, command, incoming, _effectiveCvdCertsDir);
            else
#endif
                contained = ClamdIsolation.StartFreshclam(
                    _freshclamExe,
                    command,
                    Path.GetDirectoryName(_freshclamExe) ?? incoming,
                    incoming,
                    _effectiveCvdCertsDir,
                    certs);

            if (contained == null)
            {
                result.Success = false;
                result.Message = LocalizationService.Format("Freshclam_ErrorExitCode", 2);
                SurSortieFreshclam(UiLogText.Info(result.Message));
                return;
            }

            using (contained)
            {
                var output = ReadContainedAsync(contained.Output, token);
                var error = ReadContainedAsync(contained.Error, token);
                await Task.WhenAll(output, error).ConfigureAwait(false);
                while (!contained.TryGetExitCode(out var exit))
                {
                    token.ThrowIfCancellationRequested();
                    await Task.Delay(50, token).ConfigureAwait(false);
                }

                contained.TryGetExitCode(out var code);
                foreach (var line in (await output.ConfigureAwait(false)).Split('\n'))
                {
                    if (line.Length == 0) continue;
                    SurSortieFreshclam(line.TrimEnd('\r'));
                    if (line.Contains("up-to-date", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("up to date", StringComparison.OrdinalIgnoreCase))
                        result.AlreadyUpToDate = true;
                }

                result.ExitCode = code;
                result.FinishedAt = DateTime.Now;
                result.Success = code is 0 or 1;
                result.Message = code switch
                {
                    0 => LocalizationService.GetString("Freshclam_SuccessUpdated"),
                    1 => LocalizationService.GetString("Freshclam_SuccessUpToDate"),
                    _ => LocalizationService.Format("Freshclam_ErrorExitCode", code)
                };
            }

            if (!result.Success)
                return;

            Func<string, bool> load = LoadIncomingDatabase;
#if OPTISCAN_TEST_HOOKS
            if (LoadIncomingForTests != null)
                load = LoadIncomingForTests;
#endif
            if (!FreshclamPublisher.TryPublish(incoming, _databaseDir, load, out var reason))
            {
                result.Success = false;
                result.Message = LocalizationService.Format("Freshclam_ErrorExitCode", 2);
                AppLogger.Warn("FreshclamUpdater", "Publication freshclam refusee : " + reason);
                return;
            }

            LastUpdateTime = DateTime.Now;
            DatabaseVersion = await GetLocalDatabaseVersionAsync().ConfigureAwait(false);
            result.Version = DatabaseVersion;
        }

        private static async Task<string> ReadContainedAsync(Microsoft.Win32.SafeHandles.SafeFileHandle handle, CancellationToken token)
        {
            using var stream = new FileStream(handle, FileAccess.Read, 4096, isAsync: false);
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false);
            return await reader.ReadToEndAsync(token).ConfigureAwait(false);
        }

        private bool LoadIncomingDatabase(string incoming)
        {
            var clamscan = Path.Combine(Path.GetDirectoryName(_freshclamExe) ?? string.Empty, "clamscan.exe");
            if (!File.Exists(clamscan))
                return false;

            var probe = Path.Combine(incoming, "optiscan-load-probe.txt");
            File.WriteAllText(probe, "optiscan");
            try
            {
                using var process = ScannerProcess.Start(new ScannerLaunch(clamscan, new[]
                {
                    "--database=" + incoming,
                    "--stdout",
                    "--no-summary",
                    probe,
                })
                {
                    ReadableDirectories = new[] { incoming },
                });
                if (!process.WaitForExitAsync(CancellationToken.None).Wait(TimeSpan.FromMinutes(2)))
                {
                    process.Kill();
                    return false;
                }

                return process.ExitCode is 0 or 1;
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("FreshclamUpdater", "Chargement de incoming", ex);
                return false;
            }
            finally
            {
                try { File.Delete(probe); } catch (Exception ignored) when (!ignored.IsFatal()) { }
            }
        }

        private static ProcessTrust CurrentTrust()
        {
#if OPTISCAN_TEST_HOOKS
            if (TrustForTests is { } forced)
                return forced;
#endif
            return ProcessTrustLevel.Current;
        }

        /// <summary>
        /// Un jeton de test remplace le jeton réel, y compris pour le refus d'une session élevée.
        /// Sans crochet, le refus reste celui de <see cref="ElevatedSessionGuard"/>.
        /// </summary>
        private static bool RefuseElevatedLaunch()
        {
#if OPTISCAN_TEST_HOOKS
            if (TrustForTests is { } forced)
                return forced == ProcessTrust.ElevatedAdministrator;
#endif
            return ElevatedSessionGuard.IsElevatedUserSession;
        }

#if OPTISCAN_TEST_HOOKS
        internal static ProcessTrust? TrustForTests { get; set; }
        internal static string? DatabaseDirForTests { get; set; }
        internal static Func<string, string, string, string, ClamdIsolation.ContainedScanner?>? StartFreshclamForTests { get; set; }
        internal static Func<string, bool>? LoadIncomingForTests { get; set; }
#endif

        private async Task<string> GetVersionFromProcessAsync()
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                var psi = new ProcessStartInfo
                {
                    FileName = _freshclamExe,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,  // drainer stderr pour éviter deadlock pipe
                    CreateNoWindow = true,
                    WorkingDirectory = Path.GetDirectoryName(_freshclamExe) ?? string.Empty,
                };
                psi.ArgumentList.Add("--version");
                var conf = EnsureConfExists();
                if (conf != null)
                    psi.ArgumentList.Add($"--config-file={conf}");
                using var proc = new Process
                {
                    StartInfo = psi,
                    EnableRaisingEvents = true
                };
                proc.Start();

                try
                {
                    // Lire stdout et stderr en parallèle pour éviter le deadlock pipe
                    var stdoutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
                    var stderrTask = proc.StandardError.ReadToEndAsync(cts.Token);

                    await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
                    await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);

                    var output = await stdoutTask.ConfigureAwait(false);
                    var m = Regex.Match(output, @"(?:ClamAV\s+[\d.]+/|version\s+)(\d{4,6})");
                    return m.Success ? m.Groups[1].Value : VersionDisplayHelper.UnknownLabel;
                }
                catch (OperationCanceledException)
                {
                    KillVersionProbe(proc);
                    return VersionDisplayHelper.UnknownLabel;
                }
            }
            catch (Exception ignored) when (!ignored.IsFatal()) { return VersionDisplayHelper.UnknownLabel; }
        }

        private static void KillVersionProbe(Process proc)
        {
            try
            {
                if (!proc.HasExited)
                    proc.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Debug("FreshclamUpdater", "Arrêt de freshclam --version : " + ex.Message);
            }
        }

        private bool HasUsableRootCert()
        {
            try
            {
                var p = Path.Combine(_effectiveCvdCertsDir, "clamav.crt");
                return Directory.Exists(_effectiveCvdCertsDir) && IsPinnedRootCert(p);
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return false;
            }
        }

        private async Task EnsureCodeSigningCertificatesPresentAsync(CancellationToken ct)
        {
            _effectiveCvdCertsDir = _certsDir;
            var bundled = Path.Combine(AppContext.BaseDirectory, "clamav", "certs", "clamav.crt");

            bool tryDeploy(string dir)
            {
                try
                {
                    Directory.CreateDirectory(dir);
                    var dest = Path.Combine(dir, "clamav.crt");
                    if (IsPinnedRootCert(dest))
                        return true;
                    if (IsPinnedRootCert(bundled))
                    {
                        File.Copy(bundled, dest, overwrite: true);
                        SurSortieFreshclam(LocalizationService.Format("Freshclam_LogCvdCert", dest));
                    }
                    return IsPinnedRootCert(dest);
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    AppLogger.Warn("FreshclamUpdater", $"tryDeploy {dir}", ex);
                    return false;
                }
            }

            if (tryDeploy(_certsDir))
                return;

            var fallback = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "optiSCAN", "clamav", "cvd-certs");

            if (!tryDeploy(fallback))
                await TryDownloadClamAvRootCertAsync(fallback, ct).ConfigureAwait(false);

            var fbCert = Path.Combine(fallback, "clamav.crt");
            if (IsPinnedRootCert(fbCert))
            {
                _effectiveCvdCertsDir = fallback;
                if (!string.Equals(_effectiveCvdCertsDir, _certsDir, StringComparison.OrdinalIgnoreCase))
                    SurSortieFreshclam(LocalizationService.Format("Freshclam_LogCvdCertsDir", _effectiveCvdCertsDir));
                return;
            }

            SurSortieFreshclam(UiLogText.Warn(LocalizationService.GetString("Freshclam_LogCvdCertMissing")));
        }

        /// <summary>
        /// SHA-256 du certificat racine de signature des CVD (<c>certs/clamav.crt</c>, introduit
        /// par ClamAV 1.5.0, tag <c>clamav-1.5.0</c>). C'est l'ancre de confiance de la chaîne de
        /// signature : il est vérifié à chaque usage, qu'il vienne de l'installation ou du réseau.
        /// </summary>
        internal const string ClamAvRootCertSha256 = "60200E4B4B1B1B7257BB4550487AEB142034341F3300A8526E77A3134A940E9D";

        internal static bool IsPinnedRootCert(string path)
        {
            try
            {
                if (!File.Exists(path) || new FileInfo(path).Length > 64 * 1024)
                    return false;
                return IsPinnedRootCert(File.ReadAllBytes(path));
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return false;
            }
        }

        internal static bool IsPinnedRootCert(byte[] content) =>
            System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                System.Security.Cryptography.SHA256.HashData(content),
                Convert.FromHexString(ClamAvRootCertSha256));

        private static async Task TryDownloadClamAvRootCertAsync(string destDir, CancellationToken ct)
        {
            try
            {
                Directory.CreateDirectory(destDir);
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(25) };
                http.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", ProductVersionInfo.HttpUserAgent);
                var bytes = await http.GetByteArrayAsync(ClamAvRootCertUri, ct).ConfigureAwait(false);
                if (!IsPinnedRootCert(bytes))
                {
                    AppLogger.Warn("FreshclamUpdater", "Certificat racine ClamAV téléchargé refusé : empreinte inattendue");
                    return;
                }
                var path = Path.Combine(destDir, "clamav.crt");
                await File.WriteAllBytesAsync(path, bytes, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("FreshclamUpdater", "TryDownloadClamAvRootCertAsync", ex);
            }
        }

        private void SurSortieFreshclam(string line)
            => UpdateOutput?.Invoke(this, line);
    }

    // ── DTO de résultat ────────────────────────────────────────────────────────────

    /// <summary>Résultat d'une mise à jour de signatures ClamAV.</summary>
    public class UpdateResult
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
        public string? Version { get; set; }
        public bool AlreadyUpToDate { get; set; }
        public int ExitCode { get; set; }
        public DateTime StartedAt { get; set; }
        public DateTime? FinishedAt { get; set; }
    }
}
