// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Text.Json.Nodes;
using optiSCAN.Localization;
using optiSCAN.Strings;

namespace optiSCAN.Services
{
    /// <summary>
    /// Récupère et installe les règles de détection comportementale depuis le dépôt public
    /// de référence YARA-Forge. Transparence totale vis-à-vis de l'utilisateur :
    /// l'intitulé affiché est "règles de détection" — pas de référence technique externe.
    ///
    /// Fonctionnement :
    ///   1. Interroge l'API GitHub pour la dernière version publiée.
    ///   2. Télécharge le paquet de règles (core — équilibre performance/couverture).
    ///   3. Extrait les fichiers .yar dans le dossier rules/ du projet.
    ///   4. Invalide le cache de règles compilées afin que le moteur les recharge au
    ///      prochain scan.
    ///   5. Expose EnableAutoUpdate() pour planifier des vérifications périodiques.
    /// </summary>
    public class YaraForgeUpdater : ISignatureUpdateCanceller, ISignatureAutoUpdateTarget
    {
        // ── Constantes ────────────────────────────────────────────────────────────

        private const string ApiUrl = YaraForgePackageIntegrity.TrustedReleaseApiUrl;
        private const string PackageName = "yara-forge-rules-core.zip";
        private const string ManifestFileName = ".optiscan-yara-manifest.json";
        private const string ManifestSignatureFileName = ".optiscan-yara-manifest.sig";
        private const string ManifestSequenceFileName = ".optiscan-yara-manifest-seq";

        private readonly string _rulesDirectory;
        private readonly string _compiledRulesPath;
        private readonly string _rulesMetaPath;

        private System.Threading.Timer? _autoTimer;
        private CancellationTokenSource? _currentCts;
        private readonly object _ctsLock = new();
        private readonly SemaphoreSlim _updateGate = new(1, 1);

        private static readonly HttpClient _http;

        // ── Initialisation statique ───────────────────────────────────────────────

        static YaraForgeUpdater()
        {
            _http = OptiscanHttp.CreateLongLived(TimeSpan.FromMinutes(10));
            _http.DefaultRequestHeaders.UserAgent.ParseAdd(ProductVersionInfo.HttpUserAgent);
        }

        // ── Événements et état ────────────────────────────────────────────────────

        /// <summary>Déclenché à chaque étape notable de la mise à jour.</summary>
        public event EventHandler<string>? UpdateOutput;

        /// <summary>Déclenché à la fin de la mise à jour (succès ou échec).</summary>
        public event EventHandler<RulesUpdateResult>? UpdateCompleted;

        public bool IsUpdating { get; private set; }
        public string? LastVersion { get; private set; }
        public DateTime? LastUpdateTime { get; private set; }

        // ── Constructeur ─────────────────────────────────────────────────────────

        public YaraForgeUpdater(string? rulesDir = null)
        {
            _rulesDirectory = YaraRulesLocation.ResolveWritable(rulesDir);
            _compiledRulesPath = Path.Combine(_rulesDirectory, "_compiled.yarc");
            _rulesMetaPath = Path.Combine(_rulesDirectory, ".optiscan-yara-meta.txt");
            LoadPersistedMeta();
        }

        /// <summary>True si au moins un fichier .yar est présent localement.</summary>
        public bool HasLocalRulesFiles()
        {
            try
            {
                return Directory.Exists(_rulesDirectory)
                    && Directory.GetFiles(_rulesDirectory, "*.yar").Length > 0;
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return false;
            }
        }

        /// <summary>Version du paquet YARA-Forge affichable (persistée sur disque).</summary>
        public string GetRulesPackVersionDisplay()
            => string.IsNullOrWhiteSpace(LastVersion) ? "—" : LastVersion!.Trim();

        /// <summary>Date de dernière mise à jour réussie des règles (persistée).</summary>
        public string GetRulesLastUpdateDisplay()
            => LastUpdateTime.HasValue
                ? LastUpdateTime.Value.ToString("g", CultureInfo.CurrentCulture)
                : "—";

        private void LoadPersistedMeta()
        {
            try
            {
                if (!File.Exists(_rulesMetaPath)) return;
                var lines = File.ReadAllLines(_rulesMetaPath);
                if (lines.Length >= 1 && !string.IsNullOrWhiteSpace(lines[0]))
                    LastVersion = lines[0].Trim();
                if (lines.Length >= 2
                    && DateTime.TryParse(lines[1], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var utc))
                    LastUpdateTime = utc.ToLocalTime();
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("YaraForgeUpdater", "LoadPersistedMeta", ex);
            }
        }

        private async Task<YaraForgeApprovedPackage> ResolveApprovedPackageAsync(CancellationToken token)
        {
            var lastSequence = ReadAcceptedSequence();
            try
            {
                var manifest = await DownloadBoundedAsync(YaraForgeManifest.ManifestUrl, token).ConfigureAwait(false);
                var signature = await DownloadBoundedAsync(YaraForgeManifest.SignatureUrl, token).ConfigureAwait(false);
                if (YaraForgeManifest.TryAccept(
                        manifest, signature, lastSequence, sequenceMustIncrease: true, LastVersion, DateTime.UtcNow, out var downloaded)
                    && downloaded != null)
                {
                    PersistAcceptedManifest(manifest, signature, downloaded.Sequence);
                    return downloaded;
                }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Debug("YaraForgeUpdater", "Manifeste YARA injoignable : " + ex.Message);
            }

            if (TryReadStoredManifest(lastSequence, out var stored) && stored != null)
                return stored;

            return YaraForgeManifest.PinnedPackage();
        }

        private async Task<byte[]> DownloadBoundedAsync(string url, CancellationToken token)
        {
            if (!YaraForgeManifest.IsAllowedManifestUrl(url))
                throw new InvalidOperationException("URL de manifeste refusée");
            using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            await using var body = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
            return await YaraForgePackageIntegrity.ReadBoundedAsync(body, 64 * 1024, token).ConfigureAwait(false);
        }

        private bool TryReadStoredManifest(long lastSequence, out YaraForgeApprovedPackage? package)
        {
            package = null;
            try
            {
                var manifestPath = Path.Combine(_rulesDirectory, ManifestFileName);
                var signaturePath = Path.Combine(_rulesDirectory, ManifestSignatureFileName);
                if (!File.Exists(manifestPath) || !File.Exists(signaturePath))
                    return false;
                var manifest = File.ReadAllBytes(manifestPath);
                var signature = File.ReadAllBytes(signaturePath);
                return YaraForgeManifest.TryAccept(
                    manifest, signature, lastSequence, sequenceMustIncrease: false, LastVersion, DateTime.UtcNow, out package);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Debug("YaraForgeUpdater", "Manifeste YARA local illisible : " + ex.Message);
                return false;
            }
        }

        private long ReadAcceptedSequence()
        {
            try
            {
                var path = Path.Combine(_rulesDirectory, ManifestSequenceFileName);
                if (!File.Exists(path))
                    return 0;
                return long.TryParse(File.ReadAllText(path).Trim(), out var sequence) && sequence > 0 ? sequence : 0;
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return 0;
            }
        }

        private void PersistAcceptedManifest(byte[] manifest, byte[] signature, long sequence)
        {
            try
            {
                Directory.CreateDirectory(_rulesDirectory);
                File.WriteAllBytes(Path.Combine(_rulesDirectory, ManifestFileName), manifest);
                File.WriteAllBytes(Path.Combine(_rulesDirectory, ManifestSignatureFileName), signature);
                File.WriteAllText(Path.Combine(_rulesDirectory, ManifestSequenceFileName), sequence.ToString());
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("YaraForgeUpdater", "Manifeste YARA non enregistré", ex);
            }
        }

        private void SavePersistedMeta()
        {
            try
            {
                if (string.IsNullOrWhiteSpace(LastVersion)) return;
                Directory.CreateDirectory(_rulesDirectory);
                var line2 = LastUpdateTime?.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture) ?? "";
                File.WriteAllText(_rulesMetaPath, LastVersion + "\n" + line2);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("YaraForgeUpdater", "SavePersistedMeta", ex);
            }
        }

        // ── Mise à jour automatique ───────────────────────────────────────────────

        /// <summary>
        /// Active les mises à jour automatiques des règles de détection.
        /// Par défaut : vérification quotidienne.
        /// </summary>
        public void EnableAutoUpdate(TimeSpan? interval = null)
        {
            var period = interval ?? TimeSpan.FromHours(24);
            _autoTimer?.Dispose();
            _autoTimer = new System.Threading.Timer(
                _ =>
                {
                    if (IsUpdating) return;
                    _ = Task.Run(async () =>
                    {
                        try { await UpdateAsync().ConfigureAwait(false); }
                        catch (OperationCanceledException) { /* annulé */ }
                        catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("YaraForgeUpdater", "Auto-update", ex); }
                    });
                },
                null,
                period,
                period);
        }

        /// <summary>Désactive les mises à jour automatiques.</summary>
        public void DisableAutoUpdate()
        {
            _autoTimer?.Dispose();
            _autoTimer = null;
        }

        /// <summary>Indique si le timer de mise à jour périodique est actif.</summary>
        public bool IsAutoUpdateEnabled => _autoTimer != null;

        /// <summary>
        /// Annule la mise à jour des règles en cours (interrompt téléchargement
        /// HTTP / extraction). Sans effet si aucune mise à jour n'est active.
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
        /// Vérifie et installe la dernière version des règles de détection.
        /// </summary>
        public async Task<RulesUpdateResult> UpdateAsync(
            IProgress<string>? progress = null,
            CancellationToken ct = default)
        {
            if (!_updateGate.Wait(0))
                return new RulesUpdateResult
                {
                    Success = false,
                    Message = LocalizationService.GetString("YaraForge_AlreadyRunning")
                };

            IsUpdating = true;
            var result = new RulesUpdateResult { StartedAt = DateTime.Now };

            // CTS lié au token externe : permet à CancelUpdate() d'interrompre
            // les opérations HTTP/I/O ci-dessous.
            var internalCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            lock (_ctsLock) { _currentCts = internalCts; }
            var token = internalCts.Token;

            try
            {
                // ── 1. Manifeste signé, sinon le paquet épinglé dans le binaire ─
                Report(progress, LocalizationService.GetString("SigUpd_VerifyingRules"));

                var approved = await ResolveApprovedPackageAsync(token).ConfigureAwait(false);
                var releaseApiUrl = approved.Sequence == 0
                    ? ApiUrl
                    : "https://api.github.com/repos/YARAHQ/yara-forge/releases/tags/" + approved.Tag;

                string releaseJson;
                try
                {
                    releaseJson = await _http.GetStringAsync(releaseApiUrl, token);
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    result.Success = false;
                    result.Message = LocalizationService.Format("YaraForge_ContactError", ex.Message);
                    return result;
                }

                var release = JsonNode.Parse(releaseJson);
                var tagName = release?["tag_name"]?.GetValue<string>() ?? LocalizationService.GetString("Common_Unknown");

                Report(progress, LocalizationService.Format("YaraForge_VersionAvailable", tagName));

                // Déjà à jour ?
                if (LastVersion != null && LastVersion == tagName)
                {
                    result.Success = true;
                    result.AlreadyUpToDate = true;
                    result.Message = LocalizationService.GetString("YaraForge_AlreadyUpToDate");
                    return result;
                }

                // ── 2. Localisation de l'asset ────────────────────────────────
                var assets = release?["assets"]?.AsArray();
                string? downloadUrl = null;
                JsonNode? packageAsset = null;

                if (assets != null)
                {
                    foreach (var asset in assets)
                    {
                        var name = asset?["name"]?.GetValue<string>() ?? string.Empty;
                        if (name.Equals(PackageName, StringComparison.OrdinalIgnoreCase))
                        {
                            downloadUrl = asset?["browser_download_url"]?.GetValue<string>();
                            packageAsset = asset;
                            break;
                        }
                    }
                }

                if (string.IsNullOrEmpty(downloadUrl))
                {
                    result.Success = false;
                    result.Message = LocalizationService.GetString("YaraForge_PackageNotFound");
                    return result;
                }

                // Release, asset, taille et SHA-256 doivent tous correspondre à l'allowlist locale.
                if (!YaraForgePackageIntegrity.TryGetApprovedDigest(
                        approved, tagName, PackageName, packageAsset, out var expectedSize, out var expectedSha256)
                    || !YaraForgePackageIntegrity.IsAllowedDownloadUrl(downloadUrl, tagName, PackageName, approved.Tag))
                {
                    result.Success = false;
                    result.Message = LocalizationService.GetString("YaraForge_IntegrityError");
                    AppLogger.Warn("YaraForgeUpdater", "Asset YARA-Forge sans empreinte SHA-256 ou URL inattendue : refusé");
                    return result;
                }

                // ── 3. Téléchargement ─────────────────────────────────────────
                Report(progress, LocalizationService.GetString("YaraForge_Downloading"));

                byte[] zipBytes;
                try
                {
                    using var response = await _http.GetAsync(downloadUrl, HttpCompletionOption.ResponseHeadersRead, token);
                    response.EnsureSuccessStatusCode();
                    await using var body = await response.Content.ReadAsStreamAsync(token);
                    zipBytes = await YaraForgePackageIntegrity.ReadBoundedAsync(
                        body, YaraForgePackageIntegrity.MaxPackageBytes, token);
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    result.Success = false;
                    result.Message = LocalizationService.Format("YaraForge_DownloadError", ex.Message);
                    return result;
                }

                if (!YaraForgePackageIntegrity.Validate(zipBytes, expectedSize, expectedSha256))
                {
                    result.Success = false;
                    result.Message = LocalizationService.GetString("YaraForge_IntegrityError");
                    AppLogger.Warn("YaraForgeUpdater", "Intégrité du paquet YARA-Forge refusée");
                    return result;
                }

                // ── 4. Extraction (I/O synchrone, centaines de fichiers) ─────
                // Hors thread UI : UpdateAsync peut reprendre le dispatcher (ConfigureAwait(true))
                // depuis MainWindow — extraire ici bloquait l'interface plusieurs secondes.
                Report(progress, LocalizationService.GetString("YaraForge_Installing"));

                if (!Directory.Exists(_rulesDirectory))
                    Directory.CreateDirectory(_rulesDirectory);

                var rulesDir = _rulesDirectory;
                var compiledPath = _compiledRulesPath;
                int installed = await Task.Run(
                    () => InstallYarPackageFromZipBytes(zipBytes, rulesDir, compiledPath, token),
                    token).ConfigureAwait(false);

                if (installed < 0)
                {
                    result.Success = false;
                    result.Message = LocalizationService.GetString("YaraForge_IntegrityError");
                    AppLogger.Warn("YaraForgeUpdater", "Installation incomplète : la version n'est pas enregistrée");
                    return result;
                }

                // ── 5. Résultat ───────────────────────────────────────────────
                LastVersion = tagName;
                LastUpdateTime = DateTime.Now;
                SavePersistedMeta();

                result.Success = true;
                result.Version = tagName;
                result.FilesInstalled = installed;
                result.Message = installed > 0
                    ? LocalizationService.Format("YaraForge_UpdateOk", installed, tagName)
                    : LocalizationService.GetString("YaraForge_NoNewFiles");

                Report(progress, result.Message);
            }
            catch (OperationCanceledException)
            {
                result.Success = false;
                result.Message = LocalizationService.GetString("YaraForge_Cancelled");
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                result.Success = false;
                result.Message = LocalizationService.Format("YaraForge_Error", ex.Message);
            }
            finally
            {
                lock (_ctsLock)
                {
                    if (ReferenceEquals(_currentCts, internalCts))
                        _currentCts = null;
                }
                internalCts.Dispose();
                IsUpdating = false;
                _updateGate.Release();
                result.FinishedAt = DateTime.Now;
                UpdateCompleted?.Invoke(this, result);
            }

            return result;
        }

        /// <summary>Réserve le créneau de mise à jour pour un test d'appels simultanés.</summary>
        internal bool TryHoldUpdateGateForTests() => _updateGate.Wait(0);

        internal void ReleaseUpdateGateForTests() => _updateGate.Release();

        /// <summary>
        /// Extraction synchrone du ZIP — doit tourner sur un thread pool (<see cref="Task.Run"/>)
        /// pour ne pas bloquer le dispatcher WPF.
        /// </summary>
        private static int InstallYarPackageFromZipBytes(
            byte[] zipBytes,
            string rulesDirectory,
            string compiledRulesPath,
            CancellationToken ct)
        {
            // Extraction dans un dossier temporaire voisin : un paquet refusé (plafond, nom
            // invalide) n'installe rien ; sinon les règles remplacent les anciennes une à une.
            var staging = Path.Combine(
                Path.GetDirectoryName(Path.GetFullPath(rulesDirectory).TrimEnd(Path.DirectorySeparatorChar)) ?? rulesDirectory,
                "rules.staging-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(staging);
            int installed;
            try
            {
                using (var ms = new MemoryStream(zipBytes, writable: false))
                using (var archive = new ZipArchive(ms, ZipArchiveMode.Read))
                    YaraForgePackageIntegrity.ExtractRules(archive, staging, ct);

                if (!TryPublishStagedRules(staging, rulesDirectory, out installed))
                    return -1;
            }
            finally
            {
                try { Directory.Delete(staging, recursive: true); }
                catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Debug("YaraForgeUpdater", "Nettoyage du dossier temporaire : " + ex.Message); }
            }

            try
            {
                if (File.Exists(compiledRulesPath))
                    File.Delete(compiledRulesPath);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("YaraForgeUpdater", "Suppression du cache .yarc compilé", ex);
            }

            return installed;
        }

        /// <summary>
        /// Copie d'abord chaque règle à côté de sa destination. Le remplacement n'a lieu
        /// que si toutes les copies ont réussi ; sinon les fichiers en place restent et
        /// l'appelant ne doit pas enregistrer la version.
        /// </summary>
        internal static bool TryPublishStagedRules(string stagingDirectory, string rulesDirectory, out int installed)
        {
            installed = 0;
            var files = Directory.EnumerateFiles(stagingDirectory, "*.yar").ToArray();
            if (files.Length == 0)
                return true;

            Directory.CreateDirectory(rulesDirectory);
            var pending = new List<string>(files.Length);
            try
            {
                foreach (var file in files)
                {
                    var dest = Path.Combine(rulesDirectory, Path.GetFileName(file));
                    var temporary = dest + ".optiscan-new";
                    File.Copy(file, temporary, overwrite: true);
                    pending.Add(temporary);
                }

                foreach (var temporary in pending)
                {
                    var dest = temporary[..^".optiscan-new".Length];
                    File.Move(temporary, dest, overwrite: true);
                }

                installed = files.Length;
                pending.Clear();
                return true;
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("YaraForgeUpdater", "Publication des règles incomplète", ex);
                foreach (var temporary in pending)
                {
                    try { if (File.Exists(temporary)) File.Delete(temporary); }
                    catch (Exception ignored) when (!ignored.IsFatal()) { /* le fichier temporaire reste */ }
                }
                installed = 0;
                return false;
            }
        }

        // ── Helpers ───────────────────────────────────────────────────────────────

        private void Report(IProgress<string>? progress, string message)
        {
            // Si un IProgress est branché (ex. MAJ manuelle depuis MainWindow), ne pas
            // doubler avec UpdateOutput — sinon deux flux AppendSignatureLog saturent le dispatcher.
            if (progress != null)
                progress.Report(message);
            else
                UpdateOutput?.Invoke(this, message);
        }
    }

    // ── DTO résultat ──────────────────────────────────────────────────────────────

    public class RulesUpdateResult
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
        public string? Version { get; set; }
        public int FilesInstalled { get; set; }
        public bool AlreadyUpToDate { get; set; }
        public DateTime StartedAt { get; set; }
        public DateTime? FinishedAt { get; set; }

        public TimeSpan Duration =>
            FinishedAt.HasValue ? FinishedAt.Value - StartedAt : TimeSpan.Zero;
    }
}
