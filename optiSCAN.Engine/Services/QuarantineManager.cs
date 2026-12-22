// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Platform;
using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace optiSCAN.Services
{
    /// <summary>
    /// Quarantaine sécurisée :
    ///   - Chiffrement par fichier en AES-256-GCM (authentifié), en-tête OPTQ + nonce + tag.
    ///   - Clé maîtresse 256 bits stockée chiffrée par DPAPI (CurrentUser)
    ///   - Chaque fichier reçoit un nonce 96 bits aléatoire unique
    ///   - Le manifest est signé en HMAC-SHA256 — un manifest manipulé est rejeté
    ///
    /// Format des fichiers .quar (binaire) :
    ///   Magic:    4 octets   "OPTQ"
    ///   Version:  1 octet    0x02
    ///   Nonce:    12 octets
    ///   Tag:      16 octets  (GCM auth tag)
    ///   Cipher:   N octets   (taille = taille du fichier original)
    ///
    /// Format manifest.json :
    ///   { "Version": 2, "Hmac": "...base64...", "Entries": [...] }
    ///
    /// Pagination : <see cref="GetEntriesPaged"/> pour les grosses listes.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public class QuarantineManager : IThreatStore, IDisposable
    {
        // ── Constantes format ────────────────────────────────────────────────────
        private const byte FormatVersion = 0x02;
        private const byte RawBufferXorConstant = 0x5A;
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("OPTQ");
        private const int NonceSize = 12;
        private const int TagSize = 16;
        private const int HeaderSize = 4 + 1 + NonceSize + TagSize; // 33 octets

        /// <summary>Limite de taille fichier en quarantaine (plainte) pour éviter un pic RAM + OOM.</summary>
        private const long MaxQuarantinePlaintextBytes = 256L * 1024 * 1024;

        // ── Chemins ──────────────────────────────────────────────────────────────
        private readonly string _quarantineDir;
        private readonly string _manifestPath;
        private readonly string _keyPath;       // clé maîtresse chiffrée DPAPI

        // ── État ─────────────────────────────────────────────────────────────────
        private readonly byte[] _masterKey;     // 32 octets (déchiffrés en RAM)
        private readonly Action<string, byte[]>? _persistNewKey;
        private QuarantineDocument _doc;
        private readonly object _lock = new();
        private ActivityLogService? _activityLog;
        private readonly IUserPreferencesAccessor _prefs;
        private bool _resignLegacyManifest;
        private static readonly JsonSerializerOptions ManifestJson = new() { WriteIndented = true };

        // ── Construction ─────────────────────────────────────────────────────────

        public QuarantineManager(string? quarantineDir = null, IUserPreferencesAccessor? preferences = null)
            : this(quarantineDir, preferences, persistNewKey: null)
        {
        }

        /// <summary>
        /// <paramref name="persistNewKey"/> remplace l'écriture de la clé maîtresse dans les tests.
        /// Lever simule un échec DPAPI ou disque : la quarantaine démarre indisponible
        /// (<see cref="IsAvailable"/> faux) sans empêcher le reste du service de démarrer.
        /// </summary>
        internal QuarantineManager(
            string? quarantineDir,
            IUserPreferencesAccessor? preferences,
            Action<string, byte[]>? persistNewKey)
        {
            _persistNewKey = persistNewKey;
            _prefs = preferences ?? new DefaultUserPreferencesAccessor();

            string dir;
            try
            {
                dir = quarantineDir ?? DefaultDirectory();
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                // Le dossier du service peut échouer avant même la clé. L'hôte continue.
                AppLogger.Error("QuarantineManager", "Quarantaine indisponible : dossier non préparé", ex);
                var fallback = quarantineDir ?? Path.Combine(Path.GetTempPath(), "optiSCAN-quarantine-unavailable");
                _quarantineDir = fallback;
                _manifestPath = Path.Combine(fallback, "manifest.json");
                _keyPath = Path.Combine(fallback, ".key");
                _masterKey = Array.Empty<byte>();
                _doc = new QuarantineDocument();
                IsAvailable = false;
                return;
            }

            _quarantineDir = dir;
            _manifestPath = Path.Combine(dir, "manifest.json");
            _keyPath = Path.Combine(dir, ".key");

            try
            {
                EnsureDirectoryExists(_quarantineDir);
                _masterKey = LoadOrCreateMasterKey();
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                // Une clé non enregistrée ne doit chiffrer aucun fichier : il serait perdu au
                // prochain démarrage. L'hôte de protection continue sans quarantaine.
                AppLogger.Error("QuarantineManager", "Quarantaine indisponible : clé maîtresse non enregistrée", ex);
                _masterKey = Array.Empty<byte>();
                _doc = new QuarantineDocument();
                IsAvailable = false;
                return;
            }

            try
            {
                _doc = LoadManifest();
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                // Le manifeste est refusé, mais la clé est bonne : la quarantaine reste ouverte
                // pour les nouvelles opérations, sans charger une liste non fiable.
                AppLogger.Error("QuarantineManager", "Manifeste de quarantaine non chargé", ex);
                _doc = new QuarantineDocument();
            }
            if (_resignLegacyManifest)
            {
                lock (_lock)
                    SaveManifest();
                AppLogger.Info("QuarantineManager", "Manifeste de quarantaine re-signé au format indépendant de la langue.");
            }
            UpgradeSignedManifestVersion();
            RebaseRelocatedBlobs();
            _ = Task.Run(() =>
            {
                try { EnsureQuarantineBlobLayout(); }
                catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Error("QuarantineManager", "EnsureQuarantineBlobLayout failed", ex); }
            });
        }

        /// <summary>
        /// Dossier par défaut : celui de l'utilisateur, ou, pour le service SYSTEM,
        /// <c>%ProgramData%\optiSCAN\Quarantine</c> (voir <see cref="ServiceQuarantineStore"/>).
        /// </summary>
        internal static string DefaultDirectory()
        {
            if (ServiceQuarantineStore.IsServiceIdentity())
                return ServiceQuarantineStore.PrepareDirectory();

            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "optiSCAN", "Quarantine");
        }

        /// <summary>
        /// Le dossier a pu être déplacé (quarantaine du service reprise de l'ancien profil SYSTEM) :
        /// le manifeste garde l'ancien chemin des fichiers chiffrés. Une entrée dont le fichier
        /// manque mais dont le nom existe dans le dossier courant est rattachée à ce fichier.
        /// </summary>
        private void RebaseRelocatedBlobs()
        {
            var changed = 0;
            lock (_lock)
            {
                foreach (var entry in _doc.Entries)
                {
                    if (string.IsNullOrEmpty(entry.QuarantinePath) || File.Exists(entry.QuarantinePath))
                        continue;
                    var name = Path.GetFileName(entry.QuarantinePath);
                    if (string.IsNullOrEmpty(name))
                        continue;
                    var local = Path.Combine(_quarantineDir, name);
                    if (!File.Exists(local))
                        continue;
                    entry.QuarantinePath = local;
                    changed++;
                }

                if (changed > 0)
                {
                    SaveManifest();
                    AppLogger.Info("QuarantineManager", $"Quarantaine déplacée : {changed} entrée(s) rattachée(s) au dossier courant.");
                }
            }
        }

        /// <summary>
        /// Faux si la clé maîtresse n'a pas pu être chargée ni enregistrée : aucune mise en
        /// quarantaine n'est alors possible pour cette session, et la liste est vide.
        /// </summary>
        public bool IsAvailable { get; } = true;

        public void BindActivityLog(ActivityLogService activityLog) => _activityLog = activityLog;

        private volatile bool _disposed;

        private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

        /// <summary>Efface la clé maîtresse de la mémoire ; l'instance n'est plus utilisable.</summary>
        public void Dispose()
        {
            lock (_lock)
            {
                if (_disposed)
                    return;
                _disposed = true;
                CryptographicOperations.ZeroMemory(_masterKey);
            }
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Un manifeste signé d'une version antérieure garde sa signature (calculée sur les
        /// seules entrées) : seul le numéro de version est relevé. Un manifeste <b>non signé</b>
        /// n'est jamais re-signé, quelle que soit sa version : il est refusé par
        /// <see cref="LoadManifest"/>. Sinon, écrire un manifeste « v1 » sans HMAC suffisait à
        /// faire signer des entrées arbitraires (chemin d'origine, fichier chiffré, empreinte).
        /// </summary>
        private void UpgradeSignedManifestVersion()
        {
            if (string.IsNullOrEmpty(_doc.Hmac) || _doc.Version >= 2)
                return;

            _doc.Version = 2;
            SaveManifest();
        }

        // ── Clé maîtresse (DPAPI) ────────────────────────────────────────────────

        /// <summary>
        /// Charge la clé maîtresse chiffrée par DPAPI, ou en génère une nouvelle.
        /// DPAPI CurrentUser : seul l'utilisateur courant peut déchiffrer la clé,
        /// même un autre admin de la machine ne pourra pas l'utiliser.
        /// </summary>
        private byte[] LoadOrCreateMasterKey()
        {
            try
            {
                if (File.Exists(_keyPath))
                {
                    var encrypted = File.ReadAllBytes(_keyPath);
                    return ProtectedData.Unprotect(encrypted, optionalEntropy: null, DataProtectionScope.CurrentUser);
                }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                // Clé illisible (DPAPI indisponible un instant, profil chargé sans ses secrets,
                // fichier verrouillé) : une nouvelle clé est créée, mais l'ancienne est d'abord
                // conservée à part. Sans elle, toute la quarantaine existante serait perdue pour
                // de bon ; avec elle, elle reste récupérable.
                AppLogger.Error("QuarantineManager", "Lecture clé maîtresse impossible : ancienne clé conservée, nouvelle clé créée", ex);
                AtomicFile.PreserveAside(_keyPath, "unreadable");
                AtomicFile.PreserveAside(_manifestPath, "previous-key");
            }

            // Génération d'une clé 256 bits aléatoire et stockage chiffré DPAPI.
            var key = RandomNumberGenerator.GetBytes(32);
            try
            {
                var encrypted = ProtectedData.Protect(key, optionalEntropy: null, DataProtectionScope.CurrentUser);
                if (_persistNewKey != null)
                    _persistNewKey(_keyPath, encrypted);
                else
                    AtomicFile.WriteAllBytes(_keyPath, encrypted);

                // Sur Windows, on tente de marquer le fichier comme caché + system
                // pour éviter la curiosité utilisateur (best effort).
                try { File.SetAttributes(_keyPath, FileAttributes.Hidden | FileAttributes.System); }
                catch (Exception ignored) when (!ignored.IsFatal()) { /* best effort */ }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                CryptographicOperations.ZeroMemory(key);
                AppLogger.Error("QuarantineManager", "Persistance clé maîtresse échouée", ex);
                throw;
            }

            return key;
        }

        // ── Quarantaine ──────────────────────────────────────────────────────────

        bool IThreatStore.Quarantine(ThreatInfo threat) => Quarantine(threat, default);

        int IThreatStore.QuarantineAll(IEnumerable<ThreatInfo> threats) => QuarantineAll(threats, default);

        public bool Quarantine(ThreatInfo threat, Guid sourceSessionId = default, string? expectedSha256 = null)
            => Quarantine(threat, sourceSessionId, expectedSha256, ProcessTrustLevel.Current);

        /// <summary>
        /// Même opération, avec un niveau de confiance explicite. Les tests simulent SYSTEM
        /// sans élever le processus.
        /// </summary>
#if OPTISCAN_TEST_HOOKS
        /// <summary>Même tableau que celui alloué pour la quarantaine. Les tests vérifient qu'il est effacé.</summary>
        internal byte[]? ExposedPlaintext { get; private set; }

        /// <summary>Fait échouer la lecture après avoir rempli le tampon. Les tests le remettent à faux.</summary>
        internal bool ForceIncompleteRead { get; set; }

        /// <summary>Lève après la lecture. Les tests le remettent à faux.</summary>
        internal bool ThrowAfterRead { get; set; }
#endif

        internal bool Quarantine(ThreatInfo threat, Guid sourceSessionId, string? expectedSha256, ProcessTrust trust)
        {
            if (!IsAvailable)
            {
                AppLogger.Warn("QuarantineManager", $"Quarantaine indisponible, fichier laissé en place : {threat.FilePath}");
                return false;
            }

            SafePathDelete.QuarantineHandle? source = null;
            var committed = false;
            byte[]? plaintext = null;
            try
            {
                // 1. Un seul accès au fichier, de la lecture à la suppression : le nom ne peut
                //    pas être remplacé entre les deux (partage en lecture seule), et aucun
                //    dossier parent ne doit être une jonction ou un lien.
                source = SafePathDelete.OpenForQuarantine(threat.FilePath);
                if (source == null)
                {
                    if (File.Exists(threat.FilePath))
                        AppLogger.Warn("QuarantineManager",
                            $"Quarantaine refusée : fichier verrouillé, lien symbolique, lien physique, ou chemin via une jonction ({threat.FilePath})");
                    return false;
                }

                // Le parent a été lu sur sa poignée, sans course. Seuls SYSTEM, les Administrateurs
                // et TrustedInstaller ferment la quarantaine. Tout autre compte qui peut écrire,
                // ou un propriétaire qui n'est pas l'un de ces trois, l'ouvre.
                if (trust is ProcessTrust.System or ProcessTrust.ElevatedAdministrator)
                {
                    if (source.ParentWrite == SafePathDelete.ParentWriteDecision.DaclUnreadable)
                    {
                        AppLogger.Warn("QuarantineManager",
                            "DACL du dossier parent illisible, quarantaine refusée : " + threat.FilePath);
                        return false;
                    }

                    if (source.ParentWrite == SafePathDelete.ParentWriteDecision.PrivilegedOnly)
                    {
                        if (source.FileWrite == SafePathDelete.ParentWriteDecision.DaclUnreadable)
                        {
                            AppLogger.Warn("QuarantineManager",
                                "DACL du fichier illisible, quarantaine refusée : " + threat.FilePath);
                            return false;
                        }

                        if (source.FileWrite == SafePathDelete.ParentWriteDecision.PrivilegedOnly)
                        {
                            AppLogger.Warn("QuarantineManager",
                                "Quarantaine refusée, emplacement réservé à SYSTEM, aux Administrateurs et à TrustedInstaller, fichier laissé en place : " + threat.FilePath);
                            return false;
                        }
                    }
                }

                var id = Guid.NewGuid().ToString("N");
                var qPath = Path.Combine(_quarantineDir, id + ".quar");

                var len = source.Length;
                if (len > MaxQuarantinePlaintextBytes)
                {
                    AppLogger.Warn("QuarantineManager",
                        $"Fichier trop volumineux pour la quarantaine ({len} octets > {MaxQuarantinePlaintextBytes}) : {threat.FilePath}");
                    return false;
                }

                plaintext = new byte[len];
#if OPTISCAN_TEST_HOOKS
                ExposedPlaintext = plaintext;
                if (ForceIncompleteRead)
                {
                    if (plaintext.Length > 0)
                        plaintext[0] = 0x5A;
                    AppLogger.Warn("QuarantineManager", $"Lecture incomplète, quarantaine annulée : {threat.FilePath}");
                    return false;
                }
#endif
                if (!source.TryReadAll(plaintext))
                {
                    AppLogger.Warn("QuarantineManager", $"Lecture incomplète, quarantaine annulée : {threat.FilePath}");
                    return false;
                }
#if OPTISCAN_TEST_HOOKS
                if (ThrowAfterRead)
                    throw new InvalidOperationException("échec injecté après la lecture");
#endif

                // 2. Hash SHA-256 du plaintext (pour détecter une corruption à la
                //    restauration et tracer l'identité du fichier).
                var sha256 = SHA256.HashData(plaintext);
                if (expectedSha256 != null)
                {
                    byte[] expected;
                    try { expected = Convert.FromHexString(expectedSha256); }
                    catch (FormatException)
                    {
                        CryptographicOperations.ZeroMemory(plaintext);
                        return false;
                    }
                    if (expected.Length != sha256.Length || !CryptographicOperations.FixedTimeEquals(expected, sha256))
                    {
                        AppLogger.Warn("QuarantineManager", "Quarantaine refusée : le contenu a changé depuis l'analyse.");
                        CryptographicOperations.ZeroMemory(plaintext);
                        return false;
                    }
                }

                // Copie de sécurité faite à partir des octets lus, pas d'une seconde ouverture du chemin.
                if (_prefs.Current.BackupBeforeQuarantine)
                    ThreatRemediationService.TryCreateSafetyCopy(plaintext);

                // 3. Chiffrement AES-GCM avec nonce aléatoire unique.
                ThrowIfDisposed();
                var nonce = RandomNumberGenerator.GetBytes(NonceSize);
                var ciphertext = new byte[plaintext.Length];
                var tag = new byte[TagSize];

                using (var aes = new AesGcm(_masterKey, TagSize))
                {
                    aes.Encrypt(nonce, plaintext, ciphertext, tag);
                }

                // 4. Écriture du fichier quarantaine au format binaire versionné.
                using (var fs = new FileStream(qPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(Magic, 0, Magic.Length);
                    fs.WriteByte(FormatVersion);
                    fs.Write(nonce, 0, nonce.Length);
                    fs.Write(tag, 0, tag.Length);
                    fs.Write(ciphertext, 0, ciphertext.Length);
                    fs.Flush(flushToDisk: true);
                }

                // 5. Suppression du fichier original par le même accès (après écriture confirmée).
                //    Elle n'a lieu qu'à la fermeture : si le manifeste ne peut pas être
                //    enregistré, elle est annulée et l'original reste en place.
                if (!source.MarkForDelete())
                {
                    AppLogger.Warn("QuarantineManager",
                        $"Suppression originale refusée après quarantaine ({threat.FilePath})");
                    try { File.Delete(qPath); } catch (Exception ignored) when (!ignored.IsFatal()) { /* rollback blob */ }
                    return false;
                }

                lock (_lock)
                {
                    var entry = new QuarantineEntry
                    {
                        Id = id,
                        OriginalPath = threat.FilePath,
                        QuarantinePath = qPath,
                        VirusName = threat.VirusName,
                        QuarantinedAt = DateTime.Now,
                        // Taille réellement lue : celle de la menace vaut -1 quand le moteur
                        // n'a pas pu la relever (affichée « Inconnu » dans la quarantaine).
                        OriginalSize = len,
                        Sha256 = Convert.ToHexString(sha256),
                        SourceSessionId = sourceSessionId != Guid.Empty ? sourceSessionId : null,
                    };
                    _doc.Entries.Add(entry);
                    if (!TrySaveManifest())
                    {
                        _doc.Entries.Remove(entry);
                        source.CancelDelete();
                        try { File.Delete(qPath); } catch (Exception ignored) when (!ignored.IsFatal()) { /* best effort */ }
                        return false;
                    }
                    _activityLog?.RecordThreatQuarantined(entry, sourceSessionId);
                }

                // Fermeture : le fichier d'origine disparaît maintenant.
                committed = true;
                source.Dispose();
                threat.Status = ThreatStatus.Quarantined;
                threat.QuarantinePath = qPath;

                return true;
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Error("QuarantineManager", $"Quarantine échec ({threat.FilePath})", ex);
                return false;
            }
            finally
            {
                if (plaintext != null)
                    CryptographicOperations.ZeroMemory(plaintext);
                // Échec après le marquage : l'original ne doit pas disparaître sans entrée de quarantaine.
                if (!committed)
                    source?.CancelDelete();
                source?.Dispose();
            }
        }

        public int QuarantineAll(IEnumerable<ThreatInfo> threats, Guid sourceSessionId = default)
        {
            int count = 0;
            foreach (var t in threats)
                if (Quarantine(t, sourceSessionId)) count++;
            return count;
        }

        // ── Restauration ─────────────────────────────────────────────────────────

        public bool Restore(string quarantineId)
        {
            QuarantineEntry? entry;
            lock (_lock) { entry = _doc.Entries.Find(e => e.Id == quarantineId); }
            if (entry == null) return false;
            return RestoreToPath(entry, entry.OriginalPath);
        }

        public bool RestoreTo(string quarantineId, string destinationFolder)
        {
            QuarantineEntry? entry;
            lock (_lock) { entry = _doc.Entries.Find(e => e.Id == quarantineId); }
            if (entry == null) return false;

            try
            {
                // Le nom libre (« _restored ») est choisi à la création, sans écrasement.
                var destPath = Path.Combine(destinationFolder, entry.FileName);

                if (!IsResolvedPathUnderDirectory(destPath, destinationFolder))
                {
                    AppLogger.Warn("QuarantineManager",
                        $"RestoreTo: chemin hors dossier autorisé ({destPath})");
                    return false;
                }

                return RestoreToPath(entry, destPath);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("QuarantineManager", $"RestoreTo: {ex.Message}", ex);
                return false;
            }
        }

        private bool RestoreToPath(QuarantineEntry entry, string destination)
        {

            // Contrôle lexical d'abord ; le chemin réel est revérifié après création
            // (RestoreFileWriter) : une jonction dans le chemin ne peut pas rediriger l'écriture.
            string fullDest;
            try
            {
                fullDest = Path.GetFullPath(destination);
                if (IsSensitivePath(fullDest))
                {
                    AppLogger.Warn("QuarantineManager", $"Restauration refusée vers chemin sensible: {fullDest}");
                    return false;
                }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("QuarantineManager", $"Résolution chemin restauration: {destination}", ex);
                return false;
            }

            var plaintext = TryReadVerifiedPlaintext(entry);
            if (plaintext == null)
                return false;

            try
            {
                // Jamais d'écrasement : si le nom est pris, « nom_restored.ext », etc.
                IRestoreTarget? target = null;
                string? restoredPath = null;
                foreach (var candidate in ServiceQuarantineAdmin.CandidateNames(fullDest))
                {
                    target = RestoreFileWriter.TryCreate(candidate);
                    if (target != null)
                    {
                        restoredPath = candidate;
                        break;
                    }
                }

                if (target == null)
                {
                    AppLogger.Warn("QuarantineManager", $"Restauration impossible : création refusée ({PathRedaction.RedactPath(fullDest)})");
                    return false;
                }

                using (target)
                {
                    try
                    {
                        target.Stream.Write(plaintext, 0, plaintext.Length);
                        target.Stream.Flush();
                    }
                    catch (Exception ex) when (!ex.IsFatal())
                    {
                        // Fichier partiel supprimé par la même poignée ; l'entrée reste en quarantaine.
                        AppLogger.Warn("QuarantineManager", $"Écriture de la restauration ({entry.Id})", ex);
                        target.Discard();
                        return false;
                    }
                }

                // Restauré par décision de l'utilisateur : le temps réel de cette session ne le
                // remet pas aussitôt en quarantaine (même chemin, même contenu, 15 min).
                if (restoredPath != null)
                    RestoredContentGrace.Register(restoredPath, Convert.ToHexString(SHA256.HashData(plaintext)));
                return CompleteExternalRestore(entry);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        /// <summary>Vérifie que <paramref name="candidatePath"/> résolu reste sous <paramref name="destinationFolder"/>.</summary>
        internal static bool IsResolvedPathUnderDirectory(string candidatePath, string destinationFolder)
        {
            var root = Path.GetFullPath(destinationFolder);
            if (!root.EndsWith(Path.DirectorySeparatorChar))
                root += Path.DirectorySeparatorChar;

            var full = Path.GetFullPath(candidatePath);
            return full.StartsWith(root, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Refuse la restauration vers les emplacements système critiques (tests via InternalsVisibleTo).</summary>
        internal static bool IsSensitivePath(string fullPath)
        {
            // Chemin vide/blanc : non sensible (conserve le comportement d'origine
            // et évite que Path.GetFullPath ne lève sur une chaîne vide).
            if (string.IsNullOrWhiteSpace(fullPath))
                return false;

            string[] forbidden =
            {
                Environment.GetFolderPath(Environment.SpecialFolder.System),       // System32
                Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),    // SysWOW64
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),      // C:\Windows
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), // ProgramData
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            };

            // Comparaison par segment de chemin : « C:\WindowsApps » ne doit PAS être
            // considéré comme étant sous « C:\Windows ». On normalise et on exige soit
            // l'égalité exacte, soit un séparateur de répertoire après le préfixe.
            static string Normalize(string p) =>
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(p));

            // \\?\C:\Windows\… ou \\?\UNC\… : même chemin sans le préfixe, sinon la comparaison
            // par préfixe le laissait passer. Les autres formes (\\.\COM1, \\?\GLOBALROOT\…,
            // \\?\Volume{…}) ne désignent pas un fichier ordinaire : refusées.
            if (!TryStripWin32DevicePrefix(fullPath, out var plain))
                return true;

            var target = ExpandShortNames(Normalize(plain));
            foreach (var f in forbidden)
            {
                if (string.IsNullOrEmpty(f)) continue;
                var root = Normalize(f);
                if (target.Equals(root, StringComparison.OrdinalIgnoreCase)
                    || target.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Retire <c>\\?\</c> devant une lettre de lecteur ou <c>UNC\</c>. Faux pour toute autre
        /// forme de chemin de périphérique (<c>\\.\</c>, <c>\\?\GLOBALROOT</c>, volume par GUID).
        /// </summary>
        internal static bool TryStripWin32DevicePrefix(string path, out string plain)
        {
            plain = path;
            var p = path.Replace('/', '\\');
            if (p.StartsWith(@"\\.\", StringComparison.Ordinal) || p.StartsWith(@"\\??\", StringComparison.Ordinal)
                || p.StartsWith(@"\??\", StringComparison.Ordinal))
                return false;
            if (!p.StartsWith(@"\\?\", StringComparison.Ordinal))
                return true;

            var rest = p[4..];
            if (rest.StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase))
            {
                plain = @"\\" + rest[4..];
                return true;
            }
            if (rest.Length >= 3 && char.IsAsciiLetter(rest[0]) && rest[1] == ':' && rest[2] == '\\')
            {
                plain = rest;
                return true;
            }
            return false;
        }

        /// <summary>
        /// Développe les noms courts 8.3 (<c>C:\PROGRA~1</c>) de la partie existante du chemin, pour
        /// que la comparaison aux dossiers protégés porte sur les noms longs. Hors Windows : inchangé.
        /// </summary>
        private static string ExpandShortNames(string full)
        {
            if (!OperatingSystem.IsWindows() || !full.Contains('~'))
                return full;
            try
            {
                var existing = full;
                var tail = string.Empty;
                while (!string.IsNullOrEmpty(existing) && !Path.Exists(existing))
                {
                    tail = tail.Length == 0 ? Path.GetFileName(existing) : Path.Combine(Path.GetFileName(existing), tail);
                    existing = Path.GetDirectoryName(existing) ?? string.Empty;
                }
                if (string.IsNullOrEmpty(existing))
                    return full;

                var buffer = new char[32768];
                var length = optiSCAN.Native.NativeMethods.GetLongPathName(existing, buffer, buffer.Length);
                if (length == 0 || length > buffer.Length)
                    return full;
                var expanded = new string(buffer, 0, (int)length);
                return tail.Length == 0 ? expanded : Path.Combine(expanded, tail);
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return full;
            }
        }

        /// <summary>Déchiffre un fichier .quar en contenu clair.</summary>
        private byte[] DecryptQuarantineFile(string path)
        {
            ThrowIfDisposed();
            byte[] raw = ReadBlobBounded(path);

            // Seul le format OPTQ (AES-GCM, authentifié) est déchiffré ici. L'ancien format
            // (XOR sans MAC) n'est lu que par la migration, et seulement si son contenu
            // correspond à l'empreinte du manifeste signé.
            if (!IsV2QuarantineBlob(raw))
                throw new InvalidDataException("Format de quarantaine non authentifié (migration requise)");

            byte version = raw[4];
            if (version != FormatVersion)
                throw new InvalidDataException($"Version quarantaine inconnue : {version}");

            var nonce = new byte[NonceSize];
            var tag = new byte[TagSize];
            Array.Copy(raw, 5, nonce, 0, NonceSize);
            Array.Copy(raw, 5 + NonceSize, tag, 0, TagSize);

            int cipherLen = raw.Length - HeaderSize;
            var ciphertext = new byte[cipherLen];
            Array.Copy(raw, HeaderSize, ciphertext, 0, cipherLen);

            var plaintext = new byte[cipherLen];
            using (var aes = new AesGcm(_masterKey, TagSize))
            {
                aes.Decrypt(nonce, ciphertext, tag, plaintext);
            }
            return plaintext;
        }

        /// <summary>Au démarrage (arrière-plan) : aligne les fichiers du manifeste sur le format .quar attendu.</summary>
        private void EnsureQuarantineBlobLayout()
        {
            try
            {
                int filesUpdated = 0;
                // Copier la liste hors du lock pour éviter de bloquer d'autres opérations
                QuarantineEntry[] entries;
                lock (_lock)
                {
                    entries = _doc.Entries.ToArray();
                }

                foreach (var entry in entries)
                {
                    try
                    {
                        if (!File.Exists(entry.QuarantinePath))
                            continue;
                        var raw = ReadBlobBounded(entry.QuarantinePath);
                        if (IsV2QuarantineBlob(raw))
                            continue;

                        // Ancien format sans MAC : migré seulement si le manifeste signé
                        // en donne l'empreinte et qu'elle correspond.
                        var plaintext = DecryptWithoutQuarantineHeader(raw);
                        if (!HashMatches(plaintext, entry.Sha256))
                        {
                            AppLogger.Warn("QuarantineManager",
                                $"Migration blob legacy refusée (empreinte absente ou invalide) pour {entry.Id}");
                            CryptographicOperations.ZeroMemory(plaintext);
                            continue;
                        }

                        var blob = BuildV2QuarantineBlob(plaintext);
                        CryptographicOperations.ZeroMemory(plaintext);

                        // Lecture et chiffrement hors verrou ; l'écriture, elle, se fait sous le
                        // verrou et seulement si l'entrée existe encore : une suppression ou une
                        // restauration pendant la migration ne laisse pas de fichier orphelin.
                        lock (_lock)
                        {
                            if (!_doc.Entries.Contains(entry) || !File.Exists(entry.QuarantinePath))
                                continue;
                            AtomicFile.WriteAllBytes(entry.QuarantinePath, blob);
                        }
                        filesUpdated++;
                    }
                    catch (Exception ex) when (!ex.IsFatal())
                    {
                        AppLogger.Warn("QuarantineManager", $"Fichier quarantaine ({entry.Id})", ex);
                    }
                }

                if (filesUpdated > 0)
                {
                    lock (_lock)
                    {
                        SaveManifest();
                    }
                    AppLogger.Info("QuarantineManager",
                        $"Quarantaine : {filesUpdated} fichier(s) mis à jour.");
                }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("QuarantineManager", "Alignement stockage quarantaine", ex);
            }
        }

        /// <summary>Lit un fichier chiffré en refusant une taille supérieure au maximum admis en quarantaine.</summary>
        private static byte[] ReadBlobBounded(string path)
        {
            // Une seule ouverture, sans partage d'écriture : la taille contrôlée est celle du
            // fichier lu (pas de remplacement ni de croissance entre le contrôle et l'allocation).
            // Le partage en suppression est nécessaire : cette lecture tourne au démarrage, en
            // arrière-plan, et une purge ou une suppression du même fichier doit pouvoir aboutir
            // pendant qu'elle tient encore la poignée.
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            var length = fs.Length;
            if (length > MaxQuarantinePlaintextBytes + HeaderSize)
                throw new InvalidDataException($"Fichier de quarantaine trop volumineux ({length} octets)");
            var buffer = new byte[length];
            fs.ReadExactly(buffer);
            if (fs.ReadByte() != -1)
                throw new InvalidDataException("Fichier de quarantaine modifié pendant la lecture");
            return buffer;
        }

        /// <summary>Comparaison en temps constant d'un SHA-256 avec son écriture hexadécimale.</summary>
        internal static bool HashMatches(byte[] plaintext, string? expectedHex)
        {
            if (string.IsNullOrEmpty(expectedHex))
                return false;
            byte[] expected;
            try { expected = Convert.FromHexString(expectedHex); }
            catch (FormatException) { return false; }
            var actual = SHA256.HashData(plaintext);
            return expected.Length == actual.Length && CryptographicOperations.FixedTimeEquals(expected, actual);
        }

        private static bool IsV2QuarantineBlob(byte[] raw) =>
            raw.Length >= HeaderSize
            && raw[0] == Magic[0] && raw[1] == Magic[1]
            && raw[2] == Magic[2] && raw[3] == Magic[3];

        private static byte[] DecryptWithoutQuarantineHeader(byte[] raw)
        {
            var buffer = new byte[raw.Length];
            for (int i = 0; i < raw.Length; i++)
                buffer[i] = (byte)(raw[i] ^ RawBufferXorConstant);
            return buffer;
        }

        private byte[] BuildV2QuarantineBlob(byte[] plaintext)
        {
            ThrowIfDisposed();
            var nonce = RandomNumberGenerator.GetBytes(NonceSize);
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[TagSize];
            using (var aes = new AesGcm(_masterKey, TagSize))
                aes.Encrypt(nonce, plaintext, ciphertext, tag);

            var blob = new byte[HeaderSize + ciphertext.Length];
            Buffer.BlockCopy(Magic, 0, blob, 0, 4);
            blob[4] = FormatVersion;
            Buffer.BlockCopy(nonce, 0, blob, 5, NonceSize);
            Buffer.BlockCopy(tag, 0, blob, 5 + NonceSize, TagSize);
            Buffer.BlockCopy(ciphertext, 0, blob, HeaderSize, ciphertext.Length);
            return blob;
        }

        // ── Suppression / Purge ──────────────────────────────────────────────────

        public bool DeletePermanently(string quarantineId)
        {
            try
            {
                QuarantineEntry entry;
                bool sharedHash;
                lock (_lock)
                {
                    var index = _doc.Entries.FindIndex(e => e.Id == quarantineId);
                    if (index < 0) return false;
                    entry = _doc.Entries[index];
                    _doc.Entries.RemoveAt(index);
                    if (!TrySaveManifest())
                    {
                        _doc.Entries.Insert(index, entry);
                        return false;
                    }

                    _activityLog?.RecordQuarantineDeleted(entry);
                    sharedHash = _doc.Entries.Exists(e => string.Equals(e.Sha256, entry.Sha256, StringComparison.OrdinalIgnoreCase));
                }

                // Le manifeste ne cite plus l'entrée. Un fichier chiffré qui résiste reste
                // orphelin : aucune restauration n'est proposée, et l'entrée ne revient pas.
                try
                {
                    if (File.Exists(entry.QuarantinePath))
                        File.Delete(entry.QuarantinePath);
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    AppLogger.Warn("QuarantineManager", $"Fichier de quarantaine orphelin ({entry.Id})", ex);
                }

                // Supprimé définitivement : la copie de sécurité du même contenu part aussi.
                if (!sharedHash)
                    ThreatRemediationService.DeleteSafetyCopies(entry.Sha256);
                return true;
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("QuarantineManager", $"DeletePermanently ({quarantineId})", ex);
                return false;
            }
        }

        /// <summary>
        /// Supprime définitivement les entrées mises en quarantaine avant <paramref name="cutoff"/>
        /// (heure locale, comme <see cref="QuarantineEntry.QuarantinedAt"/>). Politique de
        /// conservation du service : voir <see cref="ServiceQuarantineStore.RetentionDays"/>.
        /// </summary>
        public int PurgeOlderThan(DateTime cutoff)
        {
            QuarantineEntry[] expired;
            lock (_lock) { expired = _doc.Entries.Where(e => e.QuarantinedAt < cutoff).ToArray(); }
            var count = 0;
            foreach (var entry in expired)
                if (DeletePermanently(entry.Id)) count++;
            return count;
        }

        public QuarantineEntry? FindEntry(string quarantineId)
        {
            lock (_lock) { return _doc.Entries.Find(e => e.Id == quarantineId); }
        }

        /// <summary>
        /// Déchiffre une entrée et vérifie son SHA-256, sans rien écrire. Sert à la restauration
        /// faite hors de ce processus (fichier créé sous le jeton de l'administrateur).
        /// </summary>
        internal byte[]? TryReadVerifiedPlaintext(QuarantineEntry entry)
        {
            try
            {
                if (File.Exists(entry.QuarantinePath))
                {
                    var plaintext = DecryptQuarantineFile(entry.QuarantinePath);
                    // AES-GCM authentifie déjà le contenu ; l'empreinte du manifeste lie en plus
                    // le fichier chiffré à son entrée.
                    if (string.IsNullOrEmpty(entry.Sha256) || HashMatches(plaintext, entry.Sha256))
                        return plaintext;
                    AppLogger.Warn("QuarantineManager", $"SHA-256 mismatch pour {entry.Id}");
                    CryptographicOperations.ZeroMemory(plaintext);
                }
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("QuarantineManager", $"Lecture de l'entrée {entry.Id}", ex);
            }

            // Fichier chiffré absent, illisible (clé perdue) ou altéré : copie de sécurité
            // du même contenu, si l'option était active, vérifiée par la même empreinte.
            var fallback = ThreatRemediationService.TryReadSafetyCopy(entry.Sha256);
            if (fallback != null)
                AppLogger.Info("QuarantineManager", $"Restauration de {entry.Id} depuis la copie de sécurité");
            return fallback;
        }

        /// <summary>Après une restauration écrite ailleurs : retire l'entrée et son fichier chiffré.</summary>
        internal bool CompleteExternalRestore(QuarantineEntry entry)
        {
            try
            {
                QuarantineEntry current;
                lock (_lock)
                {
                    var index = _doc.Entries.FindIndex(e => e.Id == entry.Id);
                    if (index < 0) return false;
                    current = _doc.Entries[index];
                    _doc.Entries.RemoveAt(index);
                    if (!TrySaveManifest())
                    {
                        _doc.Entries.Insert(index, current);
                        return false;
                    }

                    _activityLog?.RecordThreatRestored(current);
                }

                try
                {
                    if (File.Exists(current.QuarantinePath))
                        File.Delete(current.QuarantinePath);
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    AppLogger.Warn("QuarantineManager", $"Fichier de quarantaine orphelin ({current.Id})", ex);
                }

                return true;
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Warn("QuarantineManager", $"Fin de restauration ({entry.Id})", ex);
                return false;
            }
        }

        public int PurgeAll()
        {
            int count = 0;
            QuarantineEntry[] snapshot;
            lock (_lock) { snapshot = _doc.Entries.ToArray(); }
            foreach (var entry in snapshot)
                if (DeletePermanently(entry.Id)) count++;
            return count;
        }

        /// <summary>
        /// Fenêtre paginée sur les entrées — évite de copier toute la liste côté UI.
        /// </summary>
        public IReadOnlyList<QuarantineEntry> GetEntriesPaged(int offset, int count)
        {
            if (offset < 0) offset = 0;
            if (count <= 0)
                return Array.Empty<QuarantineEntry>();
            lock (_lock)
            {
                var list = _doc.Entries;
                if (offset >= list.Count)
                    return Array.Empty<QuarantineEntry>();
                var take = Math.Min(count, list.Count - offset);
                return list.GetRange(offset, take);
            }
        }

        /// <remarks>Copie : la liste interne change pendant les quarantaines et restaurations.</remarks>
        public IReadOnlyList<QuarantineEntry> GetEntries()
        {
            lock (_lock) { return _doc.Entries.ToArray(); }
        }

        /// <summary>Les <paramref name="count"/> entrées les plus récentes, sans copier tout le manifeste.</summary>
        internal IReadOnlyList<QuarantineEntry> GetNewestEntries(int count)
        {
            lock (_lock)
            {
                return _doc.Entries
                    .OrderByDescending(e => e.QuarantinedAt)
                    .Take(Math.Max(0, count))
                    .ToArray();
            }
        }

        public int Count
        {
            get { lock (_lock) { return _doc.Entries.Count; } }
        }

        public long TotalSize
        {
            get { lock (_lock) { return _doc.Entries.Sum(e => e.OriginalSize > 0 ? e.OriginalSize : 0); } }
        }

        // ── Manifest avec HMAC-SHA256 ────────────────────────────────────────────

        /// <summary>
        /// Charge le manifest en vérifiant la signature HMAC.
        /// Si la signature ne correspond pas, on log et on retourne un manifest vide
        /// — refus de charger un manifest manipulé.
        /// </summary>
        private QuarantineDocument LoadManifest()
        {
            return AtomicFile.ReadWithBackup(
                _manifestPath,
                json =>
                {
                    var doc = JsonSerializer.Deserialize<QuarantineDocument>(json) ?? new QuarantineDocument();

                    // Vérification HMAC : on recalcule sur la liste d'entries
                    // sérialisée canoniquement, et compare avec le HMAC stocké.
                    if (!string.IsNullOrEmpty(doc.Hmac))
                    {
                        var expected = ComputeHmac(doc.Entries);
                        var stored = Convert.FromBase64String(doc.Hmac);
                        if (!CryptographicOperations.FixedTimeEquals(stored, expected))
                        {
                            if (MatchesLegacyHmac(doc.Entries, stored))
                            {
                                // Signature d'une version antérieure, authentique : re-signée au
                                // nouveau format après le chargement.
                                _resignLegacyManifest = true;
                                return doc;
                            }
                            AppLogger.Fatal("QuarantineManager", "HMAC manifest invalide — refus de chargement");
                            KeepRejectedManifest(json);
                            throw new InvalidDataException("Manifest HMAC invalide");
                        }
                    }
                    else if (doc.Entries.Count > 0)
                    {
                        // Quelle que soit la version déclarée : un manifeste non signé n'est pas fiable.
                        AppLogger.Fatal("QuarantineManager", $"Manifeste sans HMAC (version {doc.Version}) — refus de chargement");
                        KeepRejectedManifest(json);
                        throw new InvalidDataException("Manifest unsigned");
                    }

                    return doc;
                },
                fallbackValue: new QuarantineDocument());
        }

        /// <summary>
        /// Un manifeste refusé n'est jamais chargé, mais il est gardé à part : le prochain
        /// enregistrement l'écraserait (puis son .bak), et avec lui la seule liste des fichiers
        /// chiffrés de la quarantaine.
        /// </summary>
        private void KeepRejectedManifest(string json)
        {
            try
            {
                var aside = _manifestPath + ".rejected-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture)
                    + "-" + Guid.NewGuid().ToString("N")[..8];
                File.WriteAllText(aside, json);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Error("QuarantineManager", "Copie du manifeste refusé impossible", ex);
            }
        }

        private bool TrySaveManifest()
        {
            try
            {
                _doc.Version = 2;
                _doc.Hmac = Convert.ToBase64String(ComputeHmac(_doc.Entries));

                var json = JsonSerializer.Serialize(_doc, ManifestJson);
                AtomicFile.WriteAllText(_manifestPath, json);
                return true;
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                AppLogger.Error("QuarantineManager", "SaveManifest", ex);
                return false;
            }
        }

        private void SaveManifest()
        {
            if (!TrySaveManifest())
                AppLogger.Warn("QuarantineManager", "SaveManifest ignoré (échec silencieux évité)");
        }

        /// <summary>
        /// Calcule le HMAC-SHA256 sur la sérialisation canonique des entries.
        /// La clé HMAC est dérivée de la clé maîtresse via HKDF (label différent
        /// pour ne pas réutiliser la même clé entre AES-GCM et HMAC).
        /// </summary>
        private byte[] ComputeHmac(List<QuarantineEntry> entries)
        {
            // Dérivation : HMAC-key = HKDF(_masterKey, "optiSCAN-manifest-hmac")
            var hmacKey = DeriveHmacKey();

            // Sérialisation canonique : on prend les entries sans le champ Hmac
            // pour éviter la circularité, dans un ordre stable.
            var canonical = JsonSerializer.Serialize(
                entries.OrderBy(e => e.Id, StringComparer.Ordinal).ToList());

            return ComputeHmacOver(hmacKey, canonical);
        }

        private static byte[] ComputeHmacOver(byte[] hmacKey, string canonical)
        {
            using var hmac = new HMACSHA256(hmacKey);
            var sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
            CryptographicOperations.ZeroMemory(hmacKey);
            return sig;
        }

        private byte[] DeriveHmacKey()
        {
            ThrowIfDisposed();
            return HKDF.DeriveKey(
                hashAlgorithmName: HashAlgorithmName.SHA256,
                ikm: _masterKey,
                outputLength: 32,
                salt: null,
                info: Encoding.ASCII.GetBytes("optiSCAN-manifest-hmac"));
        }

        /// <summary>
        /// Manifestes signés avant la correction : la sérialisation incluait <c>FileName</c> et
        /// <c>SizeDisplay</c>, ce dernier formaté dans la culture du moment. La signature est
        /// recalculée sous cette forme pour les cultures possibles ; si l'une correspond, le
        /// manifeste est authentique et sera re-signé au nouveau format.
        /// </summary>
        internal bool MatchesLegacyHmac(List<QuarantineEntry> entries, byte[] storedHmac)
        {
            var cultures = new[]
            {
                System.Globalization.CultureInfo.CurrentCulture,
                System.Globalization.CultureInfo.CurrentUICulture,
                System.Globalization.CultureInfo.InstalledUICulture,
                System.Globalization.CultureInfo.GetCultureInfo("fr-FR"),
                System.Globalization.CultureInfo.GetCultureInfo("en-US"),
                System.Globalization.CultureInfo.InvariantCulture,
            };
            var tried = new HashSet<string>(StringComparer.Ordinal);
            foreach (var culture in cultures)
            {
                var canonical = LegacyCanonicalJson(entries, culture);
                if (!tried.Add(canonical))
                    continue;
                var expected = ComputeHmacOver(DeriveHmacKey(), canonical);
                if (expected.Length == storedHmac.Length && CryptographicOperations.FixedTimeEquals(expected, storedHmac))
                    return true;
            }
            return false;
        }

        /// <summary>Reproduit octet pour octet la sérialisation des versions antérieures.</summary>
        internal static string LegacyCanonicalJson(List<QuarantineEntry> entries, System.Globalization.CultureInfo culture)
        {
            var sb = new StringBuilder("[");
            var first = true;
            foreach (var e in entries.OrderBy(e => e.Id, StringComparer.Ordinal))
            {
                var size = e.OriginalSize;
                var display = size >= 0
                    ? size < 1024 ? string.Format(culture, "{0} o", size)
                    : size < 1048576 ? string.Format(culture, "{0:F1} Ko", size / 1024.0)
                    : string.Format(culture, "{0:F1} Mo", size / 1048576.0)
                    : "Inconnu";
                var json = JsonSerializer.Serialize(e);
                if (!first)
                    sb.Append(',');
                first = false;
                sb.Append(json, 0, json.Length - 1)
                  .Append(",\"FileName\":").Append(JsonSerializer.Serialize(Path.GetFileName(e.OriginalPath)))
                  .Append(",\"SizeDisplay\":").Append(JsonSerializer.Serialize(display))
                  .Append('}');
            }
            return sb.Append(']').ToString();
        }

        private static void EnsureDirectoryExists(string dir)
        {
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
        }
    }

    // ── Document persisté ────────────────────────────────────────────────────────

    /// <summary>Container persisté du manifest (versionné + signé).</summary>
    public class QuarantineDocument
    {
        public int Version { get; set; } = 2;

        /// <summary>Signature HMAC-SHA256 base64 du contenu Entries.</summary>
        public string Hmac { get; set; } = string.Empty;

        public List<QuarantineEntry> Entries { get; set; } = new();
    }

    public class QuarantineEntry
    {
        public string Id { get; set; } = string.Empty;
        public string OriginalPath { get; set; } = string.Empty;
        public string QuarantinePath { get; set; } = string.Empty;
        public string VirusName { get; set; } = string.Empty;
        public DateTime QuarantinedAt { get; set; }
        public long OriginalSize { get; set; }

        /// <summary>Hash SHA-256 hex du fichier original (vérifié à la restauration).</summary>
        public string Sha256 { get; set; } = string.Empty;

        /// <summary>Session scan d'origine si connue (traçabilité Historique).</summary>
        /// <remarks>
        /// Omis du JSON quand il est absent : le HMAC du manifeste est calculé sur la
        /// sérialisation des entrées. Les entrées écrites par la version 1 n'ont pas ce
        /// champ ; l'écrire à <c>null</c> changeait l'empreinte, le manifeste v1 était
        /// refusé (« HMAC manifest invalide ») et la quarantaine v1 disparaissait.
        /// </remarks>
        [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        public Guid? SourceSessionId { get; set; }

        /// <remarks>
        /// Propriétés d'affichage : jamais sérialisées. Elles entraient dans le HMAC du manifeste,
        /// et <see cref="SizeDisplay"/> dépend de la culture (« 1,5 Ko » / « 1.5 KB ») : changer la
        /// langue de l'interface rendait le manifeste invalide et vidait la quarantaine.
        /// </remarks>
        [System.Text.Json.Serialization.JsonIgnore]
        public string FileName => Path.GetFileName(OriginalPath);

        [System.Text.Json.Serialization.JsonIgnore]
        public string SizeDisplay => OriginalSize >= 0
            ? optiSCAN.Localization.ByteSizeFormat.Format(OriginalSize)
            : optiSCAN.Localization.LocalizationService.GetString("Common_Unknown");
    }
}
