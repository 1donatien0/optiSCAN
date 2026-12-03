// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using optiSCAN.Platform;

namespace optiSCAN.Services;

/// <summary>
/// Copies privées des contenus scannés depuis une poignée épinglée (IPC ou RTP).
/// Remplacer le fichier par son chemin après le contrôle ne change donc pas ce qui est analysé.
/// </summary>
internal static class ScanStaging
{
    /// <summary>Reserve de l'espace pour le système pendant la copie temporaire.</summary>
    private const long ReservedFreeSpaceBytes = 128L * 1024 * 1024;

    /// <summary>Plafond propre aux scans IPC synchrones (distinct du staging RTP).</summary>
    internal const long MaxIpcStagedBytes = 256L * 1024 * 1024;

    private const string FolderName = "scan-staging";

    /// <summary>
    /// SYSTEM : %ProgramData%\optiSCAN\scan-staging.
    /// Administrateur élevé : %ProgramData%\optiSCAN.Elevated\scan-staging.
    /// Utilisateur : dossier temporaire du compte.
    /// </summary>
    internal static string Root
    {
        get
        {
            var trust = ProcessTrustLevel.Current;
            var temp = Path.Combine(Path.GetTempPath(), "optiscan_" + FolderName);
            if (trust == ProcessTrust.ElevatedAdministrator)
            {
                var elevated = TrustedRoot.ElevatedDirectory
                    ?? throw new InvalidOperationException("La racine élevée protégée est indisponible.");
                return SessionPaths.ScanStagingDirectory(trust, OptiScanProgramData.DirectoryPath, elevated, temp);
            }

            if (trust == ProcessTrust.System)
            {
                if (!OptiScanProgramData.EnsureTrusted())
                    throw new InvalidOperationException("Le stockage sécurisé du scan SYSTEM est indisponible.");
                return SessionPaths.ScanStagingDirectory(trust, OptiScanProgramData.DirectoryPath, OptiScanProgramData.DirectoryPath, temp);
            }

            return temp;
        }
    }

    // Dossiers de copie en cours d'analyse, et ceux supprimés récemment (date de suppression).
    private static readonly ConcurrentDictionary<string, byte> ActiveDirectories = new(StringComparer.OrdinalIgnoreCase);
    private static readonly ConcurrentDictionary<string, DateTime> RecentlyDisposed = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan RecentlyDisposedWindow = TimeSpan.FromMinutes(2);
    private const int RecentlyDisposedPruneThreshold = 256;

    /// <summary>
    /// La protection temps réel ignore les copies faites par optiSCAN : celles en cours
    /// d'analyse, et les événements tardifs d'une copie déjà supprimée. Rien d'autre :
    /// le dossier de staging de l'utilisateur est dans %TEMP%, que la session peut écrire,
    /// et un préfixe ignoré y deviendrait une cachette pour un malware.
    /// </summary>
    internal static bool IsStagingPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;
        try
        {
            var full = Path.GetFullPath(path);
            var directory = Path.GetDirectoryName(full);
            if (string.IsNullOrEmpty(directory))
                return false;
            if (ActiveDirectories.ContainsKey(directory))
                return true;

            // Copie déjà analysée puis supprimée : seul un événement en retard peut encore la
            // désigner. Si un fichier existe de nouveau à cet endroit, il est analysé.
            return RecentlyDisposed.TryGetValue(directory, out var disposedAt)
                && DateTime.UtcNow - disposedAt < RecentlyDisposedWindow
                && !File.Exists(full)
                && !Directory.Exists(directory);
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            /* chemin invalide */
        }

        return false;
    }

    /// <summary>Âge au-delà duquel une copie d'analyse ne peut plus être en cours d'utilisation.</summary>
    internal static readonly TimeSpan StaleAge = TimeSpan.FromHours(2);

    /// <summary>
    /// Supprime les copies d'analyse laissées par un arrêt brutal (plantage, coupure) : elles
    /// gardaient des copies de fichiers malveillants et s'accumulaient. Sous SYSTEM, au-delà
    /// de 200 000 entrées, la reprise de ProgramData échouait et l'hôte refusait de démarrer.
    /// Seuls les dossiers anciens et inconnus de ce processus sont retirés (une analyse d'un
    /// autre processus du même compte peut être en cours). Rend le nombre de dossiers retirés.
    /// </summary>
    internal static int PurgeStale(TimeSpan? olderThan = null, string? rootOverride = null)
    {
        var removed = 0;
        try
        {
            var root = rootOverride ?? Root;
            if (PathReparse.IsNameSurrogate(root))
            {
                AppLogger.Warn("ScanStaging", "Nettoyage refusé : la racine est un point de réanalyse (" + root + ").");
                return 0;
            }

            if (!Directory.Exists(root))
                return 0;

            var cutoff = DateTime.UtcNow - (olderThan ?? StaleAge);
            var options = new EnumerationOptions
            {
                RecurseSubdirectories = false,
                AttributesToSkip = FileAttributes.ReparsePoint,
            };
            foreach (var directory in Directory.EnumerateDirectories(root, "*", options))
            {
                try
                {
                    var full = Path.GetFullPath(directory);
                    if (ActiveDirectories.ContainsKey(full))
                        continue;
                    var info = new DirectoryInfo(full);
                    if (info.CreationTimeUtc > cutoff || info.LastWriteTimeUtc > cutoff)
                        continue;
                    if (PathReparse.IsNameSurrogate(full))
                    {
                        Directory.Delete(full, recursive: false);
                        removed++;
                        continue;
                    }

                    Directory.Delete(full, recursive: true);
                    removed++;
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    AppLogger.Debug("ScanStaging", "Copie ancienne non supprimée : " + ex.Message);
                }
            }

            if (removed > 0)
                AppLogger.Info("ScanStaging", $"{removed} copie(s) d'analyse orpheline(s) supprimée(s).");
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("ScanStaging", "Nettoyage des copies d'analyse", ex);
        }

        return removed;
    }

    private static void Register(string directory) =>
        ActiveDirectories[Path.GetFullPath(directory)] = 0;

    private static void Unregister(string directory)
    {
        var full = Path.GetFullPath(directory);
        ActiveDirectories.TryRemove(full, out _);
        var now = DateTime.UtcNow;
        RecentlyDisposed[full] = now;
        if (RecentlyDisposed.Count > RecentlyDisposedPruneThreshold)
        {
            foreach (var entry in RecentlyDisposed)
            {
                if (now - entry.Value >= RecentlyDisposedWindow)
                    RecentlyDisposed.TryRemove(entry.Key, out _);
            }
        }
    }

    /// <summary>
    /// Copie <paramref name="source"/> dans un dossier propre au scan et rend son chemin.
    /// Le nom d'origine (extension comprise) est conservé : certaines signatures en dépendent.
    /// </summary>
    internal static StagedFile Stage(Stream source, string? originalName, long? expectedLength = null)
    {
        var directory = Path.Combine(Root, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        Register(directory);
        var path = Path.Combine(directory, SafeStagingName(originalName));

        try
        {
            if (expectedLength is null && source.CanSeek)
                expectedLength = source.Length - source.Position;
            if (expectedLength is < 0)
                throw new IOException("Taille source invalide pour le scan.");

            var volumeRoot = Path.GetPathRoot(directory);
            if (string.IsNullOrEmpty(volumeRoot))
                throw new IOException("Volume de staging introuvable.");

            var availableForStagingBytes = Math.Max(
                0, new DriveInfo(volumeRoot).AvailableFreeSpace - ReservedFreeSpaceBytes);
            if (expectedLength.HasValue && expectedLength.Value > availableForStagingBytes)
                throw new IOException("Espace disque insuffisant pour créer la copie d'analyse.");

            using var target = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[81920];
            long total = 0;
            int read;
            while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
            {
                total += read;
                if (total > availableForStagingBytes)
                    throw new IOException("La copie d'analyse dépasserait l'espace disponible réservé.");
                if (expectedLength.HasValue && total > expectedLength.Value)
                    throw new IOException("Le contenu source a grandi pendant sa copie de staging.");
                hash.AppendData(buffer, 0, read);
                target.Write(buffer, 0, read);
            }

            if (expectedLength.HasValue && total != expectedLength.Value)
                throw new IOException("Le contenu source a changé ou a été tronqué pendant sa copie de staging.");

            return new StagedFile(path, directory, Convert.ToHexString(hash.GetHashAndReset()));
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            TryDeleteDirectory(directory);
            throw;
        }

    }

    private const string FallbackStem = "content";

    /// <summary>
    /// Nom de la copie d'analyse : le nom d'origine quand il est sûr, sinon <c>content</c> suivi de
    /// l'extension d'origine (certaines signatures en dépendent).
    /// </summary>
    /// <remarks>
    /// Le nom vient du client du pipe, d'un fichier surveillé ou d'une clé USB. Sous Windows 10,
    /// <c>…\scan-staging\x\COM1.txt</c> désigne le port COM1 et non un fichier : le service SYSTEM
    /// y écrirait les octets du client (port série, imprimante LPT, console), et un <c>NUL</c>
    /// rendrait une copie vide, donc « propre ». Un tel nom se crée sur NTFS par un chemin
    /// <c>\\?\</c>. Sont aussi refusés les flux nommés (<c>:</c>), les caractères interdits par
    /// Windows et les noms réduits à des points.
    /// </remarks>
    internal static string SafeStagingName(string? originalName)
    {
        var name = Path.GetFileName((originalName ?? string.Empty).Replace('/', '\\').Split('\\')[^1]);
        name = name.TrimEnd('.', ' ');

        var extension = SafeExtension(name);
        if (string.IsNullOrWhiteSpace(name)
            || name.Length > 200
            || name.Any(c => c < 32 || "<>:\"/\\|?*".Contains(c))
            || name.Trim('.').Length == 0
            || IsReservedDeviceName(name))
            return FallbackStem + extension;

        return name;
    }

    /// <summary>Extension courte et alphanumérique, ou chaîne vide.</summary>
    private static string SafeExtension(string name)
    {
        var dot = name.LastIndexOf('.');
        if (dot <= 0 || dot == name.Length - 1)
            return string.Empty;
        var ext = name[(dot + 1)..];
        return ext.Length <= 16 && ext.All(char.IsAsciiLetterOrDigit) ? "." + ext : string.Empty;
    }

    private static readonly HashSet<string> ReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "COM\u00B9", "COM\u00B2", "COM\u00B3",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        "LPT\u00B9", "LPT\u00B2", "LPT\u00B3",
    };

    /// <summary>
    /// Nom de périphérique DOS, avec ou sans extension (<c>COM1</c>, <c>com1.txt</c>,
    /// <c>NUL .tar.gz</c>) : Windows ignore ce qui suit le premier point et les espaces finaux.
    /// </summary>
    internal static bool IsReservedDeviceName(string name)
    {
        var dot = name.IndexOf('.');
        var stem = (dot >= 0 ? name[..dot] : name).TrimEnd(' ');
        return ReservedDeviceNames.Contains(stem);
    }

    private static void TryDeleteDirectory(string directory)
    {
        try { Directory.Delete(directory, recursive: true); }
        catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Debug("ScanStaging", "Nettoyage : " + ex.Message); }
        finally { Unregister(directory); }
    }

    internal sealed class StagedFile : IDisposable
    {
        private readonly string _directory;

        internal StagedFile(string path, string directory, string sha256)
        {
            Path = path;
            _directory = directory;
            Sha256 = sha256;
        }

        public string Path { get; }
        public string Sha256 { get; }

        public void Dispose() => TryDeleteDirectory(_directory);
    }
}
