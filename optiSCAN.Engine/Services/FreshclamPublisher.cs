// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using optiSCAN.Platform;

namespace optiSCAN.Services;

/// <summary>
/// Publie vers la base vivante uniquement les fichiers que freshclam a deposes dans incoming.
/// Un refus laisse la base vivante inchangee.
/// </summary>
internal static class FreshclamPublisher
{
    internal const long MaxDatabaseBytes = 512L * 1024 * 1024;

    private static readonly HashSet<string> KnownNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "main.cvd", "main.cld",
        "daily.cvd", "daily.cld",
        "bytecode.cvd", "bytecode.cld",
    };

    internal static string IncomingDirectory(string liveDatabaseDir)
    {
        var parent = Path.GetDirectoryName(Path.GetFullPath(liveDatabaseDir))
            ?? throw new InvalidOperationException("Dossier de base vivant invalide.");
        return Path.Combine(parent, "incoming");
    }

    internal static bool IsKnownDatabaseName(string fileName) => KnownNames.Contains(fileName);

    /// <summary>
    /// Verifie incoming puis remplace chaque base connue de facon atomique.
    /// <paramref name="loadTest"/> recoit le dossier incoming et doit confirmer qu'un moteur le charge.
    /// </summary>
    internal static bool TryPublish(
        string incomingDir,
        string liveDir,
        Func<string, bool> loadTest,
        out string reason)
    {
        reason = string.Empty;
        try
        {
            if (!Directory.Exists(incomingDir) || PathReparse.ContainsNameSurrogate(incomingDir))
            {
                reason = "incoming absent ou reanalyse";
                return false;
            }

            var accepted = new List<string>();
            foreach (var path in Directory.EnumerateFiles(incomingDir))
            {
                var name = Path.GetFileName(path);
                var ext = Path.GetExtension(name);
                if (!ext.Equals(".cvd", StringComparison.OrdinalIgnoreCase)
                    && !ext.Equals(".cld", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (!IsKnownDatabaseName(name))
                {
                    reason = "nom de base refuse : " + name;
                    return false;
                }

                if (!IsPublishableFile(path, out reason))
                    return false;

                accepted.Add(path);
            }

            if (accepted.Count == 0)
            {
                reason = "aucune base a publier";
                return false;
            }

            if (!loadTest(incomingDir))
            {
                reason = "chargement de incoming refuse";
                return false;
            }

            Directory.CreateDirectory(liveDir);
            foreach (var source in accepted)
            {
                var dest = Path.Combine(liveDir, Path.GetFileName(source));
                var staging = dest + ".publishing";
                File.Copy(source, staging, overwrite: true);
                if (File.Exists(dest))
                    File.Replace(staging, dest, destinationBackupFileName: null);
                else
                    File.Move(staging, dest);
            }

            return true;
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            reason = ex.Message;
            return false;
        }
    }

    private static bool IsPublishableFile(string path, out string reason)
    {
        reason = string.Empty;
        if (PathReparse.ContainsNameSurrogate(path))
        {
            reason = "point de reanalyse refuse";
            return false;
        }

        var info = new FileInfo(path);
        if (!info.Exists || (info.Attributes & FileAttributes.Directory) != 0)
        {
            reason = "fichier regulier attendu";
            return false;
        }

        if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            reason = "point de reanalyse refuse";
            return false;
        }

        if (info.Length <= 0 || info.Length > MaxDatabaseBytes)
        {
            reason = "taille de base refusee";
            return false;
        }

        return true;
    }
}
