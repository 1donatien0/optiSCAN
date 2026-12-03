// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using optiSCAN.Platform;

namespace optiSCAN.Services;

/// <summary>Dossier de règles YARA inscriptible par la session, pas par Program Files.</summary>
internal static class YaraRulesLocation
{
    internal static string WritableDirectory
    {
        get
        {
            var local = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "optiSCAN",
                "rules");
            if (ProcessTrustLevel.Current != ProcessTrust.ElevatedAdministrator)
                return local;

            var elevated = TrustedRoot.ElevatedDirectory;
            return elevated == null
                ? InstallDirectory
                : SessionPaths.YaraRulesDirectory(ProcessTrust.ElevatedAdministrator, elevated, local);
        }
    }

    internal static string InstallDirectory =>
        Path.Combine(AppInstallPaths.ProcessBaseDirectory, "rules");

    internal static string ResolveWritable(string? explicitDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitDirectory))
            return explicitDirectory;

        if (ProcessTrustLevel.Current == ProcessTrust.ElevatedAdministrator && TrustedRoot.ElevatedDirectory == null)
            throw new InvalidOperationException("La racine élevée protégée est indisponible.");

        var writable = WritableDirectory;
        Directory.CreateDirectory(writable);
        TrySeedFromInstall(writable);
        return writable;
    }

    private static void TrySeedFromInstall(string writable)
    {
        try
        {
            if (Directory.EnumerateFiles(writable, "*.yar").Any())
                return;

            var installed = InstallDirectory;
            if (!Directory.Exists(installed))
                return;

            foreach (var file in Directory.EnumerateFiles(installed, "*.yar"))
            {
                var dest = Path.Combine(writable, Path.GetFileName(file));
                if (!File.Exists(dest))
                    File.Copy(file, dest, overwrite: false);
            }
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("YaraRules", "Copie initiale des règles", ex);
        }
    }
}
