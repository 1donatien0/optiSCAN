// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace optiSCAN.Platform;

/// <summary>Jeton d'authentification pour l'opération IPC <c>shutdown</c> (fichier ProgramData, ACL restreinte).</summary>
public static class ProtectionPipeShutdownToken
{
    public static string TokenFilePath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "optiSCAN",
        "ipc_shutdown.token");

    public static string Generate() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public static bool Validate(string? expected, string? provided)
    {
        if (string.IsNullOrEmpty(expected) || string.IsNullOrEmpty(provided))
            return false;

        var a = Encoding.UTF8.GetBytes(expected);
        var b = Encoding.UTF8.GetBytes(provided);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    public static void Persist(string token)
    {
        if (OperatingSystem.IsWindows() && !OptiScanProgramData.EnsureTrusted())
            return;
        var dir = Path.GetDirectoryName(TokenFilePath)!;
        Directory.CreateDirectory(dir);

        // L'ancien fichier, ou un lien posé à sa place, est supprimé sans être suivi.
        // CreateNew refuse de réécrire l'objet qu'une poignée tiendrait encore.
        if (!ProtectedDirectory.TryRemoveExisting(TokenFilePath))
            return;

        using (var stream = new FileStream(TokenFilePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            var bytes = Encoding.UTF8.GetBytes(token);
            stream.Write(bytes, 0, bytes.Length);
        }

        if (OperatingSystem.IsWindows())
            TryRestrictTokenFileAcl(TokenFilePath);
    }

    public static bool TryRead(out string? token)
    {
        token = null;
        try
        {
            if (!File.Exists(TokenFilePath))
                return false;
            token = File.ReadAllText(TokenFilePath, Encoding.UTF8).Trim();
            return !string.IsNullOrEmpty(token);
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    internal static void TryRestrictTokenFileAcl(string path)
    {
        if (!OperatingSystem.IsWindows())
            return;

        try
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            security.AddAccessRule(new FileSystemAccessRule(
                system,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                admins,
                FileSystemRights.FullControl,
                AccessControlType.Allow));

            new FileInfo(path).SetAccessControl(security);
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            /* ACL best effort — le jeton reste fonctionnel pour SYSTEM */
        }
    }
}
