// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace optiSCAN.Platform;

/// <summary>
/// Racine %ProgramData%\optiSCAN.Elevated de l'administrateur élevé.
/// Créée avec son descripteur, ou refusée telle quelle si elle existe déjà sans être de confiance.
/// La poignée reste ouverte sans partage de suppression : personne ne peut renommer ni supprimer la racine.
/// </summary>
public static class TrustedRoot
{
    private static readonly object Gate = new();
    private static readonly Dictionary<string, SafeFileHandle> Pins = new(StringComparer.OrdinalIgnoreCase);

    internal static string DefaultPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "optiSCAN.Elevated");

    /// <summary>Racine épinglée, ou null si elle n'est pas disponible. L'appelant échoue alors fermé.</summary>
    public static string? ElevatedDirectory
    {
        get
        {
            if (!OperatingSystem.IsWindows() || ProcessTrustLevel.Current != ProcessTrust.ElevatedAdministrator)
                return null;
            return TryOpen(DefaultPath);
        }
    }

    /// <summary>Ouvre ou crée <paramref name="path"/> et l'épingle. Null si la vérification échoue.</summary>
    internal static string? TryOpen(string path)
    {
        string full;
        try
        {
            full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            Journal("chemin de racine illisible : " + path);
            return null;
        }

        lock (Gate)
        {
            if (Pins.TryGetValue(full, out var pinned) && !pinned.IsInvalid && !pinned.IsClosed)
                return full;

            var handle = OpenNoFollow(full, out var error);
            if (handle == null && error is ErrorFileNotFound or ErrorPathNotFound)
            {
                if (ProcessTrustLevel.Current != ProcessTrust.ElevatedAdministrator)
                {
                    Journal("racine élevée indisponible sans jeton administrateur élevé : " + full);
                    return null;
                }

                CreateProtected(full, out _);
                handle = OpenNoFollow(full, out error);
            }

            if (handle == null)
            {
                Journal("racine élevée inaccessible (" + error + ") : " + full);
                return null;
            }

            if (!Verify(handle, full, out var reason))
            {
                handle.Dispose();
                Journal(reason);
                return null;
            }

            Pins[full] = handle;
            return full;
        }
    }

    /// <summary>Ferme la poignée d'un dossier de test pour pouvoir le supprimer.</summary>
    internal static void Release(string path)
    {
        string full;
        try
        {
            full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            return;
        }

        lock (Gate)
        {
            if (Pins.Remove(full, out var handle))
                handle.Dispose();
        }
    }

    private static bool CreateProtected(string path, out int error)
    {
        error = 0;
        var parent = Path.GetDirectoryName(path);
        if (string.IsNullOrEmpty(parent) || !Directory.Exists(parent))
        {
            error = ErrorPathNotFound;
            return false;
        }

        EnablePrivilege("SeRestorePrivilege");
        EnablePrivilege("SeTakeOwnershipPrivilege");

        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(admins);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(
            system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

        if (TryCreateDirectory(path, security, out error))
            return true;

        // Le propriétaire du descripteur est refusé sans le privilège. Un jeton élevé a déjà
        // Administrateurs comme propriétaire par défaut : on réessaie avec la DACL seule.
        if (error is not (ErrorInvalidOwner or ErrorPrivilegeNotHeld or ErrorInvalidSecurityDescr) || Directory.Exists(path))
            return false;

        var daclOnly = new DirectorySecurity();
        daclOnly.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        daclOnly.AddAccessRule(new FileSystemAccessRule(
            system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        daclOnly.AddAccessRule(new FileSystemAccessRule(
            admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        return TryCreateDirectory(path, daclOnly, out error);
    }

    private static bool TryCreateDirectory(string path, DirectorySecurity security, out int error)
    {
        var bytes = security.GetSecurityDescriptorBinaryForm();
        var descriptor = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, descriptor, bytes.Length);
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = descriptor,
                InheritHandle = false,
            };
            if (CreateDirectoryW(path, ref attributes))
            {
                error = 0;
                return true;
            }

            error = Marshal.GetLastWin32Error();
            return false;
        }
        finally
        {
            Marshal.FreeHGlobal(descriptor);
        }
    }

    private static bool Verify(SafeFileHandle handle, string expectedPath, out string reason)
    {
        if (!GetFileInformationByHandle(handle, out var info))
        {
            reason = "attributs illisibles : " + expectedPath;
            return false;
        }

        var attributes = (FileAttributes)info.FileAttributes;
        if ((attributes & FileAttributes.Directory) == 0)
        {
            reason = "la racine élevée n'est pas un dossier : " + expectedPath;
            return false;
        }

        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            reason = "la racine élevée est un point de réanalyse : " + expectedPath;
            return false;
        }

        var final = FinalPath(handle);
        if (final == null || !SamePath(expectedPath, final))
        {
            reason = "le chemin final de la racine élevée diffère de " + expectedPath;
            return false;
        }

        if (!ReadSecurity(handle, out var descriptor))
        {
            reason = "descripteur de sécurité illisible : " + expectedPath;
            return false;
        }

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        if (descriptor.Owner == null || (!descriptor.Owner.Equals(system) && !descriptor.Owner.Equals(admins)))
        {
            reason = "propriétaire de la racine élevée refusé : " + expectedPath;
            return false;
        }

        if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 || descriptor.DiscretionaryAcl == null)
        {
            reason = "DACL de la racine élevée non protégée : " + expectedPath;
            return false;
        }

        var container = ContainerSid(expectedPath);
        var sawSystem = false;
        var sawAdmins = false;
        foreach (GenericAce ace in descriptor.DiscretionaryAcl)
        {
            if (ace is not KnownAce allowed || allowed.AceType != AceType.AccessAllowed)
            {
                reason = "ACE inattendue sur la racine élevée : " + expectedPath;
                return false;
            }

            var sid = allowed.SecurityIdentifier;
            if (sid.Equals(system))
            {
                if (!InheritableHere(allowed))
                {
                    reason = "l'ACE SYSTEM de la racine élevée n'est pas héritable : " + expectedPath;
                    return false;
                }
                sawSystem = true;
                continue;
            }

            if (sid.Equals(admins))
            {
                if (!InheritableHere(allowed))
                {
                    reason = "l'ACE Administrateurs de la racine élevée n'est pas héritable : " + expectedPath;
                    return false;
                }
                sawAdmins = true;
                continue;
            }

            if (container != null && sid.Equals(container))
                continue;

            reason = "ACE d'un tiers sur la racine élevée : " + expectedPath;
            return false;
        }

        if (!sawSystem || !sawAdmins)
        {
            reason = "la racine élevée n'accorde pas SYSTEM et Administrateurs : " + expectedPath;
            return false;
        }

        reason = string.Empty;
        return true;
    }

    private static bool InheritableHere(KnownAce ace)
    {
        var inherit = AceFlags.ContainerInherit | AceFlags.ObjectInherit;
        return (ace.AceFlags & AceFlags.InheritOnly) == 0 && (ace.AceFlags & inherit) == inherit;
    }

    private static SecurityIdentifier? ContainerSid(string directory)
    {
        try
        {
            var file = Path.Combine(directory, "clamd-container.id");
            if (PathReparse.IsNameSurrogate(file) || !File.Exists(file))
                return null;
            var name = File.ReadAllText(file).Trim();
            if (!ClamdContainerName.IsValid(name))
                return null;
            return OptiScanProgramData.TryDeriveContainerSid(name);
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            return null;
        }
    }

    private static bool SamePath(string expected, string final)
    {
        var left = Path.TrimEndingDirectorySeparator(Path.GetFullPath(expected));
        var right = Path.TrimEndingDirectorySeparator(NormalizeFinalPath(final));
        return string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeFinalPath(string finalPath)
    {
        if (finalPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            return @"\\" + finalPath[8..];
        if (finalPath.StartsWith(@"\\?\", StringComparison.Ordinal))
            return finalPath[4..];
        return finalPath;
    }

    private static string? FinalPath(SafeFileHandle handle)
    {
        var buffer = new char[1024];
        var length = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Length, 0);
        if (length == 0)
            return null;
        if (length >= buffer.Length)
        {
            buffer = new char[length + 1];
            length = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Length, 0);
            if (length == 0 || length >= buffer.Length)
                return null;
        }

        return new string(buffer, 0, (int)length);
    }

    private static bool ReadSecurity(SafeFileHandle handle, out RawSecurityDescriptor descriptor)
    {
        descriptor = null!;
        var info = OwnerSecurityInformation | DaclSecurityInformation;
        if (GetSecurityInfo(handle, SeFileObject, info, out _, out _, out _, out _, out var sd) != 0 || sd == IntPtr.Zero)
            return false;
        try
        {
            var length = (int)GetSecurityDescriptorLength(sd);
            var bytes = new byte[length];
            Marshal.Copy(sd, bytes, 0, length);
            descriptor = new RawSecurityDescriptor(bytes, 0);
            return true;
        }
        finally
        {
            LocalFree(sd);
        }
    }

    private static void Journal(string reason)
    {
        var line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture)
            + " | WARN | TrustedRoot | " + reason;
        System.Diagnostics.Debug.WriteLine(line);
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "optiSCAN", "Logs");
            Directory.CreateDirectory(dir);
            File.AppendAllText(
                Path.Combine(dir, "optiscan-" + DateTime.Now.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) + ".log"),
                line + Environment.NewLine,
                Encoding.UTF8);
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            // Le refus reste celui du retour null. Le journal ne doit pas le masquer.
        }
    }

    private static SafeFileHandle? OpenNoFollow(string path, out int error)
    {
        // READ_CONTROL : GetSecurityInfo refuse la poignée sans ce droit, et la racine
        // serait alors toujours jugée illisible.
        var handle = CreateFile(
            path,
            FileReadData | FileReadAttributes | ReadControl,
            ShareRead | ShareWrite,
            IntPtr.Zero,
            OpenExisting,
            FlagOpenReparsePoint | FlagBackupSemantics,
            IntPtr.Zero);
        error = Marshal.GetLastWin32Error();
        if (!handle.IsInvalid)
            return handle;
        handle.Dispose();
        return null;
    }

    private static void EnablePrivilege(string name)
    {
        if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out var token))
            return;
        try
        {
            if (!LookupPrivilegeValue(null, name, out var luid))
                return;
            var privileges = new TokenPrivileges
            {
                PrivilegeCount = 1,
                Privileges = new LuidAndAttributes { Luid = luid, Attributes = SePrivilegeEnabled },
            };
            AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero);
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private const uint FileReadData = 0x0001;
    private const uint FileReadAttributes = 0x0080;
    private const uint ReadControl = 0x00020000;
    private const uint ShareRead = 0x1;
    private const uint ShareWrite = 0x2;
    private const uint OpenExisting = 3;
    private const uint FlagOpenReparsePoint = 0x00200000;
    private const uint FlagBackupSemantics = 0x02000000;
    private const uint SeFileObject = 1;
    private const uint OwnerSecurityInformation = 0x1;
    private const uint DaclSecurityInformation = 0x4;
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x2;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int ErrorInvalidOwner = 1307;
    private const int ErrorPrivilegeNotHeld = 1314;
    private const int ErrorInvalidSecurityDescr = 1338;

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public uint CreationTimeLow;
        public uint CreationTimeHigh;
        public uint LastAccessTimeLow;
        public uint LastAccessTimeHigh;
        public uint LastWriteTimeLow;
        public uint LastWriteTimeHigh;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LuidAndAttributes
    {
        public Luid Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public LuidAndAttributes Privileges;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateDirectoryW")]
    private static extern bool CreateDirectoryW(string path, ref SecurityAttributes securityAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string fileName,
        uint access,
        uint share,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleFileInformation info);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "GetFinalPathNameByHandleW")]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, [Out] char[] path, uint length, uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        SafeFileHandle handle,
        uint objectType,
        uint securityInfo,
        out IntPtr owner,
        out IntPtr group,
        out IntPtr dacl,
        out IntPtr sacl,
        out IntPtr securityDescriptor);

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr token,
        bool disableAll,
        ref TokenPrivileges newState,
        uint bufferLength,
        IntPtr previousState,
        IntPtr returnLength);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
