// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace optiSCAN.Platform;

/// <summary>
/// Établit une racine dont le propriétaire est SYSTEM ou Administrateurs et dont la DACL
/// protégée n'accorde que SYSTEM, les Administrateurs et le conteneur clamd. Tout autre
/// descripteur n'a jamais été produit par ce code : la racine est renommée
/// (<c>.untrusted-&lt;guid&gt;</c>), sans rien importer de son contenu. Les poignées déjà
/// ouvertes restent sur l'ancien objet.
/// </summary>
/// <remarks>
/// Prendre possession dans l'Explorateur met le compte personnel de l'administrateur comme
/// propriétaire, pas le groupe Administrateurs. La racine est alors renommée, quarantaine
/// comprise. Les fichiers restent dans le dossier renommé, récupérables à la main.
/// </remarks>
internal static class ProtectedDirectory
{
    internal const int MaxAttempts = 3;

    private const int ErrorAlreadyExists = 183;
    private const int ErrorInvalidOwner = 1307;
    private const int ErrorPrivilegeNotHeld = 1314;
    private const int ErrorInvalidSecurityDescr = 1338;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;

    private const uint FileReadData = 0x0001;
    private const uint FileReadAttributes = 0x0080;
    private const uint ReadControl = 0x00020000;
    private const uint ShareRead = 0x00000001;
    private const uint ShareWrite = 0x00000002;
    private const uint ShareDelete = 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FlagOpenReparsePoint = 0x00200000;
    private const uint FlagBackupSemantics = 0x02000000;
    private const uint OwnerSecurityInformation = 0x00000001;
    private const uint DaclSecurityInformation = 0x00000004;
    private const int SeFileObject = 1;

#if OPTISCAN_TEST_HOOKS
    /// <summary>
    /// Appelé après le renommage et avant <c>CreateDirectoryW</c>. Un test y recrée le
    /// dossier pour exercer la course. Absent d'une publication.
    /// </summary>
    internal static Action<string>? BetweenRenameAndCreate { get; set; }
#endif

    /// <summary>
    /// Même règle que <see cref="TrustedRoot"/> : propriétaire SYSTEM ou Administrateurs,
    /// DACL protégée, et seulement des ACE d'autorisation pour SYSTEM, les Administrateurs
    /// ou le conteneur clamd de cette racine. Le contrôle ne suit pas un point de réanalyse.
    /// </summary>
    internal static bool IsFullyTrusted(string path)
    {
        using var handle = OpenNoFollow(path, out _);
        if (handle == null || !TryReadSecurity(handle, out var descriptor, out var attributes))
            return false;
        if ((attributes & FileAttributes.ReparsePoint) != 0 || (attributes & FileAttributes.Directory) == 0)
            return false;
        return TryAcceptSecurity(descriptor, ReadContainerSid(path), out _);
    }

    /// <summary>Décrit pourquoi un descripteur de racine est refusé, ou vrai s'il est accepté.</summary>
    internal static bool TryAcceptSecurity(RawSecurityDescriptor descriptor, SecurityIdentifier? container, out string reason)
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        if (descriptor.Owner == null || (!descriptor.Owner.Equals(system) && !descriptor.Owner.Equals(admins)))
        {
            reason = "propriétaire de la racine refusé";
            return false;
        }

        if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 || descriptor.DiscretionaryAcl == null)
        {
            reason = "DACL de la racine non protégée";
            return false;
        }

        var sawSystem = false;
        var sawAdmins = false;
        foreach (GenericAce ace in descriptor.DiscretionaryAcl)
        {
            if (ace is not KnownAce allowed || allowed.AceType != AceType.AccessAllowed)
            {
                reason = "ACE inattendue sur la racine";
                return false;
            }

            var sid = allowed.SecurityIdentifier;
            if (sid.Equals(system))
            {
                if (!InheritableHere(allowed))
                {
                    reason = "l'ACE SYSTEM de la racine n'est pas héritable";
                    return false;
                }
                sawSystem = true;
                continue;
            }

            if (sid.Equals(admins))
            {
                if (!InheritableHere(allowed))
                {
                    reason = "l'ACE Administrateurs de la racine n'est pas héritable";
                    return false;
                }
                sawAdmins = true;
                continue;
            }

            if (container != null && sid.Equals(container))
                continue;

            reason = "ACE d'un tiers sur la racine";
            return false;
        }

        if (!sawSystem || !sawAdmins)
        {
            reason = "la racine n'accorde pas SYSTEM et Administrateurs";
            return false;
        }

        reason = string.Empty;
        return true;
    }

    internal static SecurityIdentifier? ReadContainerSid(string directory)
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

    private static bool InheritableHere(KnownAce ace)
    {
        var inherit = AceFlags.ContainerInherit | AceFlags.ObjectInherit;
        return (ace.AceFlags & AceFlags.InheritOnly) == 0 && (ace.AceFlags & inherit) == inherit;
    }

    /// <summary>Identifiant de fichier de l'entrée elle-même, pour prouver qu'un objet est neuf.</summary>
    internal static bool TryReadFileId(string path, out ulong fileId)
    {
        fileId = 0;
        using var handle = OpenNoFollow(path, out _);
        if (handle == null || !GetFileInformationByHandle(handle, out var info))
            return false;
        fileId = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
        return true;
    }

    /// <summary>
    /// Rend une racine pleinement de confiance au chemin demandé. <c>CreateDirectoryW</c> doit
    /// réussir : <c>ERROR_ALREADY_EXISTS</c> relance le renommage, sans jamais accepter le
    /// dossier apparu entre les deux. Au bout de <see cref="MaxAttempts"/>, échec fermé.
    /// </summary>
    internal static bool TryEstablish(string path, out string? renamedAside)
    {
        renamedAside = null;
        for (var attempt = 0; attempt < MaxAttempts; attempt++)
        {
            var kind = Classify(path);
            if (kind == EntryKind.Missing)
            {
                var error = CreateProtected(path);
                if (error == 0)
                    return true;
                if (error == ErrorAlreadyExists)
                    continue;
                return false;
            }

            if (kind == EntryKind.Reparse)
            {
                if (!OptiScanProgramData.TryDeleteNoFollow(path))
                    return false;
                continue;
            }

            if (kind != EntryKind.Directory)
                return false;
            if (IsFullyTrusted(path))
                return true;

            if (!TryRenameAside(path, out var renamed))
                return false;
            renamedAside = renamed;
            Journal("racine non fiable renommée : " + renamed);

#if OPTISCAN_TEST_HOOKS
            BetweenRenameAndCreate?.Invoke(path);
#endif
            var created = CreateProtected(path);
            if (created == 0)
                return true;
            if (created == ErrorAlreadyExists)
                continue;
            return false;
        }

        Journal("racine non établie après " + MaxAttempts + " essais : " + path);
        return false;
    }

    /// <summary>
    /// Supprime un fichier ou un lien déjà présent, sans le suivre. Faux si une poignée
    /// empêche la suppression : l'appelant ne doit alors rien écrire dans l'ancien objet.
    /// </summary>
    internal static bool TryRemoveExisting(string path)
    {
        var kind = Classify(path);
        if (kind == EntryKind.Missing)
            return true;
        return OptiScanProgramData.TryDeleteNoFollow(path) && Classify(path) == EntryKind.Missing;
    }

    /// <summary>
    /// Crée <paramref name="path"/> avec propriétaire Administrateurs et DACL protégée
    /// SYSTEM + Administrateurs. 0 si l'objet vient d'être créé, code Win32 sinon.
    /// </summary>
    internal static int CreateProtected(string path)
    {
        var parent = Path.GetDirectoryName(path);
        if (string.IsNullOrEmpty(parent) || !Directory.Exists(parent))
            return ErrorPathNotFound;

        var privileged = ProcessTrustLevel.Current is ProcessTrust.System or ProcessTrust.ElevatedAdministrator;
        EnablePrivilege("SeRestorePrivilege");
        EnablePrivilege("SeTakeOwnershipPrivilege");

        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(admins);
        security.AddAccessRule(new FileSystemAccessRule(
            system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

        var error = TryCreateDirectory(path, security);
        if (error == 0 || error == ErrorAlreadyExists)
            return error;

        // Le propriétaire du descripteur est refusé sans le privilège. Un jeton élevé a déjà
        // Administrateurs comme propriétaire par défaut : on réessaie avec la DACL seule.
        // Un compte standard ne crée pas de racine : le propriétaire par défaut serait lui-même.
        if (!privileged
            || error is not (ErrorInvalidOwner or ErrorPrivilegeNotHeld or ErrorInvalidSecurityDescr)
            || Classify(path) != EntryKind.Missing)
            return error;

        var daclOnly = new DirectorySecurity();
        daclOnly.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        daclOnly.AddAccessRule(new FileSystemAccessRule(
            system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        daclOnly.AddAccessRule(new FileSystemAccessRule(
            admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        return TryCreateDirectory(path, daclOnly);
    }

    private static bool TryRenameAside(string path, out string renamed)
    {
        renamed = "";
        var parent = Path.GetDirectoryName(path);
        var leaf = Path.GetFileName(Path.TrimEndingDirectorySeparator(path));
        if (string.IsNullOrEmpty(parent) || string.IsNullOrEmpty(leaf))
            return false;

        renamed = Path.Combine(parent, leaf + ".untrusted-" + Guid.NewGuid().ToString("N"));
        if (MoveFileEx(path, renamed, 0))
            return true;

        Journal("renommage impossible (" + Marshal.GetLastWin32Error() + ") : " + path);
        renamed = "";
        return false;
    }

    private enum EntryKind { Missing, Reparse, Directory, Other }

    private static EntryKind Classify(string path)
    {
        using var handle = OpenNoFollow(path, out var error);
        if (handle == null)
            return error is ErrorFileNotFound or ErrorPathNotFound ? EntryKind.Missing : EntryKind.Other;
        if (!GetFileInformationByHandle(handle, out var info))
            return EntryKind.Other;
        var attributes = (FileAttributes)info.FileAttributes;
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            return EntryKind.Reparse;
        if ((attributes & FileAttributes.Directory) != 0)
            return EntryKind.Directory;
        return EntryKind.Other;
    }

    private static int TryCreateDirectory(string path, DirectorySecurity security)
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
                return 0;
            return Marshal.GetLastWin32Error();
        }
        finally
        {
            Marshal.FreeHGlobal(descriptor);
        }
    }

    private static bool TryReadSecurity(SafeFileHandle handle, out RawSecurityDescriptor descriptor, out FileAttributes attributes)
    {
        descriptor = null!;
        attributes = 0;
        if (!GetFileInformationByHandle(handle, out var info))
            return false;
        attributes = (FileAttributes)info.FileAttributes;
        var requested = OwnerSecurityInformation | DaclSecurityInformation;
        if (GetSecurityInfo(handle, SeFileObject, requested, out _, out _, out _, out _, out var sd) != 0 || sd == IntPtr.Zero)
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

    private static SafeFileHandle? OpenNoFollow(string path, out int error)
    {
        var handle = CreateFile(
            path,
            FileReadData | FileReadAttributes | ReadControl,
            ShareRead | ShareWrite | ShareDelete,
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
        if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out var token))
            return;
        try
        {
            if (!LookupPrivilegeValue(null, name, out var luid))
                return;
            var privileges = new TokenPrivileges
            {
                PrivilegeCount = 1,
                Privileges = new LuidAndAttributes { Luid = luid, Attributes = 0x00000002 },
            };
            AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero);
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private static long _failureJournalNotBeforeTicks;

    private static void Journal(string reason)
    {
        var failure = reason.Contains("impossible", StringComparison.Ordinal)
            || reason.Contains("non établie", StringComparison.Ordinal);
        if (failure)
        {
            var now = DateTime.UtcNow.Ticks;
            if (now < Volatile.Read(ref _failureJournalNotBeforeTicks))
                return;
            // Une ligne par fenêtre : les appels suivants, tant que l'essai est en recul, se taisent.
            Volatile.Write(ref _failureJournalNotBeforeTicks, now + StorageRetry.DelayAfterFailure(1).Ticks);
        }

        var line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture)
            + " | WARN | ProtectedDirectory | " + reason;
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
            // Le refus reste celui du retour. Le journal ne doit pas le masquer.
        }
    }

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
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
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

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "MoveFileExW")]
    private static extern bool MoveFileEx(string existing, string destination, uint flags);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(
        string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleFileInformation information);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        SafeFileHandle handle, int objectType, uint securityInformation,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr token, bool disableAll, ref TokenPrivileges privileges, uint length, IntPtr previous, IntPtr returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
