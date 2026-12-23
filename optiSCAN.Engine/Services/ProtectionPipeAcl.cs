// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace optiSCAN.Services;

/// <summary>Crée un pipe nommé avec ACL (SYSTEM, Administrateurs, utilisateurs authentifiés).</summary>
[SupportedOSPlatform("windows")]
internal static class ProtectionPipeAcl
{
    private const uint PipeAccessDuplex = 0x00000003;
    private const uint FileFlagOverlapped = 0x40000000;
    private const uint FileFlagFirstPipeInstance = 0x00080000;
    private const uint PipeTypeByte = 0x00000000;
    private const uint PipeWait = 0x00000000;
    private const uint PipeRejectRemoteClients = 0x00000008;
    private const uint PipeUnlimitedInstances = 255;

    internal static NamedPipeServerStream CreateListeningStream(string pipeName, bool firstInstance)
    {
        var security = BuildPipeSecurity();
        var sdBytes = security.GetSecurityDescriptorBinaryForm();
        var sdPtr = Marshal.AllocHGlobal(sdBytes.Length);

        try
        {
            Marshal.Copy(sdBytes, 0, sdPtr, sdBytes.Length);
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = sdPtr,
                InheritHandle = false,
            };

            var openMode = PipeAccessDuplex | FileFlagOverlapped;
            if (firstInstance)
                openMode |= FileFlagFirstPipeInstance;

            var handle = CreateNamedPipe(
                @"\\.\pipe\" + pipeName,
                openMode,
                PipeTypeByte | PipeWait | PipeRejectRemoteClients,
                PipeUnlimitedInstances,
                4096,
                4096,
                0,
                ref attributes);

            if (handle.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
        }
        finally
        {
            Marshal.FreeHGlobal(sdPtr);
        }
    }

    /// <summary>Ce qui tient le nom du pipe quand l'hôte ne peut pas créer sa première instance.</summary>
    internal enum NameHolder
    {
        /// <summary>Aucun serveur : le nom est libre (il l'a été entre-temps).</summary>
        None,

        /// <summary>Un serveur tient le nom mais n'a pas pu être identifié (instances occupées, accès refusé).</summary>
        Unidentified,

        /// <summary>Le serveur est l'hôte lui-même ou un binaire optiSCAN de confiance : rien n'est fait.</summary>
        Trusted,

        /// <summary>Serveur étranger arrêté : le nom est libéré.</summary>
        Evicted,

        /// <summary>Serveur étranger identifié, mais son arrêt a été refusé (processus protégé).</summary>
        EvictionFailed,
    }

    /// <summary>
    /// Reprend le nom du pipe à un serveur étranger (#108). Un nom de pipe ne porte aucune ACL
    /// avant sa création : tout processus local peut le prendre pendant que l'hôte redémarre, et
    /// <c>FILE_FLAG_FIRST_PIPE_INSTANCE</c> fait alors échouer l'hôte indéfiniment. L'hôte se
    /// connecte en client, au niveau Identification (le serveur étranger ne peut pas usurper le
    /// jeton SYSTEM de l'hôte), lit le PID du serveur sans rien écrire dans le pipe et, si ce
    /// n'est pas un binaire de confiance, arrête ce processus.
    /// </summary>
    internal static NameHolder TryReclaimName(
        string pipeName,
        Func<string?, bool> isTrustedImage,
        out int holderPid,
        out string? holderImage)
    {
        holderPid = 0;
        holderImage = null;
        var path = @"\\.\pipe\" + pipeName;

        if (!WaitNamedPipe(path, ProbeWaitMilliseconds))
            return Marshal.GetLastWin32Error() == ErrorFileNotFound ? NameHolder.None : NameHolder.Unidentified;

        using var client = CreateFile(
            path, GenericRead, 0, IntPtr.Zero, OpenExisting, SecuritySqosPresent | SecurityIdentification, IntPtr.Zero);
        if (client.IsInvalid)
            return Marshal.GetLastWin32Error() == ErrorFileNotFound ? NameHolder.None : NameHolder.Unidentified;
        if (!GetNamedPipeServerProcessId(client, out var pid) || pid == 0)
            return NameHolder.Unidentified;

        holderPid = (int)pid;
        if (holderPid == Environment.ProcessId)
            return NameHolder.Trusted;
        holderImage = QueryImagePath(pid);
        if (isTrustedImage(holderImage))
            return NameHolder.Trusted;

        var process = OpenProcess(ProcessTerminate, false, pid);
        if (process == IntPtr.Zero)
            return NameHolder.EvictionFailed;
        try
        {
            return TerminateProcess(process, 1) ? NameHolder.Evicted : NameHolder.EvictionFailed;
        }
        finally
        {
            CloseHandle(process);
        }
    }

    private static string? QueryImagePath(uint pid)
    {
        var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process == IntPtr.Zero)
            return null;
        try
        {
            var buffer = new char[1024];
            var length = buffer.Length;
            return QueryFullProcessImageName(process, 0, buffer, ref length) ? new string(buffer, 0, length) : null;
        }
        finally
        {
            CloseHandle(process);
        }
    }

    private const int ProbeWaitMilliseconds = 500;
    private const int ErrorFileNotFound = 2;
    private const uint GenericRead = 0x80000000;
    private const uint OpenExisting = 3;
    private const uint SecuritySqosPresent = 0x00100000;
    private const uint SecurityIdentification = 0x00010000;
    private const uint ProcessTerminate = 0x0001;
    private const uint ProcessQueryLimitedInformation = 0x1000;

    internal static PipeSecurity BuildPipeSecurity()
    {
        var security = new PipeSecurity();
        AddAllow(security, WellKnownSidType.LocalSystemSid, PipeAccessRights.FullControl);
        AddAllow(security, WellKnownSidType.BuiltinAdministratorsSid, PipeAccessRights.FullControl);
        // Le créateur (UI ou tests, jeton non élevé) doit pouvoir ouvrir l'instance suivante.
        // Les utilisateurs authentifiés se connectent, ils ne créent pas d'instance.
        var owner = WindowsIdentity.GetCurrent().User;
        if (owner != null)
            AddAllow(security, owner, PipeAccessRights.FullControl);
        AddAllow(security, WellKnownSidType.AuthenticatedUserSid, PipeAccessRights.ReadWrite);
        return security;
    }

    private static void AddAllow(PipeSecurity security, WellKnownSidType sidType, PipeAccessRights rights) =>
        AddAllow(security, new SecurityIdentifier(sidType, null), rights);

    private static void AddAllow(PipeSecurity security, SecurityIdentifier sid, PipeAccessRights rights) =>
        security.AddAccessRule(new PipeAccessRule(sid, rights, AccessControlType.Allow));

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool InheritHandle;
    }

    [DllImport("kernel32.dll", EntryPoint = "WaitNamedPipeW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WaitNamedPipe(string name, uint timeoutMilliseconds);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(
        string name, uint access, uint share, IntPtr securityAttributes, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafeFileHandle pipe, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, char[] name, ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafePipeHandle CreateNamedPipe(
        string name,
        uint openMode,
        uint pipeMode,
        uint maxInstances,
        uint outBufferSize,
        uint inBufferSize,
        uint defaultTimeout,
        ref SecurityAttributes securityAttributes);
}
