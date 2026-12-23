// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using optiSCAN.Platform;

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

    private static IntPtr _namespaceHandle;
    private static IntPtr _boundary;
    private static readonly object NamespaceGate = new();

    /// <summary>
    /// Crée l'espace de noms privé du pipe de production. Le descripteur n'accorde la
    /// création qu'à SYSTEM : un autre processus ne peut pas prendre le nom pendant
    /// que l'hôte redémarre. Les comptes authentifiés peuvent ouvrir l'espace pour
    /// se connecter au pipe.
    /// </summary>
    internal static void EnsureProtectionNamespace()
    {
        lock (NamespaceGate)
        {
            if (_namespaceHandle != IntPtr.Zero)
                return;

            _boundary = CreateBoundaryDescriptor("optiSCAN.Protection", 0);
            if (_boundary == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            AddBoundarySid(WellKnownSidType.LocalSystemSid);
            AddBoundarySid(WellKnownSidType.BuiltinAdministratorsSid);
            AddBoundarySid(WellKnownSidType.AuthenticatedUserSid);

            var descriptor = new RawSecurityDescriptor("D:(A;;GA;;;SY)(A;;GR;;;BA)(A;;GR;;;AU)");
            var bytes = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(bytes, 0);
            var sd = Marshal.AllocHGlobal(bytes.Length);
            try
            {
                Marshal.Copy(bytes, 0, sd, bytes.Length);
                var attributes = new SecurityAttributes
                {
                    Length = Marshal.SizeOf<SecurityAttributes>(),
                    SecurityDescriptor = sd,
                    InheritHandle = false,
                };
                _namespaceHandle = CreatePrivateNamespace(ref attributes, _boundary, ProtectionIdentifiers.PipeNamespace);
                if (_namespaceHandle == IntPtr.Zero)
                {
                    var error = Marshal.GetLastWin32Error();
                    if (error == 183)
                        _namespaceHandle = OpenPrivateNamespace(_boundary, ProtectionIdentifiers.PipeNamespace);
                    if (_namespaceHandle == IntPtr.Zero)
                        throw new Win32Exception(error == 0 ? Marshal.GetLastWin32Error() : error);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(sd);
            }
        }
    }

    /// <summary>Vrai si le jeton courant peut créer l'espace de noms du pipe de production.</summary>
    internal static bool TryCreateProtectionNamespace(out int error)
    {
        try
        {
            EnsureProtectionNamespace();
            error = 0;
            return _namespaceHandle != IntPtr.Zero;
        }
        catch (Win32Exception ex)
        {
            error = ex.NativeErrorCode;
            return false;
        }
    }

    private static void AddBoundarySid(WellKnownSidType sidType)
    {
        var sid = new SecurityIdentifier(sidType, null);
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        if (!AddSIDToBoundaryDescriptor(ref _boundary, bytes))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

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

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateBoundaryDescriptor(string name, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AddSIDToBoundaryDescriptor(ref IntPtr boundary, byte[] sid);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreatePrivateNamespace(ref SecurityAttributes attributes, IntPtr boundary, string alias);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenPrivateNamespace(IntPtr boundary, string alias);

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
