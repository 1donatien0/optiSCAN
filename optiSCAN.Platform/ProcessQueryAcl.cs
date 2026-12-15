// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace optiSCAN.Platform;

/// <summary>
/// Accorde <c>PROCESS_QUERY_LIMITED_INFORMATION</c> aux utilisateurs authentifiés sur
/// l'objet processus courant. Sans cette ACE, un client AMSI ou IPC non élevé ne peut pas
/// ouvrir l'hôte / le service SYSTEM pour vérifier l'image et l'heure de création, et traite
/// le vrai serveur comme non fiable.
/// </summary>
public static class ProcessQueryAcl
{
    /// <summary>Droit Windows : lire le chemin d'image et les temps du processus.</summary>
    public const int ProcessQueryLimitedInformation = 0x1000;

    private const uint ReadControl = 0x00020000;
    private const uint WriteDac = 0x00040000;
    private const uint DaclSecurityInformation = 0x00000004;
    private const int SeKernelObject = 6;

    /// <summary>
    /// Ajoute l'ACE sur le processus courant si elle manque. Idempotent. N'élargit aucun autre droit.
    /// </summary>
    public static bool TryAllowAuthenticatedQueryLimited(out string reason) =>
        TryAllowAuthenticatedQueryLimited(GetCurrentProcess(), ownsHandle: false, out reason);

    /// <summary>
    /// Ajoute l'ACE sur un PID donné (preuve live / tests élevés). Le jeton appelant doit
    /// pouvoir ouvrir le processus en <c>READ_CONTROL | WRITE_DAC</c>.
    /// </summary>
    public static bool TryAllowAuthenticatedQueryLimited(int processId, out string reason)
    {
        reason = string.Empty;
        if (!OperatingSystem.IsWindows())
        {
            reason = "hors Windows";
            return false;
        }

        var process = OpenProcess(ReadControl | WriteDac, false, (uint)processId);
        if (process == IntPtr.Zero)
        {
            reason = "OpenProcess (" + Marshal.GetLastPInvokeError() + ")";
            return false;
        }

        try
        {
            return TryAllowAuthenticatedQueryLimited(process, ownsHandle: false, out reason);
        }
        finally
        {
            CloseHandle(process);
        }
    }

    private static bool TryAllowAuthenticatedQueryLimited(IntPtr process, bool ownsHandle, out string reason)
    {
        reason = string.Empty;
        try
        {
            if (GetSecurityInfo(process, SeKernelObject, DaclSecurityInformation,
                    out _, out _, out _, out _, out var sd) != 0 || sd == IntPtr.Zero)
            {
                reason = "lecture DACL impossible (" + Marshal.GetLastPInvokeError() + ")";
                return false;
            }

            RawSecurityDescriptor descriptor;
            try
            {
                var length = (int)GetSecurityDescriptorLength(sd);
                var bytes = new byte[length];
                Marshal.Copy(sd, bytes, 0, length);
                descriptor = new RawSecurityDescriptor(bytes, 0);
            }
            finally
            {
                LocalFree(sd);
            }

            // NULL DACL : déjà ouvert à tous. Rien à poser.
            if (descriptor.DiscretionaryAcl == null)
                return true;

            var users = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
            if (HasQueryLimited(descriptor.DiscretionaryAcl, users))
                return true;

            var updated = WithQueryLimitedAce(descriptor.DiscretionaryAcl, users);
            var aclBytes = new byte[updated.BinaryLength];
            updated.GetBinaryForm(aclBytes, 0);
            var pin = GCHandle.Alloc(aclBytes, GCHandleType.Pinned);
            try
            {
                var written = SetSecurityInfo(
                    process,
                    SeKernelObject,
                    DaclSecurityInformation,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    pin.AddrOfPinnedObject(),
                    IntPtr.Zero);
                if (written != 0)
                {
                    reason = "écriture DACL refusée (" + written + ")";
                    return false;
                }
            }
            finally
            {
                pin.Free();
            }

            return true;
        }
        finally
        {
            if (ownsHandle)
                CloseHandle(process);
        }
    }

    /// <summary>Vrai si une ACE Allow Authenticated Users inclut déjà QUERY_LIMITED.</summary>
    internal static bool HasQueryLimited(RawAcl dacl, SecurityIdentifier users)
    {
        foreach (GenericAce ace in dacl)
        {
            if (ace is not CommonAce common || common.AceType != AceType.AccessAllowed)
                continue;
            if (!common.SecurityIdentifier.Equals(users))
                continue;
            if ((common.AccessMask & ProcessQueryLimitedInformation) == ProcessQueryLimitedInformation)
                return true;
        }
        return false;
    }

    /// <summary>Copie la DACL et ajoute une ACE Allow 0x1000 pour <paramref name="users"/>.</summary>
    internal static RawAcl WithQueryLimitedAce(RawAcl existing, SecurityIdentifier users)
    {
        var copy = new RawAcl(existing.Revision, existing.Count + 1);
        foreach (GenericAce ace in existing)
            copy.InsertAce(copy.Count, ace);
        copy.InsertAce(
            copy.Count,
            new CommonAce(
                AceFlags.None,
                AceQualifier.AccessAllowed,
                ProcessQueryLimitedInformation,
                users,
                isCallback: false,
                opaque: null));
        return copy;
    }

    /// <summary>Relit la DACL du processus courant (tests).</summary>
    internal static bool TryReadCurrentDacl(out RawAcl? dacl, out string reason)
    {
        dacl = null;
        reason = string.Empty;
        var process = GetCurrentProcess();
        if (GetSecurityInfo(process, SeKernelObject, DaclSecurityInformation,
                out _, out _, out _, out _, out var sd) != 0 || sd == IntPtr.Zero)
        {
            reason = "lecture DACL impossible (" + Marshal.GetLastPInvokeError() + ")";
            return false;
        }

        try
        {
            var length = (int)GetSecurityDescriptorLength(sd);
            var bytes = new byte[length];
            Marshal.Copy(sd, bytes, 0, length);
            dacl = new RawSecurityDescriptor(bytes, 0).DiscretionaryAcl;
            return true;
        }
        finally
        {
            LocalFree(sd);
        }
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        IntPtr handle, int objectType, uint securityInformation,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(
        IntPtr handle, int objectType, uint securityInformation,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
