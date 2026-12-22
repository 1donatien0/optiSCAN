// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using optiSCAN.Platform;

namespace optiSCAN.Services;

/// <summary>
/// Lance freshclam dans un AppContainer distinct de clamd.
/// Capacite : client Internet. Ecriture : incoming seulement. Lecture : certificats CVD.
/// </summary>
internal static partial class ClamdIsolation
{
    internal static ContainedScanner? StartFreshclam(
        string exe,
        string commandLine,
        string workingDirectory,
        string incomingDirectory,
        string certsDirectory,
        string? cvdCertsDir)
    {
        if (!File.Exists(exe))
            return null;

        var exeDir = Path.GetDirectoryName(exe);
        if (string.IsNullOrEmpty(exeDir))
            return null;

        if (!TryGetFreshclamSid(out var sidPtr))
            return null;

        SafeFileHandle? outRead = null, errRead = null;
        IntPtr outWrite = IntPtr.Zero, errWrite = IntPtr.Zero;
        SafeWaitHandle? job = null;
        IntPtr environment = IntPtr.Zero;
        IntPtr capability = IntPtr.Zero;
        try
        {
            var sid = new SecurityIdentifier(sidPtr);
            if (!TryGrant(exeDir, readOnly: true, sid)
                && !IsWindowsDirectory(exeDir)
                && !IsProgramFilesDirectory(exeDir))
                return null;

            Directory.CreateDirectory(incomingDirectory);
            if (!TryGrant(incomingDirectory, readOnly: false, sid))
                return null;

            if (!string.IsNullOrEmpty(certsDirectory) && Directory.Exists(certsDirectory))
            {
                if (!TryGrant(certsDirectory, readOnly: true, sid))
                    return null;
            }

            if (!ConvertStringSidToSid("S-1-15-3-1", out capability))
                return null;

            environment = BuildFreshclamEnvironment(cvdCertsDir);
            CreateInheritablePipe(out outRead, out outWrite);
            CreateInheritablePipe(out errRead, out errWrite);
            job = CreateScannerJob();

            var info = CreateContained(
                exe,
                commandLine,
                workingDirectory,
                sidPtr,
                new[] { capability },
                (outWrite, errWrite),
                job.DangerousGetHandle(),
                environment);

            var result = new ContainedScanner(
                new SafeProcessHandle(info.Process, ownsHandle: true),
                info.ProcessId,
                outRead,
                errRead,
                job);
            outRead = null;
            errRead = null;
            job = null;
            return result;
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("ClamdIsolation", "Lancement confine de freshclam refuse", ex);
            return null;
        }
        finally
        {
            if (outWrite != IntPtr.Zero)
                CloseHandle(outWrite);
            if (errWrite != IntPtr.Zero)
                CloseHandle(errWrite);
            outRead?.Dispose();
            errRead?.Dispose();
            job?.Dispose();
            if (environment != IntPtr.Zero)
                Marshal.FreeHGlobal(environment);
            if (capability != IntPtr.Zero)
                LocalFree(capability);
            FreeSid(sidPtr);
        }
    }

    private static bool TryGetFreshclamSid(out IntPtr sid)
    {
        sid = IntPtr.Zero;
        var clamd = ClamdContainerName.Current();
        if (clamd == null)
            return false;

        var name = clamd + ".fc";
        var hr = CreateAppContainerProfile(name, name, "freshclam optiSCAN", IntPtr.Zero, 0, out sid);
        if (hr == AlreadyExists)
            hr = DeriveAppContainerSidFromAppContainerName(name, out sid);
        if (hr != 0 || sid == IntPtr.Zero)
        {
            AppLogger.Warn("ClamdIsolation", "Profil AppContainer freshclam indisponible (" + hr.ToString("X8") + ")");
            return false;
        }

        return true;
    }

    private static IntPtr BuildFreshclamEnvironment(string? cvdCertsDir)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            var key = entry.Key?.ToString();
            if (string.IsNullOrEmpty(key))
                continue;
            values[key] = entry.Value?.ToString() ?? string.Empty;
        }

        if (!string.IsNullOrEmpty(cvdCertsDir))
            values["CVD_CERTS_DIR"] = cvdCertsDir;
        else
            values.Remove("CVD_CERTS_DIR");

        var text = new StringBuilder();
        foreach (var pair in values.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
        {
            text.Append(pair.Key);
            text.Append('=');
            text.Append(pair.Value);
            text.Append('\0');
        }

        text.Append('\0');
        var bytes = Encoding.Unicode.GetBytes(text.ToString());
        var block = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, block, bytes.Length);
        return block;
    }
}
