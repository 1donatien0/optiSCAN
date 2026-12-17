// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Security.Principal;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class PlatformProtectionBootstrapTests : IDisposable
{
    public void Dispose()
    {
        PlatformProtectionBootstrap.InvalidateReachabilityCache();
        PlatformProtectionBootstrap.Initialize(new DefaultUserPreferencesAccessor());
    }

    [Fact]
    public void Disabled_mode_does_not_ping_install_or_start()
    {
        PlatformProtectionBootstrap.Initialize(new MemoryPrefs(new UserPreferences
        {
            UsePlatformProtectionService = false,
        }));

        Assert.False(PlatformProtectionBootstrap.IsPlatformModeEnabled());
        Assert.False(PlatformProtectionBootstrap.IsRemoteProtectionActive());
        Assert.False(PlatformProtectionBootstrap.IsRemoteProtectionActive(useCache: false));
        Assert.False(PlatformProtectionBootstrap.LastKnownRemoteProtectionActive);
        PlatformProtectionBootstrap.EnsurePlatformProtectionRunning();

        var serviceExe = Path.Combine(AppContext.BaseDirectory, "optiSCAN.Service.exe");
        var elevated = IsElevated();
        if (!File.Exists(serviceExe) || !elevated)
            Assert.False(PlatformProtectionBootstrap.TryInstallWindowsService());

        var hostExe = Path.Combine(AppContext.BaseDirectory, "optiSCAN.Host.exe");
        if (!File.Exists(hostExe))
            PlatformProtectionBootstrap.TryLaunchServiceHostProcess();

        if (!ServiceIsInstalled())
        {
            PlatformProtectionBootstrap.TryStopWindowsService();
            PlatformProtectionBootstrap.TryUninstallWindowsService();
        }
    }

    [Fact]
    public void Enabled_mode_caches_a_short_pipe_ping()
    {
        PlatformProtectionBootstrap.Initialize(new MemoryPrefs(new UserPreferences
        {
            UsePlatformProtectionService = true,
        }));
        PlatformProtectionBootstrap.InvalidateReachabilityCache();

        var first = PlatformProtectionBootstrap.IsRemoteProtectionActive(useCache: false);
        Assert.Equal(first, PlatformProtectionBootstrap.LastKnownRemoteProtectionActive);
        Assert.Equal(first, PlatformProtectionBootstrap.IsRemoteProtectionActive());

        PlatformProtectionBootstrap.InvalidateReachabilityCache();
        Assert.False(PlatformProtectionBootstrap.LastKnownRemoteProtectionActive);
        Assert.Equal(first, PlatformProtectionBootstrap.IsRemoteProtectionActive(useCache: false));
    }

    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static bool ServiceIsInstalled()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "sc.exe"),
                Arguments = "query " + ProtectionIdentifiers.ServiceName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var process = Process.Start(psi);
            if (process == null)
                return true;
            process.WaitForExit(5_000);
            return process.ExitCode == 0;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return true;
        }
    }

    private sealed class MemoryPrefs(UserPreferences current) : IUserPreferencesAccessor
    {
        public UserPreferences Current { get; } = current;
    }
}
