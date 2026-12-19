// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO.Pipes;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class PipeTrustCoverageTests
{
    [Fact]
    public void OpenForProcess_reads_a_file_as_the_current_process_and_rejects_a_dead_pid()
    {
        var path = Path.Combine(Path.GetTempPath(), "optiscan_pipe_" + Guid.NewGuid().ToString("N") + ".bin");
        File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
        try
        {
            using var stream = NamedPipeClientAccess.OpenForProcess(Environment.ProcessId, path);
            Assert.NotNull(stream);
            Assert.Equal(3, stream!.Length);

            Assert.Null(NamedPipeClientAccess.OpenForProcess(Environment.ProcessId, path + ".missing"));
            Assert.Null(NamedPipeClientAccess.OpenForProcess(int.MaxValue, path));
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    [Fact]
    public async Task Same_process_pipe_can_open_a_file_and_report_the_client()
    {
        var name = "optiscan.client." + Guid.NewGuid().ToString("N");
        var path = Path.Combine(Path.GetTempPath(), "optiscan_client_" + Guid.NewGuid().ToString("N") + ".bin");
        File.WriteAllBytes(path, new byte[] { 9, 8, 7, 6 });
        await using var server = new NamedPipeServerStream(
            name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        try
        {
            var accept = server.WaitForConnectionAsync();
            await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(5_000);
            await accept;

            using var opened = NamedPipeClientAccess.OpenForClient(server, path);
            Assert.NotNull(opened);
            Assert.Equal(4, opened!.Length);
            Assert.Null(NamedPipeClientAccess.OpenForClient(server, path + ".missing"));

            Assert.Equal(NamedPipeClientAccess.SelfAccount, NamedPipeClientAccess.GetClientAccount(server));
            var clientProcess = NamedPipeClientAccess.ReadClientProcess(server);
            Assert.Equal((uint)Environment.ProcessId, clientProcess.Pid);
            Assert.True(clientProcess.CreationTimeUtcTicks > 0);

            Assert.Equal(
                NamedPipeClientAccess.CurrentProcessIsElevatedAdministrator(),
                NamedPipeClientAccess.IsElevatedAdministrator(server));
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    [Fact]
    public void TrustedRoot_stays_closed_outside_an_elevated_administrator()
    {
        if (ProcessTrustLevel.Current == ProcessTrust.ElevatedAdministrator)
        {
            Assert.False(string.IsNullOrWhiteSpace(TrustedRoot.ElevatedDirectory));
            return;
        }

        Assert.Null(TrustedRoot.ElevatedDirectory);
        Assert.Null(TrustedRoot.TryOpen(Path.Combine(Path.GetTempPath(), "optiscan-root-" + Guid.NewGuid().ToString("N"))));
    }

    [Fact]
    public void Current_test_process_is_not_the_protection_service()
    {
        Assert.False(PipeServerTrust.IsProtectionServiceProcess((uint)Environment.ProcessId));
    }

    [Fact]
    public void Platform_bootstrap_does_not_start_the_service_when_mode_is_off()
    {
        PlatformProtectionBootstrap.Initialize(new MemoryPrefs(new UserPreferences
        {
            UsePlatformProtectionService = false,
        }));
        try
        {
            PlatformProtectionBootstrap.EnsurePlatformProtectionRunning();
            Assert.False(PlatformProtectionBootstrap.IsRemoteProtectionActive(useCache: false));
        }
        finally
        {
            PlatformProtectionBootstrap.InvalidateReachabilityCache();
            PlatformProtectionBootstrap.Initialize(new DefaultUserPreferencesAccessor());
        }
    }

    private sealed class MemoryPrefs(UserPreferences current) : IUserPreferencesAccessor
    {
        public UserPreferences Current { get; } = current;
    }
}
