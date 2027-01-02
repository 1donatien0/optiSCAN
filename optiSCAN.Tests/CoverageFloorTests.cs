// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using optiSCAN.Models;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Chemins encore peu exercés de freshclam, du contrôle de version applicative
/// et de l'état local des règles. La base freshclam est isolée du dossier de session.
/// </summary>
[Collection(nameof(FreshclamUpdaterTests))]
public sealed class CoverageFloorTests : IDisposable
{
    private static readonly object CompileGate = new();
    private static string? _compiledFreshclam;
    private static string? _compiledClamscan;

    private readonly string _root;
    private readonly string _bin;
    private readonly string _database;

    public CoverageFloorTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "optiscan_floor_" + Guid.NewGuid().ToString("N"));
        _bin = Path.Combine(_root, "clamav");
        _database = Path.Combine(_bin, "database");
        Directory.CreateDirectory(_database);
        FreshclamUpdater.DatabaseDirForTests = _database;
    }

    public void Dispose()
    {
        FreshclamUpdater.TrustForTests = null;
        FreshclamUpdater.DatabaseDirForTests = null;
        FreshclamUpdater.StartFreshclamForTests = null;
        FreshclamUpdater.LoadIncomingForTests = null;
        Environment.SetEnvironmentVariable("OPTISCAN_FRESHCLAM_STUB", null);
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public async Task App_update_check_prepares_the_local_staging_folder()
    {
        var result = await new UpdateService().CheckForUpdatesAsync();

        Assert.True(result.Success);
        Assert.Equal(AppUpdateChannelStatus.NotConfigured, result.Status);
        Assert.False(string.IsNullOrWhiteSpace(result.CurrentVersion));
        Assert.False(string.IsNullOrWhiteSpace(result.ReleaseLabel));
        Assert.True(Directory.Exists(result.StagingDirectory));
        Assert.False(string.IsNullOrWhiteSpace(result.UserMessage));
    }

    [Fact]
    public async Task Freshclam_reports_a_missing_updater_and_a_busy_gate()
    {
        var missing = new FreshclamUpdater(_bin);
        var absent = await missing.UpdateAsync();
        Assert.False(absent.Success);
        Assert.False(absent.AlreadyUpToDate);
        Assert.False(string.IsNullOrWhiteSpace(absent.Message));

        CompileStub(Path.Combine(_bin, "freshclam.exe"));
        var updater = new FreshclamUpdater(_bin);
        Assert.True(updater.TryHoldUpdateGateForTests());
        try
        {
            var busy = await updater.UpdateAsync();
            Assert.False(busy.Success);
            Assert.False(string.IsNullOrWhiteSpace(busy.Message));
        }
        finally
        {
            updater.ReleaseUpdateGateForTests();
        }
    }

    [Fact]
    public async Task Freshclam_direct_update_reads_stub_exit_codes_and_output()
    {
        CompileStub(Path.Combine(_bin, "freshclam.exe"));
        FreshclamUpdater.TrustForTests = ProcessTrust.User;
        var lines = new List<string>();

        Environment.SetEnvironmentVariable("OPTISCAN_FRESHCLAM_STUB", "uptodate");
        var upToDate = new FreshclamUpdater(_bin);
        upToDate.UpdateOutput += (_, line) => lines.Add(line);
        var current = await upToDate.UpdateAsync();
        Assert.True(current.Success);
        Assert.True(current.AlreadyUpToDate);
        Assert.Equal(1, current.ExitCode);
        Assert.NotNull(upToDate.LastUpdateTime);
        Assert.Contains(lines, line => line.Contains("up-to-date", StringComparison.OrdinalIgnoreCase));

        Environment.SetEnvironmentVariable("OPTISCAN_FRESHCLAM_STUB", "updated");
        var updated = await new FreshclamUpdater(_bin).UpdateAsync();
        Assert.True(updated.Success);
        Assert.False(updated.AlreadyUpToDate);
        Assert.Equal(0, updated.ExitCode);

        Environment.SetEnvironmentVariable("OPTISCAN_FRESHCLAM_STUB", "fail");
        var failedLines = new List<string>();
        var failing = new FreshclamUpdater(_bin);
        failing.UpdateOutput += (_, line) => failedLines.Add(line);
        var failed = await failing.UpdateAsync();
        Assert.False(failed.Success);
        Assert.Equal(2, failed.ExitCode);
        Assert.Contains(failedLines, line => line.Contains("[ERR]", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Freshclam_direct_update_removes_stale_locks_and_honours_cancel()
    {
        CompileStub(Path.Combine(_bin, "freshclam.exe"));
        FreshclamUpdater.TrustForTests = ProcessTrust.User;

        var stale = Path.Combine(_database, "freshclam.pid");
        File.WriteAllText(stale, "1");
        File.SetLastWriteTimeUtc(stale, DateTime.UtcNow.AddHours(-2));
        var recent = Path.Combine(_database, "mirrors.dat.lock");
        File.WriteAllText(recent, "recent");
        var partial = Path.Combine(_database, "tmp.partial");
        Directory.CreateDirectory(partial);
        File.WriteAllText(Path.Combine(partial, "daily.cvd"), "partial");

        Environment.SetEnvironmentVariable("OPTISCAN_FRESHCLAM_STUB", "uptodate");
        var cleaned = await new FreshclamUpdater(_bin).UpdateAsync();
        Assert.True(cleaned.Success);
        Assert.False(File.Exists(stale));
        Assert.True(File.Exists(recent));
        Assert.False(Directory.Exists(partial));

        Environment.SetEnvironmentVariable("OPTISCAN_FRESHCLAM_STUB", "hang");
        var updater = new FreshclamUpdater(_bin);
        var running = updater.UpdateAsync();
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!updater.IsUpdating && DateTime.UtcNow < deadline)
            await Task.Delay(20);
        Assert.True(updater.IsUpdating);
        updater.CancelUpdate();
        var cancelled = await running.WaitAsync(TimeSpan.FromSeconds(15));
        Assert.False(cancelled.Success);
        Assert.False(string.IsNullOrWhiteSpace(cancelled.Message));
        Assert.False(updater.IsUpdating);
    }

    [Fact]
    public async Task Freshclam_reads_alternate_headers_and_a_version_probe()
    {
        File.WriteAllText(Path.Combine(_database, "daily.cld"), "ClamAV database\nversion: 26666\n");
        var fromHeader = new FreshclamUpdater(_bin);
        Assert.Equal("26666", await fromHeader.GetLocalDatabaseVersionAsync());
        Assert.NotNull(fromHeader.GetLastSignatureUpdateTime());
        Assert.NotEqual("—", fromHeader.GetLastSignatureChangeDisplay());

        File.Delete(Path.Combine(_database, "daily.cld"));
        File.WriteAllText(Path.Combine(_database, "main.cvd"), "not a clam header");
        CompileStub(Path.Combine(_bin, "freshclam.exe"));
        FreshclamUpdater.TrustForTests = ProcessTrust.User;
        var probed = await new FreshclamUpdater(_bin).GetLocalDatabaseVersionAsync();
        Assert.Equal("27701", probed);
    }

    [Fact]
    public async Task Freshclam_confined_update_publishes_only_after_a_successful_load()
    {
        CompileStub(Path.Combine(_bin, "freshclam.exe"));
        File.WriteAllText(Path.Combine(_database, "daily.cvd"), "live-before");
        FreshclamUpdater.TrustForTests = ProcessTrust.System;
        FreshclamUpdater.StartFreshclamForTests = StartConfinedStub;
        FreshclamUpdater.LoadIncomingForTests = _ => false;

        var refused = await new FreshclamUpdater(_bin).UpdateAsync();
        Assert.False(refused.Success);
        Assert.Equal("live-before", File.ReadAllText(Path.Combine(_database, "daily.cvd")));

        FreshclamUpdater.LoadIncomingForTests = _ => true;
        var published = new FreshclamUpdater(_bin);
        var lines = new List<string>();
        published.UpdateOutput += (_, line) => lines.Add(line);
        var accepted = await published.UpdateAsync();
        Assert.True(accepted.Success, accepted.Message);
        Assert.True(accepted.AlreadyUpToDate);
        Assert.Contains("28888", File.ReadAllText(Path.Combine(_database, "daily.cvd")));
        Assert.Equal("28888", accepted.Version);
        Assert.Contains(lines, line => line.Contains("up-to-date", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Freshclam_confined_update_loads_incoming_with_clamscan()
    {
        CompileStub(Path.Combine(_bin, "freshclam.exe"));
        CompileClamscanStub(Path.Combine(_bin, "clamscan.exe"));
        File.WriteAllText(Path.Combine(_database, "daily.cvd"), "live-before");
        FreshclamUpdater.TrustForTests = ProcessTrust.System;
        FreshclamUpdater.StartFreshclamForTests = StartConfinedStub;
        FreshclamUpdater.LoadIncomingForTests = null;

        var result = await new FreshclamUpdater(_bin).UpdateAsync();

        Assert.True(result.Success, result.Message);
        Assert.Contains("28888", File.ReadAllText(Path.Combine(_database, "daily.cvd")));
    }

    [Fact]
    public async Task Yara_rules_update_reports_a_result_and_a_busy_gate()
    {
        var rules = Path.Combine(_root, "rules-update");
        Directory.CreateDirectory(rules);
        var updater = new YaraForgeUpdater(rules);
        Assert.True(updater.TryHoldUpdateGateForTests());
        try
        {
            var busy = await updater.UpdateAsync();
            Assert.False(busy.Success);
            Assert.False(string.IsNullOrWhiteSpace(busy.Message));
        }
        finally
        {
            updater.ReleaseUpdateGateForTests();
        }

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelled = await updater.UpdateAsync(ct: cts.Token);
        Assert.False(cancelled.Success);

        var live = await updater.UpdateAsync();
        Assert.False(string.IsNullOrWhiteSpace(live.Message));
        if (live.Success)
        {
            var again = await updater.UpdateAsync();
            Assert.True(again.Success);
        }
    }

    [Fact]
    public async Task Clamd_host_start_is_attempted_when_the_binary_is_present()
    {
        var host = ClamdHost.Shared;
        if (!host.IsBinaryPresent)
            Assert.Skip("clamd.exe absent");

        _ = await host.EnsureRunningAsync();
        _ = host.PipeName;
    }

    [Fact]
    public void Yara_rules_state_and_pipe_service_lookup_stay_local()
    {
        var rules = Path.Combine(_root, "rules");
        Directory.CreateDirectory(rules);
        var updater = new YaraForgeUpdater(rules);
        Assert.False(updater.HasLocalRulesFiles());
        Assert.Equal("—", updater.GetRulesPackVersionDisplay());
        Assert.Equal("—", updater.GetRulesLastUpdateDisplay());
        updater.CancelUpdate();

        File.WriteAllText(Path.Combine(rules, "local.yar"), "rule local { condition: true }");
        Assert.True(new YaraForgeUpdater(rules).HasLocalRulesFiles());

        File.WriteAllText(Path.Combine(rules, ".optiscan-yara-meta.txt"), "2026.01-core\nnot-a-date");
        var partial = new YaraForgeUpdater(rules);
        Assert.Equal("2026.01-core", partial.GetRulesPackVersionDisplay());
        Assert.Equal("—", partial.GetRulesLastUpdateDisplay());

        Assert.False(PipeServerTrust.IsProtectionServiceProcess((uint)Environment.ProcessId));
        var host = ClamdHost.Shared;
        _ = host.IsBinaryPresent;
        _ = host.PipeName;
    }

    [Fact]
    public void Disabled_toasts_ignore_the_usual_alerts()
    {
        var notes = new NotificationService { IsEnabled = false };
        var threat = ThreatInfo.FromClamAv(@"C:\toast.exe", "Win.Toast", 4);
        notes.ShowThreatDetected(threat);
        notes.ShowQuarantined(threat);
        notes.ShowServiceThreat(threat);
        notes.ShowServiceThreatsSummary(3);
        notes.ShowRemovableDriveScanStarted("USB");
        notes.ShowRemovableDriveScanCompleted("USB", 0, 2);
        notes.ShowRemovableDriveScanCompleted("USB", 1, 2);
        notes.ShowScanCompleted(0, 4);
        notes.ShowScanCompleted(2, 4);
        notes.ShowUpdateAvailable("9.9.9");
        notes.ShowSignatureDownloadStarted();
        notes.ShowSignatureUpdateNeeded();
        notes.ShowRealTimeProtectionStarted();
        notes.ShowRealTimeDegraded(1);
        notes.FlushDeferred();
        notes.SyncFromUserPreferences();
        Assert.Equal(0, notes.DeferredCount);

        string? action = null;
        notes.ToastActivated += (_, e) => action = e.Action;
        notes.DispatchActivation(new ToastActivationEventArgs("openav", null, null));
        Assert.Equal("openav", action);
        Assert.Equal(string.Empty, new ToastActivationEventArgs(null!, "a.exe", "Win.Test").Action);
    }

    private static ClamdIsolation.ContainedScanner? StartConfinedStub(
        string exe, string command, string incoming, string certs)
    {
        Directory.CreateDirectory(incoming);
        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var daily = Path.Combine(incoming, "daily.cvd");
        var line = "\"" + cmd + "\" /d /c \"echo ClamAV-VDB:build:28888:1:90:abcdef:sig:builder:1> \""
            + daily + "\" & echo daily.cvd is up-to-date & exit /b 1\"";
        return ClamdIsolation.StartFreshclam(cmd, line, incoming, incoming, certsDirectory: certs, cvdCertsDir: null);
    }

    private static void CompileStub(string exe)
    {
        lock (CompileGate)
        {
            if (_compiledFreshclam != null && File.Exists(_compiledFreshclam))
            {
                File.Copy(_compiledFreshclam, exe, overwrite: true);
                return;
            }
        }

        var source = Path.Combine(Path.GetDirectoryName(exe)!, "freshclam-stub.cs");
        File.WriteAllText(source, """
            using System;
            public static class FreshclamStub
            {
                public static int Main(string[] args)
                {
                    foreach (var arg in args)
                    {
                        if (arg == "--version")
                        {
                            Console.WriteLine("ClamAV 1.4.3/27701");
                            return 0;
                        }
                    }

                    var mode = Environment.GetEnvironmentVariable("OPTISCAN_FRESHCLAM_STUB") ?? "uptodate";
                    if (mode == "hang")
                    {
                        System.Threading.Thread.Sleep(30000);
                        return 0;
                    }
                    if (mode == "fail")
                    {
                        Console.Error.WriteLine("stub failure");
                        return 2;
                    }
                    if (mode == "updated")
                    {
                        Console.WriteLine("daily.cvd updated");
                        return 0;
                    }

                    Console.WriteLine("daily.cvd is up-to-date");
                    return 1;
                }
            }
            """);
        CompileWithCsc(source, exe);
        var cached = Path.Combine(Path.GetTempPath(), "optiscan-freshclam-stub-" + Guid.NewGuid().ToString("N") + ".exe");
        File.Copy(exe, cached, overwrite: true);
        lock (CompileGate)
            _compiledFreshclam = cached;
    }

    private static void CompileClamscanStub(string exe)
    {
        lock (CompileGate)
        {
            if (_compiledClamscan != null && File.Exists(_compiledClamscan))
            {
                File.Copy(_compiledClamscan, exe, overwrite: true);
                return;
            }
        }

        var source = Path.Combine(Path.GetDirectoryName(exe)!, "clamscan-stub.cs");
        File.WriteAllText(source, "public static class ClamscanStub { public static int Main() { return 0; } }");
        CompileWithCsc(source, exe);
        var cached = Path.Combine(Path.GetTempPath(), "optiscan-clamscan-stub-" + Guid.NewGuid().ToString("N") + ".exe");
        File.Copy(exe, cached, overwrite: true);
        lock (CompileGate)
            _compiledClamscan = cached;
    }

    private static void CompileWithCsc(string source, string exe)
    {
        var csc = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe");
        Assert.True(File.Exists(csc), "csc.exe introuvable");
        var start = new ProcessStartInfo
        {
            FileName = csc,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        start.ArgumentList.Add("/nologo");
        start.ArgumentList.Add("/out:" + exe);
        start.ArgumentList.Add(source);
        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        Assert.True(process.WaitForExit(60000), "compilation trop lente");
        Assert.True(process.ExitCode == 0, stdout.GetAwaiter().GetResult() + stderr.GetAwaiter().GetResult());
        Assert.True(File.Exists(exe));
    }
}
