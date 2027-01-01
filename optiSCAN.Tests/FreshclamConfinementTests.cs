// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

[Collection(nameof(FreshclamUpdaterTests))]
public sealed class FreshclamConfinementTests : IDisposable
{
    private readonly string _root;

    public FreshclamConfinementTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "optiscan_fc93_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
    }

    public void Dispose()
    {
        FreshclamUpdater.TrustForTests = null;
        FreshclamUpdater.DatabaseDirForTests = null;
        FreshclamUpdater.StartFreshclamForTests = null;
        FreshclamUpdater.LoadIncomingForTests = null;
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Theory]
    [InlineData(ProcessTrust.System, "Confined")]
    [InlineData(ProcessTrust.User, "Direct")]
    [InlineData(ProcessTrust.ElevatedAdministrator, "Refused")]
    public void Launch_decision_follows_the_trust(ProcessTrust trust, string expected) =>
        Assert.Equal(expected, FreshclamLaunch.Choose(trust).ToString());

    [Fact]
    public async Task Elevated_administrator_still_refuses_freshclam()
    {
        var bin = Path.Combine(_root, "clamav", "x64");
        Directory.CreateDirectory(bin);
        var sourceExe = Path.Combine(AppContext.BaseDirectory, "clamav", "x64", "freshclam.exe");
        if (!File.Exists(sourceExe))
            sourceExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "optiSCAN", "clamav", "x64", "freshclam.exe"));
        Assert.True(File.Exists(sourceExe), "freshclam.exe introuvable pour le test");
        File.Copy(sourceExe, Path.Combine(bin, "freshclam.exe"), overwrite: true);

        FreshclamUpdater.TrustForTests = ProcessTrust.ElevatedAdministrator;
        var updater = new FreshclamUpdater(bin);
        var result = await updater.UpdateAsync();
        Assert.False(result.Success);
        Assert.False(string.IsNullOrWhiteSpace(result.Message));
    }

    [Fact]
    public async Task System_confinement_failure_does_not_update_the_live_database()
    {
        var bin = Path.Combine(_root, "clamav", "x64");
        Directory.CreateDirectory(bin);
        var sourceExe = Path.Combine(AppContext.BaseDirectory, "clamav", "x64", "freshclam.exe");
        if (!File.Exists(sourceExe))
            sourceExe = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "optiSCAN", "clamav", "x64", "freshclam.exe"));
        Assert.True(File.Exists(sourceExe), "freshclam.exe introuvable pour le test");
        File.Copy(sourceExe, Path.Combine(bin, "freshclam.exe"));

        var live = Path.Combine(_root, "clamav", "database");
        Directory.CreateDirectory(live);
        var marker = Path.Combine(live, "daily.cvd");
        File.WriteAllText(marker, "live-before");

        FreshclamUpdater.DatabaseDirForTests = live;
        FreshclamUpdater.TrustForTests = ProcessTrust.System;
        FreshclamUpdater.StartFreshclamForTests = (_, _, _, _) => null;

        var updater = new FreshclamUpdater(bin);
        var result = await updater.UpdateAsync();

        Assert.False(result.Success);
        Assert.Equal("live-before", File.ReadAllText(marker));
    }

    [Fact]
    public void Generated_conf_contains_no_execute_directive()
    {
        var bytes = FreshclamConfSupport.BuildConfBytes(3, "C:/db", "C:/db/freshclam.log");
        Assert.NotNull(bytes);
        var text = Encoding.UTF8.GetString(bytes);
        Assert.DoesNotContain("OnUpdateExecute", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("OnErrorExecute", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("OnOutdatedExecute", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Execute", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Publication_refuses_an_unknown_name_and_leaves_the_live_database()
    {
        var (incoming, live) = Prepare("daily.cvd", "live");
        File.WriteAllText(Path.Combine(incoming, "evil.cvd"), "nope");

        Assert.False(FreshclamPublisher.TryPublish(incoming, live, _ => true, out var reason));
        Assert.Contains("evil.cvd", reason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("live", File.ReadAllText(Path.Combine(live, "daily.cvd")));
    }

    [Fact]
    public void Publication_refuses_an_oversized_file_and_leaves_the_live_database()
    {
        var (incoming, live) = Prepare("daily.cvd", "live");
        using (var fs = new FileStream(Path.Combine(incoming, "daily.cvd"), FileMode.Create, FileAccess.Write))
            fs.SetLength(FreshclamPublisher.MaxDatabaseBytes + 1);

        Assert.False(FreshclamPublisher.TryPublish(incoming, live, _ => true, out _));
        Assert.Equal("live", File.ReadAllText(Path.Combine(live, "daily.cvd")));
    }

    [Fact]
    public void Publication_refuses_a_failed_load_test_and_leaves_the_live_database()
    {
        var (incoming, live) = Prepare("daily.cvd", "live");
        File.WriteAllText(Path.Combine(incoming, "daily.cvd"), "incoming");

        Assert.False(FreshclamPublisher.TryPublish(incoming, live, _ => false, out _));
        Assert.Equal("live", File.ReadAllText(Path.Combine(live, "daily.cvd")));
    }

    [Fact]
    public void Publication_replaces_the_live_database_atomically()
    {
        var (incoming, live) = Prepare("daily.cvd", "live");
        File.WriteAllText(Path.Combine(incoming, "daily.cvd"), "incoming");

        Assert.True(FreshclamPublisher.TryPublish(incoming, live, _ => true, out var reason), reason);
        Assert.Equal("incoming", File.ReadAllText(Path.Combine(live, "daily.cvd")));
        Assert.False(File.Exists(Path.Combine(live, "daily.cvd.publishing")));
    }

    [Fact]
    public void Confined_process_writes_incoming_and_cannot_write_the_live_database()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var incoming = Path.Combine(_root, "incoming");
        var live = Path.Combine(_root, "database");
        var certs = Path.Combine(_root, "certs");
        Directory.CreateDirectory(incoming);
        Directory.CreateDirectory(live);
        Directory.CreateDirectory(certs);
        File.WriteAllText(Path.Combine(live, "daily.cvd"), "live");

        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        RunContained(cmd, incoming, certs, Path.Combine(incoming, "probe.txt"));
        Assert.True(File.Exists(Path.Combine(incoming, "probe.txt")));

        RunContained(cmd, incoming, certs, Path.Combine(live, "probe.txt"));
        Assert.False(File.Exists(Path.Combine(live, "probe.txt")));
        Assert.Equal("live", File.ReadAllText(Path.Combine(live, "daily.cvd")));
    }

    private static void RunContained(string cmd, string incoming, string certs, string target)
    {
        var line = "\"" + cmd + "\" /d /c echo contained> \"" + target + "\"";
        using var contained = ClamdIsolation.StartFreshclam(cmd, line, incoming, incoming, certs, certs);
        Assert.NotNull(contained);
        var until = DateTime.UtcNow.AddSeconds(15);
        while (!contained.TryGetExitCode(out _) && DateTime.UtcNow < until)
            Thread.Sleep(20);
        Assert.True(contained.TryGetExitCode(out _));
    }

    [Fact]
    public void Publication_refuses_a_reparse_point()
    {
        var (incoming, live) = Prepare("daily.cvd", "live");
        var target = Path.Combine(_root, "outside.cvd");
        File.WriteAllText(target, "outside");
        var link = Path.Combine(incoming, "daily.cvd");
        File.Delete(link);
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception)
        {
            Assert.Skip("lien symbolique indisponible");
        }

        Assert.False(FreshclamPublisher.TryPublish(incoming, live, _ => true, out _));
        Assert.Equal("live", File.ReadAllText(Path.Combine(live, "daily.cvd")));
    }

    private (string Incoming, string Live) Prepare(string name, string liveContent)
    {
        var incoming = Path.Combine(_root, "incoming");
        var live = Path.Combine(_root, "database");
        Directory.CreateDirectory(incoming);
        Directory.CreateDirectory(live);
        File.WriteAllText(Path.Combine(live, name), liveContent);
        File.WriteAllText(Path.Combine(incoming, name), "seed");
        return (incoming, live);
    }
}
