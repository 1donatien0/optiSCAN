// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Services;
using System.Diagnostics;
using System.Text;

namespace optiSCAN.Tests;

public sealed class ShellScanArgumentsTests
{
    [Fact]
    public void TryGetScanPath_parses_file_path()
    {
        Assert.True(ShellScanArguments.TryGetScanPath(new[] { "--scan", @"C:\temp\file.exe" }, out var path));
        Assert.Equal(@"C:\temp\file.exe", path);
    }

    [Fact]
    public void TryGetScanPath_parses_quoted_folder_path()
    {
        Assert.True(ShellScanArguments.TryGetScanPath(new[] { "--scan", "\"D:\\Mes Docs\"" }, out var path));
        Assert.Equal("D:\\Mes Docs", path);
    }

    [Fact]
    public void ResolveScanType_folder_when_directory_exists()
    {
        var dir = Path.Combine(Path.GetTempPath(), "optiscan_shell_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            Assert.Equal(ScanType.Folder, ShellScanArguments.ResolveScanType(dir));
            Assert.True(ShellScanArguments.IsValidScanTarget(dir));
        }
        finally
        {
            try { Directory.Delete(dir); } catch { }
        }
    }
}

public sealed class ShellScanRequestTests
{
    // Sélection multiple dans l'Explorateur : un processus, donc une demande, par élément.
    // Avec un fichier unique, chaque demande écrasait la précédente.
    [Fact]
    public void Several_published_paths_are_all_consumed_in_order()
    {
        var a = Path.Combine(Path.GetTempPath(), "optiscan_multi_a_" + Guid.NewGuid().ToString("N"));
        var b = Path.Combine(Path.GetTempPath(), "optiscan_multi_b_" + Guid.NewGuid().ToString("N"));
        var c = Path.Combine(Path.GetTempPath(), "optiscan_multi_c_" + Guid.NewGuid().ToString("N"));
        Assert.Empty(ShellScanRequest.TryConsumeAll());

        ShellScanRequest.Publish(a);
        ShellScanRequest.Publish(b);
        ShellScanRequest.Publish(c);
        ShellScanRequest.Publish(b);

        Assert.Equal(new[] { a, b, c }, ShellScanRequest.TryConsumeAll());
        Assert.Empty(ShellScanRequest.TryConsumeAll());
    }

    [Fact]
    public void Publish_then_TryConsume_roundtrip()
    {
        var path = Path.Combine(Path.GetTempPath(), "optiscan_publish_" + Guid.NewGuid().ToString("N"));
        ShellScanRequest.Publish(path);
        try
        {
            Assert.Equal(path, ShellScanRequest.TryConsume());
            Assert.Null(ShellScanRequest.TryConsume());
        }
        finally
        {
            var pending = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "optiSCAN", "shell_scan_pending.txt");
            try { if (File.Exists(pending)) File.Delete(pending); } catch { }
        }
    }
}

[Collection(nameof(FreshclamUpdaterTests))]
public sealed class FreshclamUpdaterTests : IDisposable
{
    private readonly string _root;

    public FreshclamUpdaterTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "optiscan_fc_upd_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void EnableAutoUpdate_toggles_timer_state()
    {
        var updater = new FreshclamUpdater(_root);
        Assert.False(updater.IsAutoUpdateEnabled);
        updater.EnableAutoUpdate(TimeSpan.FromHours(6));
        Assert.True(updater.IsAutoUpdateEnabled);
        updater.DisableAutoUpdate();
        Assert.False(updater.IsAutoUpdateEnabled);
    }

    [Fact]
    public void GetLastSignatureUpdateTime_uses_local_cvd_timestamp()
    {
        using var isolation = new FreshclamDatabaseIsolation(_root);
        var stamp = new DateTime(2025, 12, 1, 8, 30, 0, DateTimeKind.Utc);
        isolation.PrepareTimestampedStub(stamp);

        var updater = new FreshclamUpdater(_root);
        var t = updater.GetLastSignatureUpdateTime();

        Assert.NotNull(t);
        Assert.Equal(stamp.ToLocalTime(), t.Value, precision: TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task Version_probe_kills_freshclam_when_it_does_not_exit()
    {
        var db = Path.Combine(_root, "database");
        Directory.CreateDirectory(db);
        File.WriteAllText(Path.Combine(db, "daily.cvd"), "stub");
        var exe = Path.Combine(_root, "freshclam.exe");
        CompileHang(exe);

        var updater = new FreshclamUpdater(_root);
        var version = await updater.GetLocalDatabaseVersionAsync();

        Assert.Equal("Inconnu", version);
        Assert.DoesNotContain(
            Process.GetProcessesByName("freshclam"),
            process =>
            {
                try { return string.Equals(process.MainModule?.FileName, exe, StringComparison.OrdinalIgnoreCase); }
                catch { return false; }
            });
    }

    private static void CompileHang(string exe)
    {
        var source = Path.Combine(Path.GetDirectoryName(exe)!, "hang.cs");
        File.WriteAllText(source, "public static class Hang { public static void Main() { System.Threading.Thread.Sleep(30000); } }");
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
        Assert.True(process.WaitForExit(60000), "compilation du faux freshclam trop lente");
        Assert.True(process.ExitCode == 0, stdout.GetAwaiter().GetResult() + stderr.GetAwaiter().GetResult());
        Assert.True(File.Exists(exe));
    }
}

public sealed class YaraForgeUpdaterTests : IDisposable
{
    private readonly string _rulesDir;

    public YaraForgeUpdaterTests()
    {
        _rulesDir = Path.Combine(Path.GetTempPath(), "optiscan_yara_upd_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_rulesDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_rulesDir, recursive: true); } catch { }
    }

    [Fact]
    public void LoadPersistedMeta_reads_version_and_date()
    {
        var meta = Path.Combine(_rulesDir, ".optiscan-yara-meta.txt");
        File.WriteAllText(meta, "2025.12-core\n2025-12-01T10:15:00.0000000Z");

        var updater = new YaraForgeUpdater(_rulesDir);

        Assert.Equal("2025.12-core", updater.GetRulesPackVersionDisplay());
        Assert.NotEqual("—", updater.GetRulesLastUpdateDisplay());
    }

    [Fact]
    public void Partial_publish_keeps_existing_rules_and_drops_temporary_files()
    {
        var staging = Path.Combine(_rulesDir, "staging");
        var rules = Path.Combine(_rulesDir, "rules");
        Directory.CreateDirectory(staging);
        Directory.CreateDirectory(Path.Combine(rules, "kept.yar"));
        File.WriteAllText(Path.Combine(staging, "kept.yar"), "rule kept { condition: true }");
        File.WriteAllText(Path.Combine(rules, "already.yar"), "rule old { condition: true }");

        var published = YaraForgeUpdater.TryPublishStagedRules(staging, rules, out var installed);

        Assert.False(published);
        Assert.Equal(0, installed);
        Assert.Equal("rule old { condition: true }", File.ReadAllText(Path.Combine(rules, "already.yar")));
        Assert.False(File.Exists(Path.Combine(rules, "kept.yar.optiscan-new")));
    }

    [Fact]
    public void Publish_replaces_rules_only_when_every_file_is_copied()
    {
        var staging = Path.Combine(_rulesDir, "staging-ok");
        var rules = Path.Combine(_rulesDir, "rules-ok");
        Directory.CreateDirectory(staging);
        File.WriteAllText(Path.Combine(staging, "one.yar"), "rule one { condition: true }");
        File.WriteAllText(Path.Combine(staging, "two.yar"), "rule two { condition: true }");

        var published = YaraForgeUpdater.TryPublishStagedRules(staging, rules, out var installed);

        Assert.True(published);
        Assert.Equal(2, installed);
        Assert.Equal("rule one { condition: true }", File.ReadAllText(Path.Combine(rules, "one.yar")));
        Assert.Equal("rule two { condition: true }", File.ReadAllText(Path.Combine(rules, "two.yar")));
    }

    [Fact]
    public async Task A_second_rules_update_is_rejected_while_the_gate_is_held()
    {
        LocalizationService.ApplyCulture("fr-FR");
        var updater = new YaraForgeUpdater(_rulesDir);
        Assert.True(updater.TryHoldUpdateGateForTests());
        try
        {
            var result = await updater.UpdateAsync();
            Assert.False(result.Success);
            Assert.Equal(LocalizationService.GetString("YaraForge_AlreadyRunning"), result.Message);
            updater.CancelUpdate();
        }
        finally
        {
            updater.ReleaseUpdateGateForTests();
        }
    }

    [Fact]
    public void EnableAutoUpdate_toggles_timer_state()
    {
        var updater = new YaraForgeUpdater(_rulesDir);
        updater.EnableAutoUpdate(TimeSpan.FromHours(12));
        Assert.True(updater.IsAutoUpdateEnabled);
        updater.DisableAutoUpdate();
        Assert.False(updater.IsAutoUpdateEnabled);
    }
}

[Collection(nameof(FreshclamUpdaterTests))]
public sealed class FreshclamUpdateGateTests
{
    [Fact]
    public async Task A_second_freshclam_update_is_rejected_while_the_gate_is_held()
    {
        LocalizationService.ApplyCulture("fr-FR");
        var dir = Path.Combine(Path.GetTempPath(), "optiscan_freshclam_gate_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var updater = new FreshclamUpdater(dir);
            Assert.True(updater.TryHoldUpdateGateForTests());
            try
            {
                var result = await updater.UpdateAsync();
                Assert.False(result.Success);
                Assert.Equal(LocalizationService.GetString("Freshclam_AlreadyUpdating"), result.Message);
                updater.CancelUpdate();
            }
            finally
            {
                updater.ReleaseUpdateGateForTests();
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}

public sealed class PdfReportGeneratorTests
{
    public PdfReportGeneratorTests() => LocalizationService.ApplyCulture("fr-FR");

    [Fact]
    public void GenerateReport_produces_valid_pdf_bytes()
    {
        var result = new ScanResult
        {
            Type = ScanType.Folder,
            TargetPath = Path.GetTempPath(),
            Status = ScanStatus.Completed,
            StartedAt = DateTime.Now.AddMinutes(-2),
            FinishedAt = DateTime.Now,
            FilesScanned = 12,
        };

        var bytes = new PdfReportGenerator().GenerateReport(result);

        Assert.NotEmpty(bytes);
        Assert.Equal("%PDF", Encoding.ASCII.GetString(bytes.AsSpan(0, 4)));
    }
}
