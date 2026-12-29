// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Exécution réelle des processus de <see cref="WingetUpdateService"/> contre un faux
/// <c>winget.cmd</c> posé dans un dossier temporaire : le vrai winget du poste n'est jamais lancé
/// (le constructeur interne impose le chemin et ignore l'alias utilisateur, le PATH et le refus
/// de session élevée).
/// </summary>
public sealed class WingetUpdateServiceProcessTests
{
    private static readonly int CodeUpToDate = unchecked((int)0x8A15002B);
    private static readonly int CodeInvalidArguments = unchecked((int)0x8A150010);

    private static string Row(string name, string id, string installed, string available, string source) =>
        name.PadRight(14) + id.PadRight(13) + installed.PadRight(9) + available.PadRight(10) + source;

    private static string UpgradeTable(params string[] rows) =>
        string.Join("\r\n",
            new[]
            {
                "Name".PadRight(14) + "Id".PadRight(13) + "Version".PadRight(9) + "Available".PadRight(10) + "Source",
                new string('-', 52),
            }.Concat(rows).Append(rows.Length + " upgrades available."));

    private static string ListTable(string id, params string[] versions) =>
        string.Join("\r\n",
            new[]
            {
                "Name".PadRight(14) + "Id".PadRight(13) + "Version".PadRight(9) + "Source",
                new string('-', 40),
            }.Concat(versions.Select(v => "Some App".PadRight(14) + id.PadRight(13) + v.PadRight(9) + "winget")));

    /// <summary>Faux winget : routage par sous-commande et par identifiant de paquet.</summary>
    private sealed class FakeWinget : IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "optiscan_winget_" + Guid.NewGuid().ToString("N"));

        public FakeWinget(string? upgradeTable = null, string? listTable = null, bool rejectUninstallPrevious = false)
        {
            Directory.CreateDirectory(_dir);
            ExePath = Path.Combine(_dir, "winget.cmd");
            if (upgradeTable != null)
                File.WriteAllText(Path.Combine(_dir, "upgrade.txt"), upgradeTable);
            if (listTable != null)
                File.WriteAllText(Path.Combine(_dir, "list.txt"), listTable);
            if (rejectUninstallPrevious)
                File.WriteAllText(Path.Combine(_dir, "reject.txt"), "1");

            var script = string.Join("\r\n",
                "@echo off",
                "echo %* >> \"%~dp0calls.log\"",
                "if /i \"%~1\"==\"list\" goto list",
                "if /i \"%~1\"==\"uninstall\" goto uninstall",
                "echo %* | find \"Bad.Pkg\" >nul",
                "if not errorlevel 1 exit /b 1",
                "echo %* | find \"Reboot.Pkg\" >nul",
                "if not errorlevel 1 exit /b 3010",
                "echo %* | find \"Cancel.Pkg\" >nul",
                "if not errorlevel 1 exit /b 1223",
                "echo %* | find \"Same.Pkg\" >nul",
                $"if not errorlevel 1 exit /b {CodeUpToDate}",
                "echo %* | find \"--uninstall-previous\" >nul",
                $"if not errorlevel 1 if exist \"%~dp0reject.txt\" exit /b {CodeInvalidArguments}",
                "if exist \"%~dp0upgrade.txt\" (type \"%~dp0upgrade.txt\") else echo Upgrade finished",
                "exit /b 0",
                ":list",
                "if exist \"%~dp0list.txt\" type \"%~dp0list.txt\"",
                "exit /b 0",
                ":uninstall",
                "echo %* | find \"3.0.0\" >nul",
                "if not errorlevel 1 exit /b 5",
                "echo Removed",
                "exit /b 0",
                "");
            File.WriteAllText(ExePath, script);
        }

        /// <summary>Faux winget qui ne répond jamais : pour tester l'annulation.</summary>
        public static FakeWinget Hanging()
        {
            var fake = new FakeWinget();
            File.WriteAllText(fake.ExePath, "@echo off\r\nping -n 60 127.0.0.1 >nul\r\nexit /b 0\r\n");
            return fake;
        }

        public string ExePath { get; }

        public WingetUpdateService Service => new(ExePath);

        public string[] Calls
        {
            get
            {
                var log = Path.Combine(_dir, "calls.log");
                return File.Exists(log)
                    ? File.ReadAllLines(log).Where(l => l.Length > 0).ToArray()
                    : [];
            }
        }

        public void Dispose()
        {
            try { Directory.Delete(_dir, true); } catch { /* nettoyage best-effort */ }
        }
    }

    private static WingetPackageUpdate Package(string id, string installed = "1.0.0", string available = "2.0.0") =>
        new() { Name = "Some App", Id = id, InstalledVersion = installed, AvailableVersion = available };

    [Fact]
    public async Task GetAvailableUpdates_parses_the_table_printed_by_winget()
    {
        using var fake = new FakeWinget(upgradeTable: UpgradeTable(
            Row("Foo App", "Foo.App", "1.0.0", "2.0.0", "winget"),
            Row("Bar", "Bar.Tool", "3.1", "3.2", "winget")));

        var updates = await fake.Service.GetAvailableUpdatesAsync();

        Assert.Equal(2, updates.Count);
        Assert.Equal("Foo.App", updates[0].Id);
        Assert.Equal("1.0.0", updates[0].InstalledVersion);
        Assert.Equal("2.0.0", updates[0].AvailableVersion);
        Assert.Equal("Bar.Tool", updates[1].Id);
        var call = Assert.Single(fake.Calls);
        Assert.Contains("--include-unknown", call);
        Assert.Contains("--disable-interactivity", call);
    }

    [Fact]
    public async Task GetAvailableUpdates_returns_empty_when_output_has_no_table()
    {
        using var fake = new FakeWinget();

        var updates = await fake.Service.GetAvailableUpdatesAsync();

        Assert.Empty(updates);
    }

    [Fact]
    public async Task Missing_winget_executable_is_reported_as_unavailable()
    {
        var service = new WingetUpdateService(Path.Combine(Path.GetTempPath(), "optiscan_no_winget_" + Guid.NewGuid().ToString("N"), "winget.cmd"));

        Assert.Empty(await service.GetAvailableUpdatesAsync());
        Assert.Empty(await service.UpgradePackagesAsync([Package("Foo.App")], _ => { }));
        Assert.Equal(-1, await service.UpgradeAllAsync(_ => { }));
    }

    [Fact]
    public async Task GetAvailableUpdates_stops_winget_when_cancelled()
    {
        using var fake = FakeWinget.Hanging();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(600));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => fake.Service.GetAvailableUpdatesAsync(cts.Token));
    }

    [Fact]
    public async Task UpgradePackages_stops_winget_when_cancelled()
    {
        using var fake = FakeWinget.Hanging();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(600));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => fake.Service.UpgradePackagesAsync([Package("Foo.App")], _ => { }, null, cts.Token));
    }

    [Fact]
    public async Task UpgradePackages_classifies_each_exit_code_and_reports_progress()
    {
        using var fake = new FakeWinget();
        var lines = new List<string>();
        var completed = new List<WingetUpgradeResult>();

        var results = await fake.Service.UpgradePackagesAsync(
            [
                Package("Foo.App"),
                Package("Bad.Pkg"),
                Package("Reboot.Pkg"),
                Package("Cancel.Pkg"),
                Package("Same.Pkg"),
            ],
            lines.Add,
            new SyncProgress<WingetUpgradeResult>(completed.Add));

        Assert.Equal(
            [
                WingetUpgradeStatus.Succeeded,
                WingetUpgradeStatus.Failed,
                WingetUpgradeStatus.RebootRequired,
                WingetUpgradeStatus.CancelledByUser,
                WingetUpgradeStatus.AlreadyUpToDate,
            ],
            results.Select(r => r.Status));
        Assert.Equal(5, completed.Count);
        Assert.Equal(1, results[1].ExitCode);
        Assert.Contains("Upgrade finished", lines);
    }

    [Fact]
    public async Task UpgradePackages_removes_leftover_versions_after_success()
    {
        using var fake = new FakeWinget(listTable: ListTable("Foo.App", "3.0.0", "4.0.0", "7.0.0"));
        var lines = new List<string>();

        var results = await fake.Service.UpgradePackagesAsync(
            [Package("Foo.App", "4.0.0", "7.0.0")], lines.Add);

        Assert.Equal(WingetUpgradeStatus.Succeeded, Assert.Single(results).Status);
        // 4.0.0 est retirée, 3.0.0 échoue (code 5) : l'échec est signalé sans interrompre le lot.
        Assert.Contains(fake.Calls, c => c.StartsWith("uninstall", StringComparison.Ordinal) && c.Contains("4.0.0"));
        Assert.Contains(fake.Calls, c => c.StartsWith("uninstall", StringComparison.Ordinal) && c.Contains("3.0.0"));
        Assert.Contains("Removed", lines);
    }

    [Fact]
    public async Task UpgradePackages_skips_cleanup_for_failures_and_side_by_side_runtimes()
    {
        using var fake = new FakeWinget(listTable: ListTable("Bad.Pkg", "1.0.0", "2.0.0"));

        var results = await fake.Service.UpgradePackagesAsync(
            [Package("Bad.Pkg"), Package("Microsoft.VCRedist.2015+.x64"), Package("Foo.Unknown", "1.0", "Unknown")],
            _ => { });

        Assert.Equal(WingetUpgradeStatus.Failed, results[0].Status);
        Assert.DoesNotContain(fake.Calls, c => c.StartsWith("list", StringComparison.Ordinal));
        Assert.DoesNotContain(fake.Calls, c => c.StartsWith("uninstall", StringComparison.Ordinal));
        // Le runtime cohabitant est mis à niveau sans --uninstall-previous.
        Assert.DoesNotContain(
            fake.Calls.Where(c => c.Contains("VCRedist", StringComparison.Ordinal)),
            c => c.Contains("--uninstall-previous", StringComparison.Ordinal));
    }

    [Fact]
    public async Task UpgradeAll_returns_the_exit_code_and_cleans_listed_packages()
    {
        using var fake = new FakeWinget(listTable: ListTable("Foo.App", "6.0.0", "7.0.0"));
        var lines = new List<string>();

        var code = await fake.Service.UpgradeAllAsync(lines.Add, [Package("Foo.App", "6.0.0", "7.0.0")]);

        Assert.Equal(0, code);
        Assert.Contains(fake.Calls, c => c.Contains("--all", StringComparison.Ordinal));
        Assert.Contains(fake.Calls, c => c.StartsWith("uninstall", StringComparison.Ordinal) && c.Contains("6.0.0"));
    }

    [Fact]
    public async Task UpgradeAll_without_packages_to_clean_only_upgrades()
    {
        using var fake = new FakeWinget();

        var code = await fake.Service.UpgradeAllAsync(_ => { });

        Assert.Equal(0, code);
        Assert.Single(fake.Calls);
    }

    [Fact]
    public async Task UpgradeAll_retries_without_uninstall_previous_when_winget_rejects_it()
    {
        using var fake = new FakeWinget(rejectUninstallPrevious: true);

        var code = await fake.Service.UpgradeAllAsync(_ => { });

        Assert.Equal(0, code);
        Assert.Equal(2, fake.Calls.Length);
        Assert.Contains("--uninstall-previous", fake.Calls[0]);
        Assert.DoesNotContain("--uninstall-previous", fake.Calls[1]);
    }

    [Fact]
    public async Task UpgradePackage_retries_without_uninstall_previous_when_winget_rejects_it()
    {
        using var fake = new FakeWinget(rejectUninstallPrevious: true);

        var results = await fake.Service.UpgradePackagesAsync([Package("Foo.App")], _ => { });

        Assert.Equal(WingetUpgradeStatus.Succeeded, Assert.Single(results).Status);
        var upgrades = fake.Calls.Where(c => c.StartsWith("upgrade", StringComparison.Ordinal)).ToArray();
        Assert.Equal(2, upgrades.Length);
        Assert.DoesNotContain("--uninstall-previous", upgrades[1]);
    }

    [Fact]
    public async Task UpgradeAll_stops_winget_when_cancelled()
    {
        using var fake = FakeWinget.Hanging();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(600));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => fake.Service.UpgradeAllAsync(_ => { }, null, cts.Token));
    }

    /// <summary><see cref="Progress{T}"/> poste sur le pool : ce relais est synchrone, donc déterministe.</summary>
    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
