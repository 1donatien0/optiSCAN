// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// <see cref="YaraEngine"/> avec le vrai <c>yara64.exe</c> du dépôt et des règles écrites par le
/// test (un marqueur inoffensif, pas la chaîne EICAR) : analyse de dossier, de liste de fichiers,
/// avec et sans règles compilées, scan incomplet et annulation. Comme
/// <see cref="EicarIntegrationTests"/>, le scanner tourne en processus ordinaire : le
/// confinement est couvert par <c>ScannerSandboxTests</c>.
/// </summary>
[Collection("ScannerSandbox")]
public sealed class YaraEngineFolderScanTests : IDisposable
{
    private const string Marker = "OPTISCAN_MARKER_9d41f";
    private const string MarkerRule = "rule OptiScan_Marker { strings: $a = \"" + Marker + "\" condition: $a }";

    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_yfs_" + Guid.NewGuid().ToString("N"));
    private readonly string _rules;
    private readonly string _samples;

    public YaraEngineFolderScanTests()
    {
        ScannerSandbox.OverrideRequired = false;
        _rules = Path.Combine(_root, "rules");
        _samples = Path.Combine(_root, "samples");
        Directory.CreateDirectory(_rules);
        Directory.CreateDirectory(_samples);
    }

    public void Dispose()
    {
        ScannerSandbox.OverrideRequired = false;
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private static string? RealYaraDirectory()
    {
        var exe = Environment.Is64BitProcess ? "yara64.exe" : "yara32.exe";
        var dir = Path.Combine(AppContext.BaseDirectory, "yara");
        return File.Exists(Path.Combine(dir, exe)) ? dir : null;
    }

    /// <summary>Moteur sur le vrai yara ; <paramref name="withCompiler"/> faux : seul yara64.exe est copié, sans yarac.</summary>
    private YaraEngine? Engine(string rules = MarkerRule, bool withCompiler = true)
    {
        var real = RealYaraDirectory();
        if (real == null)
        {
            if (EicarIntegrationTests.EnginesRequired)
                Assert.Fail("YARA introuvable alors que OPTISCAN_REQUIRE_ENGINES=1.");
            Assert.Skip("yara64.exe absent du dossier de test");
            return null;
        }

        File.WriteAllText(Path.Combine(_rules, "marker.yar"), rules);
        var yaraDir = real;
        if (!withCompiler)
        {
            yaraDir = Path.Combine(_root, "yara-only");
            Directory.CreateDirectory(yaraDir);
            var exe = Environment.Is64BitProcess ? "yara64.exe" : "yara32.exe";
            File.Copy(Path.Combine(real, exe), Path.Combine(yaraDir, exe));
        }

        return new YaraEngine(yaraDir, _rules, new FixedExclusions(new ExclusionSettings()));
    }

    private string Sample(string name, string content, string? folder = null)
    {
        var dir = folder ?? _samples;
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task Folder_scan_with_compiled_rules_reports_the_matching_files()
    {
        var engine = Engine()!;
        var hit = Sample("hit.txt", "xx " + Marker + " yy", Path.Combine(_samples, "nested"));
        Sample("clean.txt", "nothing to see");
        var progress = new List<string>();

        var matches = await engine.ScanFolderAsync(_samples, new SyncProgress<string>(progress.Add));

        var match = Assert.Single(matches);
        Assert.Equal("OptiScan_Marker", match.RuleName);
        Assert.Equal(hit, match.FilePath, ignoreCase: true);
        Assert.True(engine.HasCompiled);
        Assert.NotEmpty(progress);
    }

    [Fact]
    public async Task Folder_scan_without_the_compiler_falls_back_to_one_scan_per_rule_file()
    {
        var engine = Engine(withCompiler: false)!;
        var hit = Sample("hit.txt", Marker);
        Sample("clean.txt", "nothing");
        var progress = new List<string>();

        var matches = await engine.ScanFolderAsync(_samples, new SyncProgress<string>(progress.Add));

        Assert.False(engine.HasCompiled);
        Assert.Equal(hit, Assert.Single(matches).FilePath, ignoreCase: true);
        Assert.Contains(progress, line => line.Contains("marker", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task File_list_scan_skips_missing_and_excluded_files_and_reports_matches()
    {
        var engine = Engine()!;
        var hit = Sample("détecté é.txt", Marker);
        var clean = Sample("clean.txt", "nothing");
        var progress = new List<string>();

        var matches = await engine.ScanFilesAsync(
            [hit, clean, Path.Combine(_samples, "missing.txt")], new SyncProgress<string>(progress.Add));

        Assert.Equal(hit, Assert.Single(matches).FilePath, ignoreCase: true);
        Assert.NotEmpty(progress);
    }

    [Fact]
    public async Task File_list_scan_without_the_compiler_scans_each_rule_file()
    {
        var engine = Engine(withCompiler: false)!;
        var hit = Sample("hit.txt", Marker);

        var matches = await engine.ScanFilesAsync([hit]);

        Assert.Equal(hit, Assert.Single(matches).FilePath, ignoreCase: true);
    }

    [Fact]
    public async Task File_list_of_only_missing_files_yields_nothing()
    {
        var engine = Engine()!;

        Assert.Empty(await engine.ScanFilesAsync([Path.Combine(_samples, "missing.txt")]));
        Assert.Empty(await engine.ScanFilesAsync([]));
    }

    [Fact]
    public async Task Broken_rule_file_makes_the_scan_incomplete_instead_of_clean()
    {
        var engine = Engine("rule Broken { condition: undefined_identifier }", withCompiler: false)!;
        Sample("any.txt", "content");

        var folder = await Assert.ThrowsAsync<YaraScanIncompleteException>(() => engine.ScanFolderAsync(_samples));
        Assert.Contains("code", folder.Message, StringComparison.OrdinalIgnoreCase);
        await Assert.ThrowsAsync<YaraScanIncompleteException>(() => engine.ScanFilesAsync([Path.Combine(_samples, "any.txt")]));
    }

    [Fact]
    public async Task Cancelled_folder_scan_throws_and_stops_yara()
    {
        var engine = Engine()!;
        Sample("hit.txt", Marker);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => engine.ScanFolderAsync(_samples, null, cts.Token));
    }

    [Fact]
    public async Task Missing_folder_and_unavailable_engine_return_no_match()
    {
        var engine = Engine()!;

        Assert.Empty(await engine.ScanFolderAsync(Path.Combine(_root, "absent")));
        Assert.False(await engine.IsMaliciousAsync(Sample("clean.txt", "nothing")));
        Assert.True(await engine.IsMaliciousAsync(Sample("hit.txt", Marker)));

        var unavailable = new YaraEngine(Path.Combine(_root, "no-yara"), Path.Combine(_root, "no-rules"), new FixedExclusions(new ExclusionSettings()));
        Assert.False(unavailable.IsAvailable);
        Assert.Empty(await unavailable.ScanFolderAsync(_samples));
        Assert.Empty(await unavailable.ScanFilesAsync([Sample("x.txt", Marker)]));
    }

    [Fact]
    public void Rule_count_is_cached_and_read_back_by_the_next_instance()
    {
        var first = Engine()!;
        var cache = Path.Combine(_rules, ".rules_count.cache");
        Assert.True(File.Exists(cache));

        var second = new YaraEngine(RealYaraDirectory(), _rules, new FixedExclusions(new ExclusionSettings()));

        Assert.Equal(1, first.RulesCount);
        Assert.Equal(first.RulesCount, second.RulesCount);
    }

    private sealed class FixedExclusions(ExclusionSettings current) : IExclusionSettingsAccessor
    {
        public ExclusionSettings Current { get; } = current;
    }

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
