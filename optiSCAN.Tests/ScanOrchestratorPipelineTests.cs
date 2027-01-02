// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Pipelines de <see cref="ScanOrchestrator"/> (dossier, liste de fichiers, multi-cibles) avec des
/// moteurs factices : conversion des correspondances YARA, progression, scan incomplet,
/// erreurs, annulation et exclusions. Les exclusions sont celles d'une instance isolée, pas
/// les préférences de l'utilisateur.
/// </summary>
public sealed class ScanOrchestratorPipelineTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_orch_" + Guid.NewGuid().ToString("N"));
    private readonly ExclusionSettings _exclusions = new();

    public ScanOrchestratorPipelineTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private string Touch(string name, string? folder = null)
    {
        var dir = folder ?? _root;
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, "x");
        return path;
    }

    private ScanOrchestrator Orchestrator(FakeClam clam, FakeYara yara) =>
        new(clam, yara, new DefaultUserPreferencesAccessor(), new FixedExclusions(_exclusions));

    [Fact]
    public async Task Folder_scan_converts_yara_matches_into_threats_and_reports_progress()
    {
        var f1 = Touch("a.bin");
        var f2 = Touch("b.bin");
        var f3 = Touch("c.bin", Path.Combine(_root, "sub"));
        var yara = new FakeYara
        {
            IsAvailable = true,
            FolderHandler = (_, progress, _) =>
            {
                progress?.Report("scanning");
                progress?.Report("scanning");
                return Task.FromResult(new List<YaraMatch>
                {
                    new() { FilePath = f1, RuleName = "RuleA" },
                    new() { FilePath = f1, RuleName = "RuleA" },               // doublon : une seule menace
                    new() { FilePath = f2, RuleName = "SuspiciousDownloads" }, // règle exclue par défaut
                    new() { FilePath = f3, RuleName = "RuleB" },
                });
            },
        };
        var reports = new List<ScanProgress>();

        var result = await Orchestrator(new FakeClam(), yara).ScanFolderAsync(_root, new SyncProgress<ScanProgress>(reports.Add));

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(2, result.ThreatsFound);
        Assert.Equal(3, result.FilesScanned);
        Assert.Contains(reports, p => p.Phase == ScanPhase.ThreatFound);
        Assert.Contains(reports, p => p.Phase == ScanPhase.Starting && p.TotalFiles == 3);
        // ScanOrchestrator relaie YARA via Progress<T> : le rappel peut arriver après la fin du scan.
        var deadline = DateTime.UtcNow.AddSeconds(2);
        while (DateTime.UtcNow < deadline && !reports.Exists(p => p.Phase == ScanPhase.Scanning))
            await Task.Delay(20);
        Assert.Contains(reports, p => p.Phase == ScanPhase.Scanning);
    }

    [Fact]
    public async Task Folder_scan_skips_excluded_files_when_counting_for_progress()
    {
        Touch("kept.bin");
        var excluded = Touch("ignored.bin");
        _exclusions.ExcludedFilePaths.Add(excluded);
        var reports = new List<ScanProgress>();

        var result = await Orchestrator(new FakeClam(), new FakeYara { IsAvailable = true })
            .ScanFolderAsync(_root, new SyncProgress<ScanProgress>(reports.Add));

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Contains(reports, p => p.Phase == ScanPhase.Starting && p.TotalFiles == 1);
    }

    [Fact]
    public async Task Background_folder_scan_does_not_count_files_up_front()
    {
        Touch("a.bin");
        var yara = new FakeYara
        {
            IsAvailable = true,
            FolderHandler = (_, progress, _) =>
            {
                progress?.Report("one");
                progress?.Report("two");
                return Task.FromResult(new List<YaraMatch>());
            },
        };

        var result = await Orchestrator(new FakeClam(), yara).ScanFolderBackgroundAsync(_root, ScanType.RemovableDrive);

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(ScanType.RemovableDrive, result.Type);
        Assert.Equal(1, yara.FolderCalls);
    }

    [Fact]
    public async Task Incomplete_yara_scan_is_an_error_but_keeps_the_partial_matches()
    {
        var f1 = Touch("a.bin");
        var yara = new FakeYara
        {
            IsAvailable = true,
            FolderHandler = (_, _, _) => throw new YaraScanIncompleteException(
                "yara interrompu", [new YaraMatch { FilePath = f1, RuleName = "Partial" }]),
        };

        var result = await Orchestrator(new FakeClam(), yara).ScanFolderAsync(_root);

        Assert.Equal(ScanStatus.Error, result.Status);
        Assert.Equal(1, result.ThreatsFound);
        Assert.Contains("yara interrompu", result.ErrorMessage);
    }

    [Fact]
    public async Task Yara_failure_is_reported_as_an_error_and_not_as_a_clean_scan()
    {
        Touch("a.bin");
        var yara = new FakeYara
        {
            IsAvailable = true,
            FolderHandler = (_, _, _) => throw new InvalidOperationException("règles corrompues"),
        };

        var result = await Orchestrator(new FakeClam(), yara).ScanFolderAsync(_root);

        Assert.NotEqual(ScanStatus.Completed, result.Status);
    }

    [Fact]
    public async Task Yara_failure_on_a_single_file_is_reported_as_an_error()
    {
        var file = Touch("a.bin");
        var yara = new FakeYara
        {
            IsAvailable = true,
            FileHandler = (_, _) => throw new InvalidOperationException("binaire manquant"),
        };

        var result = await Orchestrator(new FakeClam(), yara).ScanFileAsync(file);

        Assert.NotEqual(ScanStatus.Completed, result.Status);
    }

    [Fact]
    public async Task Excluded_yara_file_match_is_dropped_on_a_single_file_scan()
    {
        var file = Touch("a.bin");
        var yara = new FakeYara
        {
            IsAvailable = true,
            FileHandler = (path, _) => Task.FromResult(new List<YaraMatch> { new() { FilePath = path, RuleName = "SuspiciousDownloads" } }),
        };

        var result = await Orchestrator(new FakeClam(), yara).ScanFileAsync(file);

        Assert.Equal(0, result.ThreatsFound);
    }

    [Fact]
    public async Task Cancelled_yara_scan_reports_cancellation()
    {
        var file = Touch("a.bin");
        var yara = new FakeYara
        {
            IsAvailable = true,
            FileHandler = (_, _) => throw new OperationCanceledException(),
        };

        var result = await Orchestrator(new FakeClam(), yara).ScanFileAsync(file);

        Assert.Equal(ScanStatus.Cancelled, result.Status);
    }

    [Fact]
    public async Task File_list_without_any_scannable_file_completes_without_calling_engines()
    {
        var excluded = Touch("ignored.bin");
        _exclusions.ExcludedFilePaths.Add(excluded);
        var clam = new FakeClam();
        var yara = new FakeYara { IsAvailable = true };

        var result = await Orchestrator(clam, yara).ScanFileListAsync([excluded, excluded], _root, ScanType.RemovableDrive);

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(0, result.FilesScanned);
        Assert.Equal(ScanType.RemovableDrive, result.Type);
        Assert.Equal(0, clam.ListCalls);
        Assert.Equal(0, yara.FilesCalls);
    }

    [Fact]
    public async Task File_list_deduplicates_paths_and_reports_yara_progress()
    {
        var a = Touch("a.bin");
        var b = Touch("b.bin");
        var seen = new List<string>();
        var yara = new FakeYara
        {
            IsAvailable = true,
            FilesHandler = (files, progress, _) =>
            {
                seen.AddRange(files);
                for (var i = 0; i < files.Count; i++)
                    progress?.Report("file");
                return Task.FromResult(new List<YaraMatch> { new() { FilePath = b, RuleName = "ListRule" } });
            },
        };
        var reports = new List<ScanProgress>();

        var result = await Orchestrator(new FakeClam(), yara)
            .ScanFileListAsync([a, b, a.ToUpperInvariant()], _root, ScanType.Folder, new SyncProgress<ScanProgress>(reports.Add));

        Assert.Equal(2, seen.Count);
        Assert.Equal(1, result.ThreatsFound);
        Assert.Contains(reports, p => p.Phase == ScanPhase.Starting && p.TotalFiles == 2);
        Assert.Contains(reports, p => p.Phase == ScanPhase.Completed);
    }

    [Fact]
    public async Task Sequential_file_list_scan_runs_clamav_before_yara()
    {
        var a = Touch("a.bin");
        var order = new List<string>();
        var clam = new FakeClam { ListHandler = (files, target) => { order.Add("clam"); return Task.FromResult(Done(target, files.Count)); } };
        var yara = new FakeYara
        {
            IsAvailable = true,
            FilesHandler = (_, _, _) => { order.Add("yara"); return Task.FromResult(new List<YaraMatch>()); },
        };

        var result = await Orchestrator(clam, yara).ScanFileListAsync([a], _root, ScanType.Folder, null, default, scanEnginesSequentially: true);

        Assert.Equal(["clam", "yara"], order);
        Assert.Equal(ScanStatus.Completed, result.Status);
    }

    [Fact]
    public async Task Sequential_file_list_scan_stops_between_engines_when_cancelled()
    {
        var a = Touch("a.bin");
        using var cts = new CancellationTokenSource();
        var clam = new FakeClam
        {
            ListHandler = (files, target) =>
            {
                cts.Cancel();
                return Task.FromResult(Done(target, files.Count));
            },
        };
        var yara = new FakeYara { IsAvailable = true };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Orchestrator(clam, yara).ScanFileListAsync([a], _root, ScanType.Folder, null, cts.Token, scanEnginesSequentially: true));
        Assert.Equal(0, yara.FilesCalls);
    }

    [Fact]
    public async Task Yara_failure_on_a_file_list_is_not_reported_as_clean()
    {
        var a = Touch("a.bin");
        var yara = new FakeYara
        {
            IsAvailable = true,
            FilesHandler = (_, _, _) => throw new InvalidOperationException("boom"),
        };

        var result = await Orchestrator(new FakeClam(), yara).ScanFileListAsync([a], _root);

        Assert.NotEqual(ScanStatus.Completed, result.Status);
    }

    [Fact]
    public async Task Quick_scan_walks_every_priority_target()
    {
        var clam = new FakeClam();

        var result = await Orchestrator(clam, new FakeYara { IsAvailable = false }).QuickScanAsync();

        Assert.Equal(ScanType.QuickScan, result.Type);
        Assert.True(clam.FolderCalls >= 1);
    }

    [Fact]
    public async Task Full_scan_walks_every_fixed_drive()
    {
        var clam = new FakeClam();

        var result = await Orchestrator(clam, new FakeYara { IsAvailable = false }).FullScanAsync();

        Assert.Equal(ScanType.FullScan, result.Type);
        Assert.True(clam.FolderCalls >= 1);
    }

    private static ScanResult Done(string target, int files) => new()
    {
        Type = ScanType.Folder,
        TargetPath = target,
        Status = ScanStatus.Completed,
        FilesScanned = files,
    };

    private sealed class FixedExclusions(ExclusionSettings current) : IExclusionSettingsAccessor
    {
        public ExclusionSettings Current { get; } = current;
    }

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private sealed class FakeClam : IClamAvOrchestratorBackend
    {
        private int _folderCalls;
        public int FolderCalls => Volatile.Read(ref _folderCalls);
        public int ListCalls { get; private set; }
        public Func<IReadOnlyList<string>, string, Task<ScanResult>>? ListHandler { get; init; }

        public bool IsClamAvInstalled() => true;

        public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.File, TargetPath = filePath, Status = ScanStatus.Completed, FilesScanned = 1 });

        public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _folderCalls);
            return Task.FromResult(Done(folderPath, 0));
        }

        public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
        {
            ListCalls++;
            return ListHandler?.Invoke(files, targetPath) ?? Task.FromResult(Done(targetPath, files.Count));
        }
    }

    private sealed class FakeYara : IYaraOrchestratorBackend
    {
        public bool IsAvailable { get; init; }
        public int RulesCount => 1;
        public int FolderCalls { get; private set; }
        public int FilesCalls { get; private set; }
        public Func<string, CancellationToken, Task<List<YaraMatch>>>? FileHandler { get; init; }
        public Func<string, IProgress<string>?, CancellationToken, Task<List<YaraMatch>>>? FolderHandler { get; init; }
        public Func<IReadOnlyList<string>, IProgress<string>?, CancellationToken, Task<List<YaraMatch>>>? FilesHandler { get; init; }

        public Task<List<YaraMatch>> ScanFileAsync(string filePath, CancellationToken ct = default) =>
            FileHandler?.Invoke(filePath, ct) ?? Task.FromResult(new List<YaraMatch>());

        public Task<List<YaraMatch>> ScanFolderAsync(string folderPath, IProgress<string>? progress = null, CancellationToken ct = default)
        {
            FolderCalls++;
            return FolderHandler?.Invoke(folderPath, progress, ct) ?? Task.FromResult(new List<YaraMatch>());
        }

        public Task<List<YaraMatch>> ScanFilesAsync(IReadOnlyList<string> files, IProgress<string>? progress = null, CancellationToken ct = default)
        {
            FilesCalls++;
            return FilesHandler?.Invoke(files, progress, ct) ?? Task.FromResult(new List<YaraMatch>());
        }
    }
}
