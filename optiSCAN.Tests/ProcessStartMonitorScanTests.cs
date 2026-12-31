// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;
using System.Reflection;

namespace optiSCAN.Tests;

/// <summary>
/// Traitement d'un lancement de processus par <see cref="ProcessStartMonitor"/> : ouverture du
/// fichier sous le jeton du processus, filtres (exclusion, taille, type), analyse, notification,
/// quarantaine automatique et déduplication. Le processus déclencheur est celui des tests ; WMI
/// n'est pas sollicité (le flux d'événements est couvert par les tests de démarrage et d'arrêt).
/// </summary>
public sealed class ProcessStartMonitorScanTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_psm_" + Guid.NewGuid().ToString("N"));
    private readonly ExclusionSettings _exclusions = new();
    private readonly RecordingSink _sink = new();
    private readonly List<IDisposable> _disposables = [];

    public ProcessStartMonitorScanTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        foreach (var d in _disposables)
            d.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private (ProcessStartMonitor Monitor, CountingYara Yara) Build(bool detect = true)
    {
        var yara = new CountingYara(detect);
        var orchestrator = new ScanOrchestrator(
            new NeutralClam(), yara, new DefaultUserPreferencesAccessor(), new FixedExclusions(_exclusions));
        var quarantine = new QuarantineManager(Path.Combine(_root, "q"));
        var monitor = new ProcessStartMonitor(
            orchestrator, quarantine, _sink,
            exclusions: new FixedExclusions(_exclusions));
        _disposables.Add(monitor);
        _disposables.Add(quarantine);
        return (monitor, yara);
    }

    private string Sample(string name, string content = "MZ-not-really")
    {
        var path = Path.Combine(_root, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task Detected_executable_notifies_raises_the_event_and_stays_in_place_without_auto_quarantine()
    {
        var (monitor, yara) = Build();
        var file = Sample("payload.exe");
        ThreatInfo? raised = null;
        monitor.ThreatDetected += (_, threat) => raised = threat;

        await monitor.HandlePathAsync(file, Environment.ProcessId);

        Assert.Equal(1, yara.Calls);
        Assert.NotNull(raised);
        Assert.Equal(file, raised!.FilePath, ignoreCase: true);
        Assert.Equal(file, Assert.Single(_sink.Detected).FilePath, ignoreCase: true);
        Assert.Empty(_sink.Quarantined);
        Assert.True(File.Exists(file));
    }

    [Fact]
    public async Task Auto_quarantine_moves_the_detected_file_and_announces_it()
    {
        _exclusions.AutoQuarantineEnabled = true;
        var (monitor, _) = Build();
        var file = Sample("payload.exe");

        await monitor.HandlePathAsync(file, Environment.ProcessId);

        Assert.False(File.Exists(file));
        Assert.Single(_sink.Quarantined);
    }

    [Fact]
    public async Task Clean_file_raises_nothing()
    {
        var (monitor, yara) = Build(detect: false);
        var file = Sample("clean.exe");
        var raised = 0;
        monitor.ThreatDetected += (_, _) => raised++;

        await monitor.HandlePathAsync(file, Environment.ProcessId);

        Assert.Equal(1, yara.Calls);
        Assert.Equal(0, raised);
        Assert.Empty(_sink.Detected);
    }

    [Fact]
    public async Task Same_file_started_twice_within_the_window_is_scanned_once()
    {
        var (monitor, yara) = Build(detect: false);
        var file = Sample("again.exe");

        await monitor.HandlePathAsync(file, Environment.ProcessId);
        await monitor.HandlePathAsync(file, Environment.ProcessId);

        Assert.Equal(1, yara.Calls);
        Assert.Equal(1, monitor.RecentScansCount);
    }

    [Fact]
    public async Task Excluded_file_is_not_scanned()
    {
        var (monitor, yara) = Build();
        var file = Sample("ignored.exe");
        _exclusions.ExcludedFilePaths.Add(file);

        await monitor.HandlePathAsync(file, Environment.ProcessId);

        Assert.Equal(0, yara.Calls);
        Assert.Empty(_sink.Detected);
    }

    [Fact]
    public async Task Plain_text_file_that_is_neither_risky_nor_an_executable_is_skipped()
    {
        var (monitor, yara) = Build();
        var file = Sample("notes.txt", "just some notes");

        await monitor.HandlePathAsync(file, Environment.ProcessId);

        Assert.Equal(0, yara.Calls);
    }

    [Fact]
    public async Task Missing_file_and_unknown_process_are_ignored_quietly()
    {
        var (monitor, yara) = Build();

        await monitor.HandlePathAsync(Path.Combine(_root, "gone.exe"), Environment.ProcessId);
        await monitor.HandlePathAsync(Sample("orphan.exe"), int.MaxValue);

        Assert.Equal(0, yara.Calls);
    }

    [Fact]
    public async Task Image_larger_than_the_scan_limit_is_left_alone()
    {
        var (monitor, yara) = Build();
        var file = Path.Combine(_root, "huge.exe");
        using (var stream = new FileStream(file, FileMode.Create, FileAccess.Write))
            stream.SetLength((256L * 1024 * 1024) + 1); // fichier creux sur NTFS

        await monitor.HandlePathAsync(file, Environment.ProcessId);

        Assert.Equal(0, yara.Calls);
    }

    [Fact]
    public async Task Disposed_monitor_ignores_new_launches()
    {
        var (monitor, yara) = Build();
        var file = Sample("late.exe");
        monitor.Dispose();

        await monitor.HandlePathAsync(file, Environment.ProcessId);

        Assert.Equal(0, yara.Calls);
    }

    [Fact]
    public async Task Disposing_while_a_launch_waits_cancels_it_before_the_scan()
    {
        var (monitor, yara) = Build();
        var file = Sample("slow.exe");

        var pending = monitor.HandlePathAsync(file, Environment.ProcessId);
        monitor.Dispose();
        await pending;

        Assert.Equal(0, yara.Calls);
    }

    [Fact]
    public void Candidates_come_from_the_image_and_from_the_command_line_of_script_hosts_only()
    {
        var image = Sample("host.exe");
        var script = Sample("run.vbs");
        var resolve = typeof(ProcessStartMonitor).GetMethod("ResolvePathsToScan", BindingFlags.NonPublic | BindingFlags.Static)!;

        var forScriptHost = ((IEnumerable<string>)resolve.Invoke(null, ["wscript.exe", image, $"wscript.exe \"{script}\" \\\\evil\\share\\x.js"])!).ToList();
        var forOtherProcess = ((IEnumerable<string>)resolve.Invoke(null, ["notepad.exe", image, $"notepad.exe \"{script}\""])!).ToList();
        var noImage = ((IEnumerable<string>)resolve.Invoke(null, ["notepad.exe", null, null])!).ToList();

        Assert.Contains(image, forScriptHost);
        Assert.Contains(script, forScriptHost);
        Assert.DoesNotContain(forScriptHost, p => p.StartsWith(@"\\", StringComparison.Ordinal));
        Assert.Equal([image], forOtherProcess);
        Assert.Empty(noImage);
    }

    [Fact]
    public void Local_candidate_paths_reject_odd_shapes()
    {
        Assert.False(ProcessStartMonitor.IsLocalCandidatePath(@"C:\a:b\x.exe"));
        Assert.False(ProcessStartMonitor.IsLocalCandidatePath(@"C:\a\\b.exe"));
        Assert.False(ProcessStartMonitor.IsLocalCandidatePath("C://x.exe"));
        Assert.False(ProcessStartMonitor.IsLocalCandidatePath("1:\\x.exe"));
        Assert.False(ProcessStartMonitor.IsLocalCandidatePath(null));
        Assert.True(ProcessStartMonitor.IsLocalCandidatePath(Path.Combine(_root, "x.exe")));
    }

    private sealed class FixedExclusions(ExclusionSettings current) : IExclusionSettingsAccessor
    {
        public ExclusionSettings Current { get; } = current;
    }

    private sealed class RecordingSink : INotificationSink
    {
        public List<ThreatInfo> Detected { get; } = [];
        public List<ThreatInfo> Quarantined { get; } = [];
        public void ShowThreatDetected(ThreatInfo threat) => Detected.Add(threat);
        public void ShowQuarantined(ThreatInfo threat) => Quarantined.Add(threat);
        public void ShowServiceThreat(ThreatInfo threat) { }
        public void ShowServiceThreatsSummary(int count) { }
        public void ShowRealTimeDegraded(int folderCount) { }
        public void ShowRemovableDriveScanStarted(string driveLabel) { }
        public void ShowRemovableDriveScanCompleted(string driveLabel, int threatsFound, int filesScanned) { }
    }

    private sealed class NeutralClam : IClamAvOrchestratorBackend
    {
        public bool IsClamAvInstalled() => false;

        public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.File, TargetPath = filePath, Status = ScanStatus.Completed, FilesScanned = 1 });

        public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = folderPath, Status = ScanStatus.Completed });

        public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = targetPath, Status = ScanStatus.Completed });
    }

    private sealed class CountingYara(bool detect) : IYaraOrchestratorBackend
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);
        public bool IsAvailable => true;
        public int RulesCount => 1;

        public Task<List<YaraMatch>> ScanFileAsync(string filePath, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _calls);
            return Task.FromResult(detect
                ? new List<YaraMatch> { new() { FilePath = filePath, RuleName = "Test_ProcessStart" } }
                : new List<YaraMatch>());
        }

        public Task<List<YaraMatch>> ScanFolderAsync(string folderPath, IProgress<string>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new List<YaraMatch>());

        public Task<List<YaraMatch>> ScanFilesAsync(IReadOnlyList<string> files, IProgress<string>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new List<YaraMatch>());
    }
}
