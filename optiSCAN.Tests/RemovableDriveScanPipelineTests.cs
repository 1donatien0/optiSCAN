// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;
using System.Reflection;

namespace optiSCAN.Tests;

/// <summary>
/// Analyse d'un lecteur amovible de bout en bout (mode rapide, mode complet, repli, quarantaine
/// automatique, notifications) avec des préférences et des exclusions propres à chaque test, et
/// outils de découverte des lecteurs et des fichiers à risque. Le dossier de test tient lieu de
/// racine de lecteur : la détection matérielle réelle n'est pas sollicitée.
/// </summary>
public sealed class RemovableDriveScanPipelineTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_usbp_" + Guid.NewGuid().ToString("N"));
    private readonly UserPreferences _prefs = new() { RemovableDriveScanEnabled = true, RemovableDriveScanDetailed = false };
    private readonly ExclusionSettings _exclusions = new();
    private readonly RecordingSink _sink = new();
    private readonly List<IDisposable> _disposables = [];

    public RemovableDriveScanPipelineTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        foreach (var d in _disposables)
            d.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private string Sample(string relative, string content = "x")
    {
        var path = Path.Combine(_root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }

    private (RemovableDriveScanService Service, ScanLogManager Logger, ScriptedClam Clam, int[] Refreshes) Build(ScriptedClam? clam = null)
    {
        clam ??= new ScriptedClam();
        var orchestrator = new ScanOrchestrator(clam, new IdleYara(), new MemoryPrefs(_prefs), new MemoryExclusions(_exclusions));
        var quarantine = new QuarantineManager(Path.Combine(_root, "..", "q_" + Guid.NewGuid().ToString("N")));
        var logger = new ScanLogManager(Path.Combine(Path.GetTempPath(), "optiscan_usbp_log_" + Guid.NewGuid().ToString("N")));
        var refreshes = new int[1];
        var ui = new UiEventBus();
        ui.ScanHistoryViewsRefreshRequested += (_, _) => refreshes[0]++;
        var service = new RemovableDriveScanService(
            orchestrator, quarantine, _sink, logger, ui, new MemoryPrefs(_prefs), new MemoryExclusions(_exclusions));
        _disposables.Add(service);
        _disposables.Add(quarantine);
        return (service, logger, clam, refreshes);
    }

    private static Task RunScan(RemovableDriveScanService service, string root)
    {
        var method = typeof(RemovableDriveScanService).GetMethod("RunScanAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        return (Task)method.Invoke(service, [root])!;
    }

    [Fact]
    public async Task Quick_scan_without_risky_files_completes_empty_and_skips_the_engines()
    {
        Sample("holiday.jpg");
        var (service, logger, clam, refreshes) = Build();
        var phases = new List<RemovableDriveScanPhase>();
        service.ScanStatusChanged += (_, e) => phases.Add(e.Phase);

        await RunScan(service, _root);

        Assert.Equal(0, clam.ListCalls);
        Assert.Equal([RemovableDriveScanPhase.Started, RemovableDriveScanPhase.Completed], phases);
        var session = Assert.Single(logger.GetHistory());
        Assert.Equal(ScanType.RemovableDrive, session.ScanTypeValue);
        Assert.Equal(1, refreshes[0]);
    }

    [Fact]
    public async Task Quick_scan_sends_executables_to_the_file_list_scan()
    {
        Sample("setup.exe");
        Sample("autorun.inf");
        var (service, _, clam, _) = Build();

        await RunScan(service, _root);

        Assert.Equal(1, clam.ListCalls);
        Assert.Equal(0, clam.FolderCalls);
    }

    [Fact]
    public async Task Quick_scan_falls_back_to_a_recursive_scan_when_the_list_scan_fails()
    {
        Sample("setup.exe");
        var clam = new ScriptedClam { ListStatus = ScanStatus.Error };
        var (service, _, _, _) = Build(clam);

        await RunScan(service, _root);

        Assert.Equal(1, clam.ListCalls);
        Assert.Equal(1, clam.FolderCalls);
    }

    [Fact]
    public async Task Detailed_scan_walks_the_whole_drive_instead_of_a_file_list()
    {
        _prefs.RemovableDriveScanDetailed = true;
        Sample("setup.exe");
        var (service, _, clam, _) = Build();

        await RunScan(service, _root);

        Assert.Equal(0, clam.ListCalls);
        Assert.Equal(1, clam.FolderCalls);
    }

    [Fact]
    public async Task Detection_is_reported_and_left_in_place_without_auto_quarantine()
    {
        var file = Sample("worm.exe");
        _prefs.ActionNotificationsEnabled = true;
        var clam = new ScriptedClam { Threat = file };
        var (service, logger, _, _) = Build(clam);
        ThreatInfo? detected = null;
        service.ThreatDetected += (_, t) => detected = t;

        await RunScan(service, _root);

        Assert.Equal("USB.Test", detected?.VirusName);
        Assert.True(File.Exists(file));
        Assert.Equal(1, Assert.Single(logger.GetHistory()).ThreatsFound);
        Assert.Equal(1, _sink.Started);
        Assert.Equal((1, 1), _sink.Completed.Single());
    }

    [Fact]
    public async Task Auto_quarantine_removes_the_file_and_the_threat_from_the_session()
    {
        var file = Sample("worm.exe");
        _exclusions.AutoQuarantineEnabled = true;
        var clam = new ScriptedClam { Threat = file };
        var (service, logger, _, refreshes) = Build(clam);
        ThreatInfo? detected = null;
        service.ThreatDetected += (_, t) => detected = t;

        await RunScan(service, _root);

        Assert.False(File.Exists(file));
        Assert.NotNull(detected);
        Assert.Empty(Assert.Single(logger.GetHistory()).Threats);
        Assert.Equal(2, refreshes[0]); // une fois après l'enregistrement, une fois après la quarantaine
    }

    [Fact]
    public async Task Engine_failure_reports_a_failed_scan_and_saves_nothing()
    {
        Sample("setup.exe");
        var clam = new ScriptedClam { ThrowOnList = true, ListStatus = ScanStatus.Completed };
        var (service, logger, _, refreshes) = Build(clam);
        var phases = new List<RemovableDriveScanPhase>();
        service.ScanStatusChanged += (_, e) => phases.Add(e.Phase);

        await RunScan(service, _root);

        Assert.Equal(RemovableDriveScanPhase.Failed, phases[^1]);
        Assert.Empty(logger.GetHistory());
        Assert.Equal(0, refreshes[0]);
    }

    [Fact]
    public async Task A_throwing_status_subscriber_does_not_break_the_scan()
    {
        var (service, logger, _, _) = Build();
        service.ScanStatusChanged += (_, _) => throw new InvalidOperationException("abonné défaillant");

        await RunScan(service, _root);

        Assert.Single(logger.GetHistory());
    }

    [Fact]
    public async Task Polling_does_nothing_while_the_feature_is_disabled()
    {
        _prefs.RemovableDriveScanEnabled = false;
        var (service, logger, _, _) = Build();
        var method = typeof(RemovableDriveScanService).GetMethod("ScheduleScanNewDrivesAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;

        await (Task)method.Invoke(service, null)!;

        Assert.Empty(logger.GetHistory());
    }

    // ── Découverte des lecteurs et des fichiers ────────────────────────────────────

    [Fact]
    public void Drive_names_are_normalised_to_a_root_or_rejected()
    {
        Assert.Equal(@"E:\", RemovableDriveDiscovery.NormalizeRootFromDriveName("E:"));
        Assert.Equal(@"E:\", RemovableDriveDiscovery.NormalizeRootFromDriveName(@"E:\"));
        Assert.Null(RemovableDriveDiscovery.NormalizeRootFromDriveName("USB"));
        Assert.Null(RemovableDriveDiscovery.NormalizeRootFromDriveName(" "));
    }

    [Theory]
    [InlineData(0L, 4, true)]
    [InlineData(1L, 0, true)]
    [InlineData(4L * 1024 * 1024 * 1024, 4, true)]
    [InlineData((4L * 1024 * 1024 * 1024) + 1, 4, false)]
    public void Size_limit_ignores_unknown_sizes_and_disabled_limits(long bytes, int maxGb, bool expected) =>
        Assert.Equal(expected, RemovableDriveDiscovery.IsWithinSizeLimit(bytes, maxGb));

    [Fact]
    public void Reconcile_forgets_removed_drives_and_claims_new_ones_ignoring_case()
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"E:\", @"F:\" };

        var claimed = RemovableDriveDiscovery.ReconcileKnownRoots([@"e:\", @"G:\", @"G:\", ""], known);

        Assert.Equal([@"G:\"], claimed);
        Assert.DoesNotContain(@"F:\", known);
        Assert.Contains(@"E:\", known);
    }

    [Fact]
    public void System_drive_and_garbage_are_never_eligible_for_automatic_scan()
    {
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System)[..3];

        Assert.False(RemovableDriveDiscovery.TryGetDriveInfo(system, out _));
        Assert.False(RemovableDriveDiscovery.TryGetDriveInfo("x", out _));
        Assert.Equal(system.TrimEnd('\\'), RemovableDriveDiscovery.GetDriveDisplayLabel(system)[..2]);
        Assert.Equal("x", RemovableDriveDiscovery.GetDriveDisplayLabel("x"));
        Assert.DoesNotContain(system, RemovableDriveDiscovery.GetReadyRemovableRoots(), StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void Full_enumeration_is_capped_and_ignores_a_missing_folder()
    {
        for (var i = 0; i < 5; i++)
            Sample($"deep\\sub\\f{i}.bin");
        Sample("top.bin");

        Assert.Equal(6, RemovableDriveDiscovery.EnumerateAllFiles(_root, 100).Count());
        Assert.Equal(3, RemovableDriveDiscovery.EnumerateAllFiles(_root, 3).Count());
        Assert.Empty(RemovableDriveDiscovery.EnumerateAllFiles(Path.Combine(_root, "absent"), 10));
    }

    [Fact]
    public void Risky_collection_puts_executables_first_and_skips_system_volume_information_and_exclusions()
    {
        var exe = Sample("tools\\run.exe");
        var script = Sample("run.ps1");
        var pe = Sample("renamed.dat", "MZ" + new string('\0', 64));
        Sample("System Volume Information\\hidden.exe");
        var excluded = Sample("skip.exe");
        Sample("photo.jpg");
        _exclusions.ExcludedFilePaths.Add(excluded);

        var files = RemovableDriveDiscovery.CollectRiskyFiles(
            _root, 100, CancellationToken.None, TimeSpan.FromSeconds(30), new MemoryExclusions(_exclusions));

        Assert.Contains(exe, files);
        Assert.Contains(script, files);
        Assert.DoesNotContain(excluded, files);
        Assert.DoesNotContain(files, f => f.Contains("System Volume Information", StringComparison.Ordinal));
        Assert.DoesNotContain(files, f => f.EndsWith("photo.jpg", StringComparison.Ordinal));
        Assert.True(files.IndexOf(exe) < files.IndexOf(script), "les exécutables passent avant les scripts");
    }

    [Fact]
    public void Risky_collection_honours_the_cap_cancellation_and_missing_roots()
    {
        for (var i = 0; i < 4; i++)
            Sample($"a{i}.exe");
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.Equal(2, RemovableDriveDiscovery.CollectRiskyFiles(_root, 2, CancellationToken.None).Count);
        Assert.Empty(RemovableDriveDiscovery.CollectRiskyFiles(_root, 0, CancellationToken.None));
        Assert.Empty(RemovableDriveDiscovery.CollectRiskyFiles(Path.Combine(_root, "absent"), 5, CancellationToken.None));
        Assert.Empty(RemovableDriveDiscovery.CollectRiskyFiles(_root, 10, cts.Token));
        Assert.Equal(4, RemovableDriveDiscovery.EnumerateRiskyFiles(_root, 10).Count());
    }

    private sealed class MemoryPrefs(UserPreferences current) : IUserPreferencesAccessor
    {
        public UserPreferences Current { get; } = current;
    }

    private sealed class MemoryExclusions(ExclusionSettings current) : IExclusionSettingsAccessor
    {
        public ExclusionSettings Current { get; } = current;
    }

    private sealed class RecordingSink : INotificationSink
    {
        public int Started { get; private set; }
        public List<(int Threats, int Files)> Completed { get; } = [];
        public void ShowThreatDetected(ThreatInfo threat) { }
        public void ShowQuarantined(ThreatInfo threat) { }
        public void ShowServiceThreat(ThreatInfo threat) { }
        public void ShowServiceThreatsSummary(int count) { }
        public void ShowRealTimeDegraded(int folderCount) { }
        public void ShowRemovableDriveScanStarted(string driveLabel) => Started++;
        public void ShowRemovableDriveScanCompleted(string driveLabel, int threatsFound, int filesScanned) => Completed.Add((threatsFound, filesScanned));
    }

    private sealed class IdleYara : IYaraOrchestratorBackend
    {
        public bool IsAvailable => false;
        public int RulesCount => 0;
        public Task<List<YaraMatch>> ScanFileAsync(string filePath, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFolderAsync(string folderPath, IProgress<string>? progress = null, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFilesAsync(IReadOnlyList<string> files, IProgress<string>? progress = null, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
    }

    private sealed class ScriptedClam : IClamAvOrchestratorBackend
    {
        private int _list;
        private int _folder;
        public int ListCalls => Volatile.Read(ref _list);
        public int FolderCalls => Volatile.Read(ref _folder);
        public ScanStatus ListStatus { get; init; } = ScanStatus.Completed;
        public bool ThrowOnList { get; init; }
        public string? Threat { get; init; }

        public bool IsClamAvInstalled() => true;

        public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(Result(filePath, ScanType.File, ScanStatus.Completed, 1));

        public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _folder);
            return Task.FromResult(Result(folderPath, ScanType.Folder, ScanStatus.Completed, 1));
        }

        public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _list);
            if (ThrowOnList)
                throw new InvalidOperationException("moteur indisponible");
            return Task.FromResult(Result(targetPath, ScanType.RemovableDrive, ListStatus, files.Count));
        }

        private ScanResult Result(string target, ScanType type, ScanStatus status, int files)
        {
            var result = new ScanResult
            {
                Type = type,
                TargetPath = target,
                Status = status,
                FilesScanned = files,
                StartedAt = DateTime.Now,
                FinishedAt = DateTime.Now,
            };
            if (Threat != null && status == ScanStatus.Completed)
                result.Threats.Add(new ThreatInfo { FilePath = Threat, VirusName = "USB.Test", FileSize = 1 });
            return result;
        }
    }
}
