// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// <see cref="RealTimeProtection"/> avec de vrais <see cref="FileSystemWatcher"/> sur un dossier
/// temporaire : création, renommage, suspension, exclusion, quarantaine automatique, répit après une
/// restauration et rattrapage après une erreur du watcher. Préférences et exclusions propres au
/// test ; les moteurs sont factices.
/// </summary>
public sealed class RealTimeProtectionWatcherTests : IDisposable
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);
    private static readonly byte[] Executable = [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00];

    private readonly string _watched = Path.Combine(Path.GetTempPath(), "optiscan_rtpw_" + Guid.NewGuid().ToString("N"));
    private readonly string _quarantine = Path.Combine(Path.GetTempPath(), "optiscan_rtpw_q_" + Guid.NewGuid().ToString("N"));
    private readonly ExclusionSettings _exclusions = new();
    private readonly RecordingSink _sink = new();
    private readonly List<IDisposable> _disposables = [];

    public RealTimeProtectionWatcherTests() => Directory.CreateDirectory(_watched);

    public void Dispose()
    {
        foreach (var d in _disposables)
            d.Dispose();
        try { Directory.Delete(_watched, recursive: true); } catch { /* nettoyage best-effort */ }
        try { Directory.Delete(_quarantine, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private RealTimeProtection Started(RtpClam clam)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "FileSystemWatcher NTFS");
        var orchestrator = new ScanOrchestrator(
            clam, new IdleYara(), new DefaultUserPreferencesAccessor(), new MemoryExclusions(_exclusions));
        var quarantine = new QuarantineManager(_quarantine);
        var rtp = new RealTimeProtection(
            orchestrator, quarantine, _sink, new MemoryPrefs(new UserPreferences()), new MemoryExclusions(_exclusions));
        _disposables.Add(rtp);
        _disposables.Add(quarantine);
        rtp.Start([_watched]);
        Assert.True(rtp.IsEnabled);
        return rtp;
    }

    private string Drop(string name, byte[]? content = null)
    {
        var path = Path.Combine(_watched, name);
        File.WriteAllBytes(path, content ?? Executable);
        return path;
    }

    private static async Task Until(Func<bool> condition, string because)
    {
        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < Patience)
        {
            if (condition())
                return;
            await Task.Delay(50);
        }
        Assert.True(condition(), because);
    }

    [Fact]
    public async Task New_executable_is_scanned_and_reported_with_its_real_path()
    {
        var clam = new RtpClam { Detect = true };
        var rtp = Started(clam);
        ThreatInfo? detected = null;
        rtp.ThreatDetected += (_, t) => detected = t;

        var file = Drop("dropper.exe");

        await Until(() => detected != null, "aucune détection remontée");
        Assert.Equal(file, detected!.FilePath, ignoreCase: true);
        Assert.Contains("dropper.exe", clam.Scanned);
        Assert.Contains(_sink.Detected, t => t.VirusName == "RTP.Test");
        Assert.True(File.Exists(file));
    }

    [Fact]
    public async Task File_renamed_to_a_risky_name_is_scanned_under_its_new_name()
    {
        var clam = new RtpClam();
        Started(clam);
        var plain = Drop("harmless.txt", "texte"u8.ToArray());
        await Task.Delay(1500); // laisse passer l'événement de création du .txt

        File.Move(plain, Path.Combine(_watched, "payload.exe"));

        await Until(() => clam.Scanned.Contains("payload.exe"), "le fichier renommé n'a pas été analysé");
        Assert.DoesNotContain("harmless.txt", clam.Scanned);
    }

    [Fact]
    public async Task Auto_quarantine_isolates_the_detected_file_and_announces_it()
    {
        _exclusions.AutoQuarantineEnabled = true;
        var clam = new RtpClam { Detect = true };
        var rtp = Started(clam);
        var raised = 0;
        rtp.ThreatDetected += (_, _) => Interlocked.Increment(ref raised);

        var file = Drop("bad.exe");

        await Until(() => _sink.Quarantined.Count > 0, "pas de quarantaine automatique");
        Assert.False(File.Exists(file));
        Assert.Equal(1, Volatile.Read(ref raised));
    }

    [Fact]
    public async Task Individually_excluded_file_is_never_analysed()
    {
        var clam = new RtpClam { Detect = true };
        Started(clam);
        var ignored = Path.Combine(_watched, "ignored.exe");
        _exclusions.ExcludedFilePaths.Add(ignored);
        var watched = Path.Combine(_watched, "watched.exe");

        File.WriteAllBytes(ignored, Executable);
        File.WriteAllBytes(watched, Executable);

        await Until(() => clam.Scanned.Contains("watched.exe"), "le témoin n'a pas été analysé");
        Assert.DoesNotContain("ignored.exe", clam.Scanned);
    }

    [Fact]
    public async Task Suspended_protection_ignores_events_until_resumed()
    {
        var clam = new RtpClam();
        var rtp = Started(clam);
        rtp.Suspend();
        Assert.True(rtp.IsPaused);

        Drop("while-paused.exe");
        await Task.Delay(2000);
        Assert.Empty(clam.Scanned);

        rtp.Resume();
        Drop("after-resume.exe");
        await Until(() => clam.Scanned.Contains("after-resume.exe"), "la reprise n'a pas réarmé la surveillance");
        Assert.DoesNotContain("while-paused.exe", clam.Scanned);
    }

    [Fact]
    public async Task Content_restored_by_the_user_is_not_flagged_again()
    {
        var clam = new RtpClam { Detect = true };
        var rtp = Started(clam);
        var path = Path.Combine(_watched, "restored.exe");
        RestoredContentGrace.Register(path, Convert.ToHexString(SHA256.HashData(Executable)));
        var raised = 0;
        rtp.ThreatDetected += (_, _) => Interlocked.Increment(ref raised);

        File.WriteAllBytes(path, Executable);

        await Until(() => clam.Scanned.Contains("restored.exe"), "le fichier restauré n'a pas été analysé");
        await Task.Delay(500);
        Assert.Equal(0, Volatile.Read(ref raised));
        Assert.Empty(_sink.Detected);
    }

    [Fact]
    public async Task Watcher_error_flags_the_folder_then_recovers_and_rescans_existing_risky_files()
    {
        var clam = new RtpClam();
        var existing = Drop("early.exe"); // déposé avant le démarrage : seul le rattrapage peut le voir
        File.Delete(existing);
        var rtp = Started(clam);
        existing = Drop("early.exe");
        await Until(() => clam.Scanned.Contains("early.exe"), "analyse initiale");
        clam.Scanned.Clear();
        var healthChanges = 0;
        rtp.HealthChanged += (_, _) => Interlocked.Increment(ref healthChanges);

        var watcher = typeof(RealTimeProtection).GetField("_watchers", BindingFlags.Instance | BindingFlags.NonPublic)!
            .GetValue(rtp) is List<FileSystemWatcher> list ? list.Single() : null;
        typeof(RealTimeProtection).GetMethod("SurErreurWatcher", BindingFlags.Instance | BindingFlags.NonPublic)!
            .Invoke(rtp, [watcher, new ErrorEventArgs(new IOException("tampon débordé"))]);

        await Until(() => rtp.WatcherRecoveryPassCount >= 1, "aucun rattrapage");
        await Until(() => clam.Scanned.Contains("early.exe"), "le rattrapage n'a pas réanalysé le fichier");
        await Until(() => rtp.DegradedFolderCount == 0, "le dossier est resté en défaut");
        Assert.True(Volatile.Read(ref healthChanges) >= 1);
        Assert.True(File.Exists(existing));
    }

    [Theory]
    [InlineData(@"C:\tmp\f.zip", @"C:\tmp\f.zip", true)]
    [InlineData(@"C:\tmp\f.zip!inner.exe", @"C:\tmp\f.zip", true)]
    [InlineData(@"C:\tmp\f.zip\sub\x", @"C:\tmp\f.zip", true)]
    [InlineData(@"C:\tmp\f.zip:stream", @"C:\tmp\f.zip", true)]
    [InlineData(@"C:\tmp\f.zip.bak", @"C:\tmp\f.zip", false)]
    [InlineData(@"C:\other\f.zip", @"C:\tmp\f.zip", false)]
    public void Staged_copy_members_are_recognised_without_matching_look_alike_names(string threat, string staged, bool expected) =>
        Assert.Equal(expected, RealTimeProtection.IsStagedPathOrMember(threat, staged));

    [Fact]
    public void Staged_scan_results_are_rebound_to_the_original_path()
    {
        var result = new ScanResult { TargetPath = @"C:\stage\copy.bin" };
        result.Threats.Add(new ThreatInfo { FilePath = @"C:\stage\copy.bin!member.exe", VirusName = "X" });
        result.Threats.Add(new ThreatInfo { FilePath = @"C:\unrelated\other.exe", VirusName = "Y" });

        RealTimeProtection.RebindStagedResult(result, @"C:\stage\copy.bin", @"D:\watched\real.bin");

        Assert.Equal(@"D:\watched\real.bin", result.TargetPath);
        Assert.Equal(@"D:\watched\real.bin!member.exe", result.Threats[0].FilePath);
        Assert.Equal(@"C:\unrelated\other.exe", result.Threats[1].FilePath);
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
        public ConcurrentBag<ThreatInfo> DetectedBag { get; } = [];
        public ConcurrentBag<ThreatInfo> QuarantinedBag { get; } = [];
        public IReadOnlyCollection<ThreatInfo> Detected => DetectedBag;
        public IReadOnlyCollection<ThreatInfo> Quarantined => QuarantinedBag;
        public void ShowThreatDetected(ThreatInfo threat) => DetectedBag.Add(threat);
        public void ShowQuarantined(ThreatInfo threat) => QuarantinedBag.Add(threat);
        public void ShowServiceThreat(ThreatInfo threat) { }
        public void ShowServiceThreatsSummary(int count) { }
        public void ShowRealTimeDegraded(int folderCount) { }
        public void ShowRemovableDriveScanStarted(string driveLabel) { }
        public void ShowRemovableDriveScanCompleted(string driveLabel, int threatsFound, int filesScanned) { }
    }

    private sealed class IdleYara : IYaraOrchestratorBackend
    {
        public bool IsAvailable => false;
        public int RulesCount => 0;
        public Task<List<YaraMatch>> ScanFileAsync(string filePath, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFolderAsync(string folderPath, IProgress<string>? progress = null, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFilesAsync(IReadOnlyList<string> files, IProgress<string>? progress = null, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
    }

    private sealed class RtpClam : IClamAvOrchestratorBackend
    {
        public ConcurrentBag<string> Scanned { get; } = [];
        public bool Detect { get; init; }

        public bool IsClamAvInstalled() => true;

        public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
        {
            Scanned.Add(Path.GetFileName(filePath));
            var result = new ScanResult
            {
                Type = ScanType.File,
                TargetPath = filePath,
                Status = ScanStatus.Completed,
                FilesScanned = 1,
                StartedAt = DateTime.Now,
                FinishedAt = DateTime.Now,
            };
            if (Detect)
                result.Threats.Add(new ThreatInfo { FilePath = filePath, VirusName = "RTP.Test", FileSize = 6 });
            return Task.FromResult(result);
        }

        public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = folderPath, Status = ScanStatus.Completed });

        public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = targetPath, Status = ScanStatus.Completed });
    }
}
