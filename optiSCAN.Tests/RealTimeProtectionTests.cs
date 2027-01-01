// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;

namespace optiSCAN.Tests;

public sealed class RealTimeProtectionTests
{
  [Fact]
  public void Start_then_Stop_toggles_IsEnabled()
  {
    var orch = new ScanOrchestrator(new FakeClam(), new FakeYara());
    var q = new QuarantineManager(Path.Combine(Path.GetTempPath(), "optiscan_rtp_q_" + Guid.NewGuid().ToString("N")));
    var watch = Path.Combine(Path.GetTempPath(), "optiscan_rtp_toggle_" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(watch);
    var rtp = new RealTimeProtection(orch, q, new NotificationService());

    try
    {
      Assert.False(rtp.IsEnabled);
      rtp.Start(new[] { watch });
      Assert.True(rtp.IsEnabled);
      rtp.Start(new[] { watch });
      Assert.True(rtp.IsEnabled);
      rtp.Stop();
      Assert.False(rtp.IsEnabled);
    }
    finally
    {
      rtp.Dispose();
      try { Directory.Delete(watch, recursive: true); } catch { }
    }
  }

  [Fact]
  public void Dispose_can_be_called_twice()
  {
    var orch = new ScanOrchestrator(new FakeClam(), new FakeYara());
    var watch = Path.Combine(Path.GetTempPath(), "optiscan_rtp_dispose_" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(watch);
    var rtp = new RealTimeProtection(orch, new QuarantineManager(), new NotificationService());
    try
    {
      rtp.Start(new[] { watch });
      rtp.Dispose();
      rtp.Dispose();
      Assert.False(rtp.IsEnabled);
    }
    finally
    {
      try { Directory.Delete(watch, recursive: true); } catch { }
    }
  }

  [Fact]
  public void Resume_below_zero_clamps_suspend_count()
  {
    var orch = new ScanOrchestrator(new FakeClam(), new FakeYara());
    var rtp = new RealTimeProtection(orch, new QuarantineManager(), new NotificationService());

    rtp.Resume();
    rtp.Resume();
    Assert.False(rtp.IsPaused);
    rtp.Dispose();
  }

  [Fact]
  public void Suspend_Resume_controls_IsPaused()
  {
    var orch = new ScanOrchestrator(new FakeClam(), new FakeYara());
    var rtp = new RealTimeProtection(orch, new QuarantineManager(), new NotificationService());

    Assert.False(rtp.IsPaused);
    rtp.Suspend();
    Assert.True(rtp.IsPaused);
    rtp.Suspend();
    Assert.True(rtp.IsPaused);
    rtp.Resume();
    Assert.True(rtp.IsPaused);
    rtp.Resume();
    Assert.False(rtp.IsPaused);
    rtp.Dispose();
  }

  [Fact]
  public async Task Watcher_queue_stays_bounded_and_reschedules_recovery_under_load()
  {
    if (!OperatingSystem.IsWindows())
      return;

    var id = Guid.NewGuid().ToString("N");
    var watchRoot = Path.Combine(Path.GetTempPath(), "optiscan_rtp_load_" + id);
    var quarantineRoot = Path.Combine(Path.GetTempPath(), "optiscan_rtp_load_q_" + id);
    Directory.CreateDirectory(watchRoot);

    var backend = new RecordingClam();
    var orchestrator = new ScanOrchestrator(backend, new FakeYara());
    var rtp = new RealTimeProtection(
      orchestrator,
      new QuarantineManager(quarantineRoot),
      new NotificationService(),
      watcherRecoveryCooldownMilliseconds: 10);

    try
    {
      rtp.Start(new[] { watchRoot });
      Assert.True(rtp.IsEnabled);

      WriteExecutableBatch(watchRoot, "early", 300);
      await WaitUntilAsync(() => rtp.WatcherRecoveryPassCount > 0, TimeSpan.FromSeconds(10));

      // Cette vague arrive pendant le premier balayage, lorsque de nouveaux événements
      // peuvent dépasser la capacité; ils doivent déclencher un passage supplémentaire.
      WriteExecutableBatch(watchRoot, "late", 180);
      await WaitUntilAsync(() => rtp.WatcherRecoveryRescheduleCount > 0, TimeSpan.FromSeconds(10));
      await WaitUntilAsync(() => rtp.WatcherRecoveryPassCount >= 2, TimeSpan.FromSeconds(20));
      await WaitUntilAsync(() => backend.ScannedNames.Count == 480, TimeSpan.FromSeconds(40));

      Assert.True(rtp.WatcherQueueOverflowCount > 0);
      Assert.True(rtp.MaxPendingWatcherEventsObserved > 0);
      Assert.InRange(rtp.MaxPendingWatcherEventsObserved, 1, RealTimeProtection.MaxPendingWatcherEvents);
      Assert.True(rtp.WatcherRecoveryPassCount >= 2);
      Assert.Equal(0, rtp.PendingWatcherEvents);
    }
    finally
    {
      rtp.Dispose();
      try { Directory.Delete(watchRoot, recursive: true); } catch { /* best effort */ }
      try { Directory.Delete(quarantineRoot, recursive: true); } catch { /* best effort */ }
    }
  }

  [Fact]
  public void Start_without_watchable_folder_leaves_cache_cleanup_disarmed()
  {
    var orch = new ScanOrchestrator(new FakeClam(), new FakeYara());
    var rtp = new RealTimeProtection(orch, new QuarantineManager(), new NotificationService());
    var missing = Path.Combine(Path.GetTempPath(), "optiscan_rtp_missing_" + Guid.NewGuid().ToString("N"));

    try
    {
      rtp.Start(new[] { missing });
      Assert.False(rtp.IsEnabled);
      Assert.False(rtp.CacheCleanupArmed);

      rtp.Start(new[] { missing });
      Assert.False(rtp.IsEnabled);
      Assert.False(rtp.CacheCleanupArmed);
    }
    finally
    {
      rtp.Dispose();
    }
  }

  [Fact]
  public void Restarting_after_protection_dropped_reuses_the_single_cache_cleanup_timer()
  {
    var dir = Path.Combine(Path.GetTempPath(), "optiscan_rtp_timer_" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);
    var orch = new ScanOrchestrator(new FakeClam(), new FakeYara());
    var rtp = new RealTimeProtection(orch, new QuarantineManager(Path.Combine(dir, "q")), new NotificationService());

    try
    {
      var timer = GetCacheCleanupTimer(rtp);
      rtp.Start(new[] { dir });
      Assert.True(rtp.IsEnabled);
      Assert.True(rtp.CacheCleanupArmed);

      // Dernier watcher perdu : la protection retombe à l'arrêt sans passer par Stop().
      SetIsEnabled(rtp, false);
      rtp.Start(new[] { dir });

      Assert.True(rtp.IsEnabled);
      Assert.True(rtp.CacheCleanupArmed);
      Assert.Same(timer, GetCacheCleanupTimer(rtp));
    }
    finally
    {
      rtp.Dispose();
      try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
    }
  }

  [Fact]
  public void Stop_disarms_and_Dispose_releases_the_cache_cleanup_timer()
  {
    var dir = Path.Combine(Path.GetTempPath(), "optiscan_rtp_stop_" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);
    var orch = new ScanOrchestrator(new FakeClam(), new FakeYara());
    var rtp = new RealTimeProtection(orch, new QuarantineManager(Path.Combine(dir, "q")), new NotificationService());
    var timer = GetCacheCleanupTimer(rtp);

    try
    {
      rtp.Start(new[] { dir });
      Assert.True(rtp.CacheCleanupArmed);

      rtp.Stop();
      Assert.False(rtp.CacheCleanupArmed);

      rtp.Start(new[] { dir });
      Assert.True(rtp.CacheCleanupArmed);
    }
    finally
    {
      rtp.Dispose();
      try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
    }

    Assert.False(rtp.CacheCleanupArmed);
    AssertTimerDisposed(timer);
  }

  [Fact]
  public async Task Last_watcher_recovery_failure_disarms_cache_cleanup()
  {
    if (!OperatingSystem.IsWindows())
      return;

    var dir = Path.Combine(Path.GetTempPath(), "optiscan_rtp_recover_" + Guid.NewGuid().ToString("N"));
    var missing = Path.Combine(Path.GetTempPath(), "optiscan_rtp_recover_missing_" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);
    var orch = new ScanOrchestrator(new FakeClam(), new FakeYara());
    var rtp = new RealTimeProtection(orch, new QuarantineManager(Path.Combine(dir, "q")), new NotificationService());

    try
    {
      rtp.Start(new[] { dir });
      Assert.True(rtp.CacheCleanupArmed);
      var watcher = GetSingleWatcher(rtp);

      var method = typeof(RealTimeProtection).GetMethod(
          "RecoverWatcherAsync",
          System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
      Assert.NotNull(method);
      var recovery = (Task<FileSystemWatcher?>)method!.Invoke(rtp, [watcher, missing, CancellationToken.None])!;
      await recovery;

      Assert.False(rtp.IsEnabled);
      Assert.False(rtp.CacheCleanupArmed);
    }
    finally
    {
      rtp.Dispose();
      try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
    }
  }

  [Fact]
  public async Task ScanFileAsync_raises_ThreatDetected_when_orchestrator_finds_threat()
  {
    var dir = Path.Combine(Path.GetTempPath(), "optiscan_rtp_threat_" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);
    var sample = Path.Combine(dir, "payload.exe");
    await File.WriteAllBytesAsync(sample, [0x4D, 0x5A]);

    var orch = new ScanOrchestrator(new ThreatClamBackend(), new FakeYara());
    var qDir = Path.Combine(dir, "q");
    var rtp = new RealTimeProtection(orch, new QuarantineManager(qDir), new NotificationService());
    ThreatInfo? detected = null;
    rtp.ThreatDetected += (_, t) => detected = t;

    try
    {
      await InvokeScanFileAsync(rtp, sample, WatcherChangeTypes.Created);
      Assert.NotNull(detected);
      Assert.Equal(sample, detected!.FilePath);
      Assert.Equal("Test.Threat", detected.VirusName);
    }
    finally
    {
      rtp.Dispose();
      try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
    }
  }

  private static void AssertTimerDisposed(System.Threading.Timer timer)
  {
    // Selon la version du runtime, Change sur un timer libéré lève ObjectDisposedException
    // ou rend false (.NET 10) ; les deux prouvent que le timer n'est plus actif.
    try
    {
      Assert.False(timer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan));
    }
    catch (ObjectDisposedException)
    {
    }
  }

  private static System.Threading.Timer GetCacheCleanupTimer(RealTimeProtection rtp)
  {
    var field = typeof(RealTimeProtection).GetField(
        "_cacheCleanupTimer",
        System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
    Assert.NotNull(field);
    return Assert.IsType<System.Threading.Timer>(field!.GetValue(rtp));
  }

  private static void SetIsEnabled(RealTimeProtection rtp, bool value)
  {
    var field = typeof(RealTimeProtection).GetField(
        "_isEnabled",
        System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
    Assert.NotNull(field);
    field!.SetValue(rtp, value);
  }

  private static FileSystemWatcher GetSingleWatcher(RealTimeProtection rtp)
  {
    var field = typeof(RealTimeProtection).GetField(
        "_watchers",
        System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
    Assert.NotNull(field);
    var watchers = Assert.IsType<List<FileSystemWatcher>>(field!.GetValue(rtp));
    lock (watchers)
      return Assert.Single(watchers);
  }

  private static async Task InvokeScanFileAsync(
      RealTimeProtection rtp,
      string filePath,
      WatcherChangeTypes changeType)
  {
    var method = typeof(RealTimeProtection).GetMethod(
        "ScanFileAsync",
        System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
    Assert.NotNull(method);
    await (Task)method!.Invoke(rtp, [Path.GetDirectoryName(filePath), filePath, changeType])!;
  }

  private static void WriteExecutableBatch(string root, string prefix, int count)
  {
    for (var i = 0; i < count; i++)
    {
      var path = Path.Combine(root, $"{prefix}-{i:D4}.exe");
      File.WriteAllBytes(path, [0x4D, 0x5A, 0x90, 0x00]);
    }
  }

  private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
  {
    var timer = Stopwatch.StartNew();
    while (timer.Elapsed < timeout)
    {
      if (condition())
        return;
      await Task.Delay(25);
    }
    Assert.True(condition(), $"Condition not reached within {timeout}.");
  }

  private sealed class ThreatClamBackend : IClamAvOrchestratorBackend
  {
    public bool IsClamAvInstalled() => true;
    public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new ScanResult
      {
        Type = ScanType.File,
        TargetPath = filePath,
        Status = ScanStatus.Completed,
        Threats = [new ThreatInfo { FilePath = filePath, VirusName = "Test.Threat", FileSize = 2 }],
      });
    public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = folderPath, Status = ScanStatus.Completed });
    public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = targetPath, Status = ScanStatus.Completed, FilesScanned = files.Count });
  }

  private sealed class RecordingClam : IClamAvOrchestratorBackend
  {
    public ConcurrentDictionary<string, byte> ScannedNames { get; } = new(StringComparer.OrdinalIgnoreCase);
    public bool IsClamAvInstalled() => true;

    public async Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
    {
      ScannedNames.TryAdd(Path.GetFileName(filePath), 0);
      await Task.Delay(5, ct);
      return new ScanResult { Type = ScanType.File, TargetPath = filePath, Status = ScanStatus.Completed, FilesScanned = 1 };
    }

    public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = folderPath, Status = ScanStatus.Completed });

    public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = targetPath, Status = ScanStatus.Completed, FilesScanned = files.Count });
  }

  private sealed class FakeClam : IClamAvOrchestratorBackend
  {
    public bool IsClamAvInstalled() => true;
    public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new ScanResult { Type = ScanType.File, TargetPath = filePath, Status = ScanStatus.Completed });
    public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = folderPath, Status = ScanStatus.Completed });
    public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = targetPath, Status = ScanStatus.Completed, FilesScanned = files.Count });
  }

  private sealed class FakeYara : IYaraOrchestratorBackend
  {
    public bool IsAvailable => true;
    public int RulesCount => 1;
    public Task<List<YaraMatch>> ScanFileAsync(string filePath, CancellationToken ct = default) =>
      Task.FromResult(new List<YaraMatch>());
    public Task<List<YaraMatch>> ScanFolderAsync(string folderPath, IProgress<string>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new List<YaraMatch>());
    public Task<List<YaraMatch>> ScanFilesAsync(IReadOnlyList<string> files, IProgress<string>? progress = null, CancellationToken ct = default) =>
      Task.FromResult(new List<YaraMatch>());
  }
}
