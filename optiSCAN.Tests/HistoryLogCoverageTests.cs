// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class HistoryLogCoverageTests : IDisposable
{
    private readonly string _logDir;
    private readonly ScanLogManager _manager;

    public HistoryLogCoverageTests()
    {
        LocalizationService.ApplyCulture("fr-FR");
        _logDir = Path.Combine(Path.GetTempPath(), "optiscan_histcov_" + Guid.NewGuid().ToString("N"));
        _manager = new ScanLogManager(_logDir);
    }

    public void Dispose()
    {
        LocalizationService.ApplyCulture("fr-FR");
        try { Directory.Delete(_logDir, recursive: true); } catch { }
    }

    [Fact]
    public void TryRemoveThreatFromSession_rejects_missing_ids_and_unknown_paths()
    {
        var sessionId = Guid.NewGuid();
        _manager.SaveScanResult(new ScanResult
        {
            SessionId = sessionId,
            Type = ScanType.File,
            TargetPath = @"C:\a.exe",
            Status = ScanStatus.Completed,
            Threats = { ThreatInfo.FromClamAv(@"C:\a.exe", "A", 1) },
        });

        Assert.False(_manager.TryRemoveThreatFromSession(Guid.Empty, @"C:\a.exe"));
        Assert.False(_manager.TryRemoveThreatFromSession(sessionId, " "));
        Assert.False(_manager.TryRemoveThreatFromSession(Guid.NewGuid(), @"C:\a.exe"));
        Assert.False(_manager.TryRemoveThreatFromSession(sessionId, @"C:\missing.exe"));
        Assert.Single(_manager.GetHistory()[0].Threats);
    }

    [Fact]
    public void ReconcileQuarantinedThreats_returns_zero_when_nothing_matches()
    {
        Assert.Equal(0, _manager.ReconcileQuarantinedThreats(Array.Empty<QuarantineEntry>()));
        Assert.Equal(0, _manager.ReconcileQuarantinedThreats(new[] { new QuarantineEntry { OriginalPath = "" } }));

        _manager.SaveScanResult(new ScanResult
        {
            Type = ScanType.File,
            TargetPath = @"C:\a.exe",
            Status = ScanStatus.Completed,
            Threats = { ThreatInfo.FromClamAv(@"C:\a.exe", "A", 1) },
        });
        Assert.Equal(0, _manager.ReconcileQuarantinedThreats(new[]
        {
            new QuarantineEntry { OriginalPath = @"C:\other.exe" },
        }));
    }

    [Fact]
    public void ClearHistory_and_clean_history_round_trip()
    {
        _manager.SaveScanResult(new ScanResult
        {
            Type = ScanType.QuickScan,
            TargetPath = @"C:\scan",
            Status = ScanStatus.Completed,
            FilesScanned = 3,
        });
        _manager.SaveCleanSession(new CleanSession
        {
            StartedAt = DateTime.Now,
            FinishedAt = DateTime.Now.AddMinutes(1),
            TargetsSummary = "Temp",
            BytesFreed = 512,
        });

        Assert.Single(_manager.GetCleanHistory());
        Assert.Equal(_manager.TextLogPath, Path.Combine(_logDir, "optiSCAN.log"));
        Assert.Equal(_logDir, _manager.LogDirectory);

        _manager.ClearHistory();
        Assert.Empty(_manager.GetHistory());
        Assert.Single(_manager.GetCleanHistory());
        Assert.Contains(_manager.ReadLastLogLines(20), line => line.Contains("Historique", StringComparison.Ordinal));
    }

    [Fact]
    public void ReadLastLogLines_is_empty_before_any_write_and_FormatScanDetail_includes_gaps()
    {
        var emptyDir = Path.Combine(Path.GetTempPath(), "optiscan_nolog_" + Guid.NewGuid().ToString("N"));
        var empty = new ScanLogManager(emptyDir);
        try
        {
            Assert.Empty(empty.ReadLastLogLines());
        }
        finally
        {
            try { Directory.Delete(emptyDir, recursive: true); } catch { }
        }

        var result = new ScanResult
        {
            Type = ScanType.Folder,
            TargetPath = @"C:\Temp",
            StartedAt = new DateTime(2026, 4, 1, 8, 0, 0),
            FinishedAt = new DateTime(2026, 4, 1, 8, 1, 0),
            FilesScanned = 4,
            FilesSkipped = 2,
            Status = ScanStatus.Error,
            ErrorMessage = "disk",
            Threats = { ThreatInfo.FromClamAv(@"C:\Temp\bad.exe", "Win.Test", 8) },
        };
        var detail = ScanLogManager.FormatScanDetail(result);
        Assert.Contains("disk", detail);
        Assert.Contains("Win.Test", detail);
        Assert.Contains("2", detail);

        var session = ScanSession.FromResult(result);
        var fromSession = ScanLogManager.FormatScanDetail(session);
        Assert.Contains("Win.Test", fromSession);
        Assert.Contains("disk", fromSession);
    }

    [Fact]
    public void Clean_history_migrates_legacy_plaintext_json()
    {
        var dir = Path.Combine(Path.GetTempPath(), "optiscan_cleanmig_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var legacy = new List<CleanSession>
            {
                new()
                {
                    StartedAt = new DateTime(2026, 3, 1, 9, 0, 0),
                    FinishedAt = new DateTime(2026, 3, 1, 9, 2, 0),
                    TargetsSummary = "Edge",
                    BytesFreed = 4096,
                },
            };
            File.WriteAllText(Path.Combine(dir, "clean_history.json"), JsonSerializer.Serialize(legacy));

            var manager = new ScanLogManager(dir);
            var history = manager.GetCleanHistory();
            Assert.Single(history);
            Assert.Equal("Edge", history[0].TargetsSummary);
            Assert.True(File.Exists(Path.Combine(dir, "clean_history.dat")));
            Assert.False(File.Exists(Path.Combine(dir, "clean_history.json")));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Activity_log_migrates_legacy_history_and_records_restore_and_delete()
    {
        var dir = Path.Combine(Path.GetTempPath(), "optiscan_actmig_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var logger = new ScanLogManager(dir);
        var sessionId = Guid.NewGuid();
        logger.SaveScanResult(new ScanResult
        {
            SessionId = sessionId,
            StartedAt = new DateTime(2026, 2, 1, 10, 0, 0),
            FinishedAt = new DateTime(2026, 2, 1, 10, 1, 0),
            Type = ScanType.QuickScan,
            TargetPath = @"C:\scan",
            Status = ScanStatus.Completed,
            FilesScanned = 2,
            Threats = { ThreatInfo.FromClamAv(@"C:\scan\bad.exe", "T", 1) },
        });
        logger.SaveCleanSession(new CleanSession
        {
            StartedAt = new DateTime(2026, 2, 2, 10, 0, 0),
            FinishedAt = new DateTime(2026, 2, 2, 10, 1, 0),
            TargetsSummary = "Temp",
            BytesFreed = 100,
        });

        var sample = Path.Combine(dir, "q.exe");
        File.WriteAllBytes(sample, new byte[] { 1, 2, 3, 4 });
        var quarantine = new QuarantineManager(Path.Combine(dir, "q"));
        Assert.True(quarantine.Quarantine(new ThreatInfo
        {
            FilePath = sample,
            VirusName = "Q.Test",
            FileSize = 4,
        }, sessionId));

        var activity = new ActivityLogService(logger, dir);
        logger.BindActivityLog(activity);
        quarantine.BindActivityLog(activity);
        activity.EnsureMigrated(quarantine);
        activity.EnsureMigrated(quarantine);

        var feed = activity.GetActivityFeed(quarantine);
        Assert.Contains(feed, e => e.Kind == ActivityKind.Scan);
        Assert.Contains(feed, e => e.Kind == ActivityKind.Clean);
        Assert.Contains(feed, e => e.Kind == ActivityKind.Quarantine);

        var id = quarantine.GetEntries()[0].Id;
        Assert.True(quarantine.Restore(id));
        feed = activity.GetActivityFeed(quarantine);
        Assert.Contains(feed, e => e.EventKind == ActivityEventKind.ThreatRestored);

        File.WriteAllBytes(sample, new byte[] { 9, 9, 9, 9 });
        Assert.True(quarantine.Quarantine(new ThreatInfo
        {
            FilePath = sample,
            VirusName = "Q.Test",
            FileSize = 4,
        }));
        id = quarantine.GetEntries()[0].Id;
        Assert.True(quarantine.DeletePermanently(id));
        feed = activity.GetActivityFeed(quarantine);
        Assert.Contains(feed, e => e.EventKind == ActivityEventKind.QuarantineDeleted);

        try { Directory.Delete(dir, recursive: true); } catch { }
    }

    [Fact]
    public void HistoryExportResult_factories_set_the_flags()
    {
        var cancelled = HistoryExportResult.UserCancelled;
        Assert.True(cancelled.WasCancelled);
        Assert.False(cancelled.Success);

        var ok = HistoryExportResult.Succeeded("saved");
        Assert.True(ok.Success);
        Assert.Equal("saved", ok.Message);

        var failed = HistoryExportResult.Failed("disk");
        Assert.True(failed.IsError);
        Assert.False(failed.Success);
        Assert.Equal("disk", failed.Message);
    }

    [Fact]
    public void Onboarding_returns_immediately_when_already_completed()
    {
        var prefs = new UserPreferences { OnboardingCompleted = true };
        OnboardingService.ShowIfNeeded(null!, null, new MemoryPrefs(prefs));
        OnboardingService.ShowIfNeeded(null!, (IViewServices)null!, new MemoryPrefs(prefs));
        Assert.True(prefs.OnboardingCompleted);
    }

    private sealed class MemoryPrefs(UserPreferences current) : IUserPreferencesAccessor
    {
        public UserPreferences Current { get; } = current;
    }
}
