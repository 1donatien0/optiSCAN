// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ActivityEntryTests : IDisposable
{
    public ActivityEntryTests() => LocalizationService.ApplyCulture("fr-FR");

    public void Dispose() => LocalizationService.ApplyCulture("fr-FR");

    [Fact]
    public void FromScan_sets_target_and_pending_threats()
    {
        var session = new ScanSession
        {
            SessionId = Guid.NewGuid(),
            StartedAt = DateTime.Now,
            ScanTypeValue = ScanType.QuickScan,
            TargetPath = @"C:\Users",
            ThreatsFound = 1,
            Threats = { ThreatInfo.FromClamAv(@"C:\bad.exe", "X", 1) },
        };

        var entry = ActivityEntry.FromScan(session);
        Assert.Equal(@"C:\Users", entry.TargetDisplay);
        Assert.True(entry.HasPendingThreats);
    }

    [Fact]
    public void FromEvent_quarantine_event_maps_type_display()
    {
        var ev = new ActivityEventRecord
        {
            EventId = Guid.NewGuid(),
            Kind = ActivityEventKind.ThreatRestored,
            OccurredAt = DateTime.Now,
            FilePath = @"C:\f.dll",
            VirusName = "T",
            TargetSummary = "f.dll",
            DetailSummary = "1 Ko",
        };

        var entry = ActivityEntry.FromEvent(ev, new Dictionary<Guid, ScanSession>());
        Assert.NotNull(entry);
        Assert.Equal(ActivityKind.Quarantine, entry!.Kind);
        Assert.Contains("f.dll", entry.ResultSummary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void FromEvent_without_active_ids_leaves_quarantined_stub_as_still_quarantined()
    {
        var quarantineId = "q-stub-1";
        var ev = new ActivityEventRecord
        {
            EventId = Guid.NewGuid(),
            Kind = ActivityEventKind.ThreatQuarantined,
            OccurredAt = DateTime.Now,
            QuarantineId = quarantineId,
            FilePath = @"C:\bad.exe",
            VirusName = "T",
            TargetSummary = "bad.exe",
        };

        var entry = ActivityEntry.FromEvent(ev, new Dictionary<Guid, ScanSession>());
        Assert.NotNull(entry);
        Assert.True(entry!.IsStillQuarantined);
    }

    [Fact]
    public void FromEvent_with_active_ids_reflects_live_quarantine_state()
    {
        var quarantineId = "q-live-1";
        var ev = new ActivityEventRecord
        {
            EventId = Guid.NewGuid(),
            Kind = ActivityEventKind.ThreatQuarantined,
            OccurredAt = DateTime.Now,
            QuarantineId = quarantineId,
            FilePath = @"C:\bad.exe",
            VirusName = "T",
            TargetSummary = "bad.exe",
        };
        var activeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { quarantineId };

        var stillThere = ActivityEntry.FromEvent(ev, new Dictionary<Guid, ScanSession>(), activeIds);
        Assert.NotNull(stillThere);
        Assert.True(stillThere!.IsStillQuarantined);

        var removed = ActivityEntry.FromEvent(
            ev,
            new Dictionary<Guid, ScanSession>(),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        Assert.NotNull(removed);
        Assert.False(removed!.IsStillQuarantined);
    }

    [Fact]
    public void FromScan_summarizes_clean_cancelled_and_incomplete_sessions()
    {
        var clean = ActivityEntry.FromScan(Session(ScanStatus.Completed, threats: 0));
        Assert.True(clean.IsClean);
        Assert.False(clean.HasThreats);
        Assert.Equal("ShieldCheck", clean.IconKind);
        Assert.Equal("SuccessGreen", clean.IconBrushKey);

        var threats = ActivityEntry.FromScan(Session(ScanStatus.Completed, threats: 2));
        Assert.True(threats.HasThreats);
        Assert.Equal("ShieldAlert", threats.IconKind);
        Assert.Equal("DangerRed", threats.IconBrushKey);

        var cancelled = ActivityEntry.FromScan(Session(ScanStatus.Cancelled, threats: 0));
        Assert.True(cancelled.IsIncomplete);
        Assert.False(cancelled.IsClean);
        Assert.Equal("AlertCircleOutline", cancelled.IconKind);

        var error = ActivityEntry.FromScan(Session(ScanStatus.Error, threats: 1));
        Assert.True(error.IsIncomplete);
        Assert.Contains("1", error.ResultSummary);

        var errorClean = ActivityEntry.FromScan(Session(ScanStatus.Error, threats: 0));
        Assert.Equal(LocalizationService.GetString("Hist_InfoIncomplete"), errorClean.ResultSummary);
    }

    [Fact]
    public void FromClean_and_clean_event_without_snapshot_keep_the_summaries()
    {
        var session = new CleanSession
        {
            StartedAt = new DateTime(2026, 4, 1, 8, 0, 0),
            FinishedAt = new DateTime(2026, 4, 1, 8, 1, 0),
            TargetsSummary = "Temp",
            BytesFreed = 2048,
        };
        var fromSession = ActivityEntry.FromClean(session);
        Assert.Equal(ActivityKind.Clean, fromSession.Kind);
        Assert.Equal("Temp", fromSession.TargetDisplay);
        Assert.Equal("Broom", fromSession.IconKind);
        Assert.Equal("TextAccent", fromSession.IconBrushKey);
        Assert.False(string.IsNullOrWhiteSpace(fromSession.DateDisplay));

        var ev = new ActivityEventRecord
        {
            EventId = Guid.NewGuid(),
            Kind = ActivityEventKind.CleanCompleted,
            OccurredAt = session.StartedAt,
            TargetSummary = "Temp",
            DetailSummary = "1 min",
            ResultSummary = "2 Ko",
        };
        var fromEvent = ActivityEntry.FromEvent(ev, new Dictionary<Guid, ScanSession>());
        Assert.NotNull(fromEvent);
        Assert.Equal("2 Ko", fromEvent!.ResultSummary);
        Assert.Null(fromEvent.CleanSession);

        ev.CleanSnapshot = session;
        var withSnapshot = ActivityEntry.FromEvent(ev, new Dictionary<Guid, ScanSession>());
        Assert.NotNull(withSnapshot!.CleanSession);
        Assert.Equal("Temp", withSnapshot.TargetDisplay);
    }

    [Fact]
    public void FromEvent_scan_requires_the_session_and_unknown_kinds_are_dropped()
    {
        var session = Session(ScanStatus.Completed, threats: 0);
        var scans = new Dictionary<Guid, ScanSession> { [session.SessionId] = session };
        var ev = new ActivityEventRecord
        {
            EventId = Guid.NewGuid(),
            Kind = ActivityEventKind.ScanCompleted,
            ScanSessionId = session.SessionId,
            OccurredAt = session.StartedAt,
        };

        var entry = ActivityEntry.FromEvent(ev, scans);
        Assert.NotNull(entry);
        Assert.Equal(session.SessionId, entry!.ScanSessionId);
        Assert.Equal(ev.EventId, entry.EventId);

        ev.ScanSessionId = Guid.NewGuid();
        Assert.Null(ActivityEntry.FromEvent(ev, scans));

        ev.Kind = (ActivityEventKind)99;
        Assert.Null(ActivityEntry.FromEvent(ev, scans));
    }

    [Fact]
    public void Quarantine_events_use_the_file_name_and_the_matching_icon()
    {
        var deleted = ActivityEntry.FromEvent(new ActivityEventRecord
        {
            Kind = ActivityEventKind.QuarantineDeleted,
            OccurredAt = DateTime.Now,
            FilePath = @"C:\Temp\bad.exe",
            VirusName = "T",
        }, new Dictionary<Guid, ScanSession>());
        Assert.NotNull(deleted);
        Assert.Equal("bad.exe", deleted!.TargetDisplay);
        Assert.Equal("TrashCanOutline", deleted.IconKind);
        Assert.Equal("DangerRed", deleted.IconBrushKey);
        Assert.Contains("bad.exe", deleted.ResultSummary);

        var quarantined = ActivityEntry.FromEvent(new ActivityEventRecord
        {
            Kind = ActivityEventKind.ThreatQuarantined,
            OccurredAt = DateTime.Now,
            FilePath = @"C:\Temp\bad.exe",
            VirusName = "Win.Test",
            ResultSummary = "kept",
        }, new Dictionary<Guid, ScanSession>());
        Assert.Equal("kept", quarantined!.ResultSummary);
        Assert.Equal("ShieldLock", quarantined.IconKind);
        Assert.Equal("WarningOrange", quarantined.IconBrushKey);

        var restored = ActivityEntry.FromEvent(new ActivityEventRecord
        {
            Kind = ActivityEventKind.ThreatRestored,
            OccurredAt = DateTime.Now,
            FilePath = @"C:\Temp\bad.exe",
            VirusName = "T",
        }, new Dictionary<Guid, ScanSession>());
        Assert.Equal("BackupRestore", restored!.IconKind);
        Assert.Equal("SuccessGreen", restored.IconBrushKey);
    }

    private static ScanSession Session(ScanStatus status, int threats) => new()
    {
        SessionId = Guid.NewGuid(),
        StartedAt = new DateTime(2026, 4, 1, 8, 0, 0),
        FinishedAt = new DateTime(2026, 4, 1, 8, 2, 0),
        ScanTypeValue = ScanType.QuickScan,
        TargetPath = @"C:\Users",
        StatusDisplay = status.ToString(),
        ThreatsFound = threats,
        Threats = threats > 0
            ? [ThreatInfo.FromClamAv(@"C:\bad.exe", "X", 1)]
            : [],
    };
}
