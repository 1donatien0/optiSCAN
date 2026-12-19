// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

[Collection("OptiscanPrefs")]
public sealed class SurveillanceCoverageTests : IDisposable
{
    private readonly string _logDir;
    private readonly ScanLogManager _logger;

    public SurveillanceCoverageTests()
    {
        LocalizationService.ApplyCulture("fr-FR");
        _logDir = Path.Combine(Path.GetTempPath(), "optiscan_surv_" + Guid.NewGuid().ToString("N"));
        _logger = new ScanLogManager(_logDir);
        ServiceDetectionWatcher.ResetServiceHealthForTests();
        ThreatReputationService.ResetCacheForTests();
    }

    public void Dispose()
    {
        ServiceDetectionWatcher.ResetServiceHealthForTests();
        ThreatReputationService.ResetCacheForTests();
        LocalizationService.ApplyCulture("fr-FR");
        try { Directory.Delete(_logDir, recursive: true); } catch { }
    }

    [Fact]
    public void Scheduled_task_xml_helpers_cover_upgrade_and_build()
    {
        var xml = ScheduledScanService.BuildTaskXml(@"C:\optiSCAN\optiSCAN.exe", TimeSpan.FromHours(3), new DateTime(2026, 6, 1), @"PC\user");
        Assert.Contains("StartWhenAvailable", xml);
        Assert.Contains("03:00:00", xml);
        Assert.Contains(@"PC\user", xml);

        Assert.False(ScheduledScanService.NeedsCatchUpUpgrade(xml, out _));

        const string legacy = """
            <Task>
              <Triggers><CalendarTrigger><StartBoundary>2026-06-01T04:15:00</StartBoundary></CalendarTrigger></Triggers>
              <Settings><DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries></Settings>
            </Task>
            """;
        Assert.True(ScheduledScanService.NeedsCatchUpUpgrade(legacy, out var time));
        Assert.Equal(4, time.Hours);
        Assert.Equal(15, time.Minutes);
        Assert.False(ScheduledScanService.NeedsCatchUpUpgrade("not-xml", out _));

        var service = new ScheduledScanService();
        _ = service.IsTaskExists();
        _ = service.GetNextRunTime();
    }

    [Fact]
    public void Watcher_poll_records_detections_and_health_flags()
    {
        var prefs = UserPreferences.Current;
        var previousSeen = prefs.LastSeenServiceDetection;
        var previousPlatform = prefs.UsePlatformProtectionService;
        try
        {
            prefs.UsePlatformProtectionService = true;
            prefs.LastSeenServiceDetection = 1;
            var notes = new RecordingSink();
            var watcher = new ServiceDetectionWatcher(
                new CurrentPrefs(),
                notes,
                _logger,
                uiEvents: null,
                query: _ => new ProtectionPipeResponse
                {
                    Ok = true,
                    RealTimeDegradedFolders = 2,
                    QuarantineAvailable = false,
                    StorageUntrusted = true,
                    AmsiDegraded = true,
                    Detections =
                    [
                        new ServiceDetectionItem
                        {
                            Sequence = 2,
                            DetectedAtUtc = DateTime.UtcNow,
                            VirusName = "Win.Test",
                            Engine = "YARA",
                            FileName = "a.exe",
                            FullPath = @"C:\Temp\a.exe",
                        },
                    ],
                });

            Assert.Equal(1, watcher.Poll());
            Assert.Equal(2, ServiceDetectionWatcher.ServiceRealTimeDegradedFolders);
            Assert.False(ServiceDetectionWatcher.ServiceQuarantineAvailable);
            Assert.True(ServiceDetectionWatcher.ServiceStorageUntrusted);
            Assert.True(ServiceDetectionWatcher.ServiceAmsiDegraded);
            Assert.Equal(1, notes.Threats);
            Assert.Equal(1, notes.Degraded);
            Assert.NotEmpty(_logger.GetHistory());

            prefs.UsePlatformProtectionService = false;
            Assert.Equal(0, watcher.Poll());

            prefs.UsePlatformProtectionService = true;
            var unsupported = new ServiceDetectionWatcher(
                new CurrentPrefs(), notes, _logger, null,
                _ => new ProtectionPipeResponse { Ok = false, Message = "Opération inconnue" });
            Assert.Equal(0, unsupported.Poll());
            Assert.Equal(0, unsupported.Poll());

            var failing = new ServiceDetectionWatcher(
                new CurrentPrefs(), notes, _logger, null,
                _ => throw new IOException("pipe"));
            Assert.Equal(0, failing.Poll());

            watcher.Start();
            watcher.Dispose();
        }
        finally
        {
            prefs.LastSeenServiceDetection = previousSeen;
            prefs.UsePlatformProtectionService = previousPlatform;
            prefs.Save();
        }
    }

    [Fact]
    public void Watcher_summarizes_more_than_three_detections()
    {
        var prefs = UserPreferences.Current;
        var previousSeen = prefs.LastSeenServiceDetection;
        var previousPlatform = prefs.UsePlatformProtectionService;
        try
        {
            prefs.UsePlatformProtectionService = true;
            prefs.LastSeenServiceDetection = 1;
            var notes = new RecordingSink();
            var items = Enumerable.Range(2, 4).Select(i => new ServiceDetectionItem
            {
                Sequence = i,
                DetectedAtUtc = DateTime.UtcNow,
                VirusName = "T" + i,
                FileName = i + ".exe",
            }).ToList();
            var watcher = new ServiceDetectionWatcher(
                new CurrentPrefs(), notes, _logger, null,
                _ => new ProtectionPipeResponse { Ok = true, Detections = items });

            Assert.Equal(4, watcher.Poll());
            Assert.Equal(4, notes.SummaryCount);
            Assert.Equal(0, notes.Threats);
        }
        finally
        {
            prefs.LastSeenServiceDetection = previousSeen;
            prefs.UsePlatformProtectionService = previousPlatform;
            prefs.Save();
        }
    }

    [Fact]
    public async Task Reputation_lookup_covers_missing_file_unknown_hash_and_http_error()
    {
        var prefs = UserPreferences.Current;
        var previous = prefs.VirusTotalApiKey;
        try
        {
            prefs.VirusTotalApiKey = "test-key";
            var missing = new ThreatReputationService(new HttpClient(new StatusHandler(HttpStatusCode.OK)), new CurrentPrefs());
            var hashFailed = await missing.LookupFileAsync(Path.Combine(_logDir, "absent.bin"));
            Assert.True(hashFailed.IsError);

            var sample = Path.Combine(_logDir, "sample.bin");
            Directory.CreateDirectory(_logDir);
            File.WriteAllBytes(sample, new byte[] { 1, 2, 3, 4 });

            var unknown = new ThreatReputationService(new HttpClient(new StatusHandler(HttpStatusCode.NotFound)), new CurrentPrefs());
            var unknownResult = await unknown.LookupFileAsync(sample);
            Assert.True(unknownResult.Success);
            Assert.Contains("virustotal.com", unknownResult.Permalink);

            var cached = await unknown.LookupFileAsync(sample);
            Assert.Equal(unknownResult.Summary, cached.Summary);

            ThreatReputationService.ResetCacheForTests();
            var error = new ThreatReputationService(new HttpClient(new StatusHandler(HttpStatusCode.Forbidden)), new CurrentPrefs());
            var errorResult = await error.LookupFileAsync(sample);
            Assert.True(errorResult.IsError);

            var parsed = ThreatReputationService.ParseFileLookupJson("""
                {"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":1,"undetected":0}},"links":{"self":"https://www.virustotal.com/gui/file/zz"}}}
                """);
            Assert.Equal("https://www.virustotal.com/gui/file/zz", parsed.Permalink);
        }
        finally
        {
            prefs.VirusTotalApiKey = previous;
            prefs.Save();
        }
    }

    [Fact]
    public void Removable_discovery_reads_local_drives_and_labels()
    {
        var roots = RemovableDriveDiscovery.GetReadyRemovableRoots();
        Assert.NotNull(roots);
        Assert.False(RemovableDriveDiscovery.TryGetDriveInfo("?", out _));
        Assert.False(string.IsNullOrWhiteSpace(RemovableDriveDiscovery.GetDriveDisplayLabel(@"C:\")));
        Assert.Equal("nope", RemovableDriveDiscovery.GetDriveDisplayLabel("nope"));
        Assert.Empty(RemovableDriveDiscovery.EnumerateAllFiles(Path.Combine(_logDir, "missing"), 5));
        Assert.True(RemovableDriveDiscovery.IsWithinSizeLimit(0, 8));
    }

    [Fact]
    public void Platform_status_cache_can_be_invalidated()
    {
        PlatformProtectionStatusService.InvalidateCache();
        var first = PlatformProtectionStatusService.Evaluate();
        var second = PlatformProtectionStatusService.Evaluate();
        Assert.Equal(first.Components.Count, second.Components.Count);

        var enabled = PlatformProtectionStatusService.Evaluate(new CurrentPrefs(new UserPreferences
        {
            UsePlatformProtectionService = true,
        }));
        Assert.Contains(enabled.Components, c => c.LabelKey is "Platform_IpcActive" or "Platform_IpcInactive");
        PlatformProtectionStatusService.InvalidateCache();
    }

    private sealed class CurrentPrefs : IUserPreferencesAccessor
    {
        public CurrentPrefs() : this(UserPreferences.Current) { }
        public CurrentPrefs(UserPreferences current) => Current = current;
        public UserPreferences Current { get; }
    }

    private sealed class RecordingSink : INotificationSink
    {
        public int Threats { get; private set; }
        public int SummaryCount { get; private set; }
        public int Degraded { get; private set; }
        public void ShowThreatDetected(ThreatInfo threat) { }
        public void ShowQuarantined(ThreatInfo threat) { }
        public void ShowServiceThreat(ThreatInfo threat) => Threats++;
        public void ShowServiceThreatsSummary(int count) => SummaryCount = count;
        public void ShowRealTimeDegraded(int folderCount) => Degraded++;
        public void ShowRemovableDriveScanStarted(string driveLabel) { }
        public void ShowRemovableDriveScanCompleted(string driveLabel, int threatsFound, int filesScanned) { }
    }

    private sealed class StatusHandler(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent("{}"),
            });
    }
}
