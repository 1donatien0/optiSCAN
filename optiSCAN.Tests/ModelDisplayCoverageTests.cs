// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ModelDisplayCoverageTests : IDisposable
{
    public ModelDisplayCoverageTests() => LocalizationService.ApplyCulture("fr-FR");

    public void Dispose() => LocalizationService.ApplyCulture("fr-FR");

    [Fact]
    public void ThreatInfo_exposes_engine_labels_size_and_clone()
    {
        LocalizationService.ApplyCulture("fr-FR");
        var unknown = new ThreatInfo { FilePath = @"C:\a.exe", FileSize = -1, DetectedBy = "other" };
        Assert.Equal(LocalizationService.GetString("Common_Unknown"), unknown.FileSizeDisplay);
        Assert.Equal("#546478", unknown.DetectedByColor);
        Assert.Equal("Alert", unknown.DetectedByIcon);
        Assert.Equal("a.exe", unknown.FileName);

        var clam = ThreatInfo.FromClamAv(@"C:\b.exe", "Win.Test", 2048);
        Assert.Equal("ClamAV", clam.DetectedBy);
        Assert.Equal("#27AE60", clam.DetectedByColor);
        Assert.Equal("ShieldCheck", clam.DetectedByIcon);
        Assert.Contains("Ko", clam.FileSizeDisplay);

        var yara = ThreatInfo.FromYara(@"C:\c.exe", "Rule.Test", 10);
        Assert.Equal("#E67E22", yara.DetectedByColor);
        Assert.Equal("FileSearch", yara.DetectedByIcon);

        var both = ThreatInfo.FromBoth(@"C:\d.exe", "Win.Test", "Rule.Test", 10);
        Assert.Equal("ClamAV+YARA", both.DetectedBy);
        Assert.Contains("Win.Test", both.VirusName);
        Assert.Equal("#9C27B0", both.DetectedByColor);
        Assert.Equal("ShieldCross", both.DetectedByIcon);

        var clone = both.Clone();
        Assert.Equal(both, clone);
        Assert.Equal(both.GetHashCode(), clone.GetHashCode());
        Assert.Contains("Rule.Test", both.ToString());
        Assert.False(both.Equals("other"));
    }

    [Fact]
    public void ScanResult_badges_follow_status_and_threat_count()
    {
        var running = new ScanResult { Status = ScanStatus.Running, Type = ScanType.QuickScan };
        Assert.Equal(LocalizationService.GetString("Badge_Running"), running.ThreatsBadge);
        Assert.Equal(LocalizationService.ScanTypeDisplay(ScanType.QuickScan), running.TypeDisplay);

        var cancelled = new ScanResult { Status = ScanStatus.Cancelled };
        Assert.Equal(LocalizationService.GetString("Badge_Cancelled"), cancelled.ThreatsBadge);

        var error = new ScanResult { Status = ScanStatus.Error, ErrorMessage = "disk" };
        Assert.Equal(LocalizationService.GetString("Badge_Error"), error.ThreatsBadge);
        Assert.Contains("disk", error.SummaryDisplay);

        var clean = new ScanResult
        {
            Status = ScanStatus.Completed,
            FilesScanned = 4,
            StartedAt = new DateTime(2026, 4, 1, 8, 0, 0),
            FinishedAt = new DateTime(2026, 4, 1, 8, 0, 5),
        };
        Assert.True(clean.IsClean);
        Assert.Equal(LocalizationService.GetString("Badge_Clean"), clean.ThreatsBadge);
        Assert.False(string.IsNullOrWhiteSpace(clean.DurationDisplay));

        var one = new ScanResult { Status = ScanStatus.Completed, Threats = { ThreatInfo.FromClamAv(@"C:\a.exe", "X", 1) } };
        Assert.Contains("1", one.ThreatsBadge);
        var many = new ScanResult
        {
            Status = ScanStatus.Completed,
            Threats =
            {
                ThreatInfo.FromClamAv(@"C:\a.exe", "X", 1),
                ThreatInfo.FromClamAv(@"C:\b.exe", "Y", 1),
                ThreatInfo.FromClamAv(@"C:\c.exe", "Z", 1),
            },
        };
        Assert.Contains("3", many.ThreatsBadge);
    }

    [Fact]
    public void ScanSession_badges_and_FromResult_copy_the_scan()
    {
        var session = new ScanSession { StatusDisplay = nameof(ScanStatus.Error), ThreatsFound = 0 };
        Assert.Equal(LocalizationService.GetString("Badge_Error"), session.ThreatsBadge);

        session.StatusDisplay = nameof(ScanStatus.Cancelled);
        Assert.Equal(LocalizationService.GetString("Badge_Cancelled"), session.ThreatsBadge);

        session.StatusDisplay = nameof(ScanStatus.Completed);
        session.ThreatsFound = 0;
        Assert.Equal(LocalizationService.GetString("Badge_Clean"), session.ThreatsBadge);

        session.ThreatsFound = 1;
        Assert.Contains("1", session.ThreatsBadge);
        session.ThreatsFound = 2;
        Assert.Contains("2", session.ThreatsBadge);

        var result = new ScanResult
        {
            SessionId = Guid.NewGuid(),
            Type = ScanType.Folder,
            TargetPath = @"C:\Temp",
            Status = ScanStatus.Completed,
            FilesScanned = 9,
            Threats = { ThreatInfo.FromClamAv(@"C:\Temp\a.exe", "X", 1) },
        };
        var copied = ScanSession.FromResult(result);
        Assert.Equal(result.SessionId, copied.SessionId);
        Assert.Equal(@"C:\Temp", copied.TargetPath);
        Assert.Single(copied.Threats);
        Assert.NotSame(result.Threats[0], copied.Threats[0]);
        Assert.Equal(result.Threats[0], copied.Threats[0]);
    }

    [Fact]
    public void CleanSession_formats_the_start_date()
    {
        var session = new CleanSession { StartedAt = new DateTime(2026, 4, 1, 8, 30, 0) };
        Assert.False(string.IsNullOrWhiteSpace(session.DateDisplay));
    }

    [Fact]
    public void ProductVersionInfo_exposes_semver_release_and_user_agent()
    {
        Assert.False(string.IsNullOrWhiteSpace(ProductVersionInfo.SemVer));
        Assert.StartsWith("v", ProductVersionInfo.ReleaseLabel);
        Assert.StartsWith("optiSCAN/", ProductVersionInfo.HttpUserAgent);
        Assert.True(ProductVersionInfo.ConfMarkerMajor >= 0);
    }
}
