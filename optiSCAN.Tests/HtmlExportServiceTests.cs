// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class HtmlExportServiceTests
{
    [Fact]
    public void ExportFullReport_empty_inputs_writes_minimal_html()
    {
        var path = Path.Combine(Path.GetTempPath(), "optiscan_html_" + Guid.NewGuid().ToString("N") + ".html");
        try
        {
            var prefs = new UserPreferences { TotalScansCount = 0 };
            new HtmlExportService().ExportFullReport(
                Array.Empty<ScanSession>(),
                Array.Empty<ThreatInfo>(),
                Array.Empty<QuarantineEntry>(),
                prefs,
                path);

            var html = File.ReadAllText(path);
            Assert.Contains("<!DOCTYPE html>", html, StringComparison.Ordinal);
            Assert.Contains("grid-4", html, StringComparison.Ordinal);
            Assert.Contains("colspan=\"6\"", html, StringComparison.Ordinal);
            Assert.DoesNotContain("badge badge-err", html, StringComparison.Ordinal);
        }
        finally
        {
            TryDelete(path);
        }
    }

    [Fact]
    public void ExportFullReport_includes_scans_threats_quarantine_and_recent_targets()
    {
        var path = Path.Combine(Path.GetTempPath(), "optiscan_html_" + Guid.NewGuid().ToString("N") + ".html");
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var threatPath = Path.Combine(userProfile, "Downloads", "evil<script>.exe");
        try
        {
            var prefs = new UserPreferences
            {
                TotalScansCount = 42,
                RecentTargets =
                {
                    new RecentScanTarget
                    {
                        Path = Path.Combine(userProfile, "Documents", "folder"),
                        ScanType = ScanType.Folder,
                        LastUsed = new DateTime(2026, 1, 2, 15, 30, 0),
                    },
                },
            };

            var sessions = new[]
            {
                new ScanSession
                {
                    SessionId = Guid.NewGuid(),
                    StartedAt = new DateTime(2026, 3, 1, 10, 0, 0),
                    FinishedAt = new DateTime(2026, 3, 1, 10, 5, 0),
                    ScanTypeValue = ScanType.QuickScan,
                    FilesScanned = 1_234,
                    ThreatsFound = 0,
                    StatusDisplay = nameof(ScanStatus.Completed),
                },
                new ScanSession
                {
                    SessionId = Guid.NewGuid(),
                    StartedAt = new DateTime(2026, 3, 2, 11, 0, 0),
                    FinishedAt = new DateTime(2026, 3, 2, 11, 8, 0),
                    ScanTypeValue = ScanType.FullScan,
                    FilesScanned = 50_000,
                    ThreatsFound = 2,
                    StatusDisplay = nameof(ScanStatus.Completed),
                },
            };

            var threats = new[]
            {
                new ThreatInfo
                {
                    FilePath = threatPath,
                    VirusName = "EICAR-Test-File & Co",
                    DetectedBy = "ClamAV",
                },
            };

            var quarantine = new[]
            {
                new QuarantineEntry
                {
                    Id = Guid.NewGuid().ToString("N"),
                    OriginalPath = Path.Combine(userProfile, "Temp", "q.exe"),
                    QuarantinePath = Path.Combine(Path.GetTempPath(), "q.bin"),
                    VirusName = "Win.Test.Malware",
                    QuarantinedAt = new DateTime(2026, 2, 15, 9, 0, 0),
                    OriginalSize = 2048,
                },
            };

            new HtmlExportService().ExportFullReport(sessions, threats, quarantine, prefs, path);

            var html = File.ReadAllText(path);
            Assert.Contains("42", html, StringComparison.Ordinal);
            Assert.Contains("badge-ok", html, StringComparison.Ordinal);
            Assert.Contains("badge-err", html, StringComparison.Ordinal);
            Assert.Contains("EICAR-Test-File &amp; Co", html, StringComparison.Ordinal);
            Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
            Assert.Contains("%UserProfile%", html, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(userProfile, html, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Win.Test.Malware", html, StringComparison.Ordinal);
            Assert.Contains(CultureInfo.CurrentCulture.NumberFormat.NumberGroupSeparator is { Length: > 0 }
                ? "1" + CultureInfo.CurrentCulture.NumberFormat.NumberGroupSeparator + "234"
                : "1234", html, StringComparison.Ordinal);
        }
        finally
        {
            TryDelete(path);
        }
    }

    [Fact]
    public void ExportFullReport_limits_history_to_twenty_scans_and_fifty_quarantine()
    {
        var path = Path.Combine(Path.GetTempPath(), "optiscan_html_" + Guid.NewGuid().ToString("N") + ".html");
        try
        {
            var sessions = Enumerable.Range(0, 25).Select(i => new ScanSession
            {
                SessionId = Guid.NewGuid(),
                StartedAt = DateTime.UtcNow.AddMinutes(-i),
                FinishedAt = DateTime.UtcNow.AddMinutes(-i).AddSeconds(10),
                ScanTypeValue = ScanType.QuickScan,
                FilesScanned = i + 1,
                ThreatsFound = 0,
            }).ToList();

            var quarantine = Enumerable.Range(0, 60).Select(i => new QuarantineEntry
            {
                Id = i.ToString(CultureInfo.InvariantCulture),
                OriginalPath = $@"C:\q\file{i}.bin",
                VirusName = $"V{i}",
                QuarantinedAt = DateTime.UtcNow.AddHours(-i),
                OriginalSize = i,
            }).ToList();

            var prefs = new UserPreferences { TotalScansCount = 25 };
            new HtmlExportService().ExportFullReport(sessions, Array.Empty<ThreatInfo>(), quarantine, prefs, path);

            var html = File.ReadAllText(path);
            // KPI « in report » = Take(20)
            Assert.Contains(">20<", html, StringComparison.Ordinal);
            Assert.Contains(">50<", html, StringComparison.Ordinal);
            Assert.Contains("V0", html, StringComparison.Ordinal);
            Assert.Contains("V49", html, StringComparison.Ordinal);
            Assert.DoesNotContain("V59", html, StringComparison.Ordinal);
        }
        finally
        {
            TryDelete(path);
        }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
