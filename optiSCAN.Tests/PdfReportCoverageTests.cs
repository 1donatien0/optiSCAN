// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class PdfReportCoverageTests
{
    public PdfReportCoverageTests() => LocalizationService.ApplyCulture("fr-FR");

    [Fact]
    public void GenerateReport_includes_threats_and_writes_the_file()
    {
        var dir = Path.Combine(Path.GetTempPath(), "optiscan_pdf_" + Guid.NewGuid().ToString("N"));
        var output = Path.Combine(dir, "report.pdf");
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        try
        {
            var result = new ScanResult
            {
                Type = ScanType.QuickScan,
                TargetPath = Path.Combine(userProfile, "Downloads", "payload.exe"),
                Status = ScanStatus.Completed,
                StartedAt = new DateTime(2026, 4, 1, 8, 0, 0),
                FinishedAt = new DateTime(2026, 4, 1, 8, 3, 0),
                FilesScanned = 40,
                Threats =
                {
                    new ThreatInfo
                    {
                        FilePath = Path.Combine(userProfile, "Downloads", "payload.exe"),
                        VirusName = "Win.Test.Trojan",
                        DetectedAt = new DateTime(2026, 4, 1, 8, 1, 0),
                        DetectedBy = "ClamAV+YARA",
                        FileSize = 512,
                    },
                    new ThreatInfo
                    {
                        FilePath = @"C:\Windows\Temp\other.exe",
                        VirusName = null!,
                        DetectedAt = new DateTime(2026, 4, 1, 8, 2, 0),
                        DetectedBy = "ClamAV",
                        FileSize = 2_000_000,
                    },
                },
            };

            var bytes = new PdfReportGenerator().GenerateReport(result, output);
            Assert.Equal("%PDF", Encoding.ASCII.GetString(bytes.AsSpan(0, 4)));
            Assert.True(File.Exists(output));
            Assert.Equal(bytes.Length, new FileInfo(output).Length);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); }
            catch (IOException) { }
        }
    }

    [Fact]
    public void GenerateReportFromSession_rebuilds_legacy_threats_and_unknown_type()
    {
        var legacy = new ScanSession
        {
            SessionId = Guid.NewGuid(),
            StartedAt = new DateTime(2026, 5, 1, 9, 0, 0),
            FinishedAt = new DateTime(2026, 5, 1, 9, 10, 0),
            ScanTypeValue = default,
            TypeDisplayLegacy = "type inconnu",
            TargetPath = "",
            FilesScanned = 3,
            ThreatsFound = 2,
            StatusDisplay = "pas-un-statut",
        };

        var bytes = new PdfReportGenerator().GenerateReportFromSession(legacy);
        Assert.Equal("%PDF", Encoding.ASCII.GetString(bytes.AsSpan(0, 4)));

        var single = new ScanSession
        {
            SessionId = Guid.NewGuid(),
            StartedAt = new DateTime(2026, 5, 2, 9, 0, 0),
            ScanTypeValue = ScanType.FullScan,
            TargetPath = @"C:\data",
            FilesScanned = 1,
            ThreatsFound = 1,
            StatusDisplay = nameof(ScanStatus.Completed),
            Threats =
            {
                new ThreatInfo
                {
                    FilePath = @"C:\data\a.exe",
                    VirusName = "EICAR",
                    DetectedAt = new DateTime(2026, 5, 2, 9, 1, 0),
                },
            },
        };

        var copied = new PdfReportGenerator().GenerateReportFromSession(single);
        Assert.Equal("%PDF", Encoding.ASCII.GetString(copied.AsSpan(0, 4)));
    }

    [Fact]
    public void GenerateAndSave_writes_under_local_reports()
    {
        var result = new ScanResult
        {
            Type = ScanType.Folder,
            TargetPath = Path.GetTempPath(),
            Status = ScanStatus.Completed,
            StartedAt = new DateTime(2026, 6, 1, 12, 0, 0),
            FinishedAt = new DateTime(2026, 6, 1, 12, 1, 0),
            FilesScanned = 2,
        };

        string? path = null;
        try
        {
            path = new PdfReportGenerator().GenerateAndSave(result);
            Assert.Contains(Path.Combine("optiSCAN", "Reports"), path, StringComparison.OrdinalIgnoreCase);
            Assert.EndsWith(".pdf", path, StringComparison.OrdinalIgnoreCase);
            Assert.True(File.Exists(path));
            var header = new byte[4];
            using (var stream = File.OpenRead(path))
                Assert.Equal(4, stream.Read(header, 0, 4));
            Assert.Equal("%PDF", Encoding.ASCII.GetString(header));
        }
        finally
        {
            if (path != null)
            {
                try { File.Delete(path); }
                catch (IOException) { }
            }
        }
    }
}
