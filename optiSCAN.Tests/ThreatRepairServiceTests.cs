// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ThreatRepairServiceTests
{
    [Fact]
    public void TryRemediate_succeeds_when_quarantine_accepts_the_file()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_repair_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var qDir = Path.Combine(root, "q");
        var sample = Path.Combine(root, "sample.bin");
        try
        {
            File.WriteAllBytes(sample, new byte[] { 1, 2, 3, 4 });
            using var qm = new QuarantineManager(qDir);
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "Test.Repair",
                DetectedBy = "ClamAV",
                FileSize = 4,
            };

            var result = ThreatRepairService.TryRemediate(threat, qm);
            Assert.True(result.Success);
            Assert.False(result.UsedDefenderFallback);
            Assert.False(string.IsNullOrWhiteSpace(result.Message));
            Assert.False(File.Exists(sample));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void TryRemediate_fails_when_file_is_missing()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_repair_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            using var qm = new QuarantineManager(Path.Combine(root, "q"));
            var threat = new ThreatInfo
            {
                FilePath = Path.Combine(root, "missing.exe"),
                VirusName = "Test.Missing",
            };

            var result = ThreatRepairService.TryRemediate(threat, qm);
            Assert.False(result.Success);
            Assert.False(string.IsNullOrWhiteSpace(result.Message));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void TryDefenderTargetedScan_rejects_unsafe_paths()
    {
        var result = ThreatRepairService.TryDefenderTargetedScan("-Scan");
        Assert.False(result.Success);
        Assert.Equal("Chemin refusé", result.Message);
    }

    [Fact]
    public void TryDefenderTargetedScan_reports_when_MpCmdRun_is_missing()
    {
        var mp = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Windows Defender", "MpCmdRun.exe");
        if (File.Exists(mp))
            return; // environnements avec Defender : autre chemin de couverture

        var result = ThreatRepairService.TryDefenderTargetedScan(@"C:\Windows\System32\notepad.exe");
        Assert.False(result.Success);
        Assert.Equal("Defender indisponible", result.Message);
    }
}
