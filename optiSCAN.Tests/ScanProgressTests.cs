// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;

namespace optiSCAN.Tests;

public sealed class ScanProgressTests
{
    [Fact]
    public void PercentComplete_is_minus_one_when_total_unknown()
    {
        var p = new ScanProgress { FilesScanned = 10, TotalFiles = 0 };
        Assert.Equal(-1.0, p.PercentComplete);
    }

    [Fact]
    public void PercentComplete_caps_at_100()
    {
        var p = new ScanProgress { FilesScanned = 150, TotalFiles = 100 };
        Assert.Equal(100.0, p.PercentComplete);
    }

    [Fact]
    public void Clone_and_UpdateFrom_copy_all_fields_including_threat()
    {
        var threat = new ThreatInfo
        {
            FilePath = @"C:\tmp\a.exe",
            VirusName = "Test.Virus",
            DetectedBy = "YARA",
        };
        var source = new ScanProgress
        {
            Message = "scanning",
            FilesScanned = 7,
            TotalFiles = 20,
            ThreatsFound = 1,
            Phase = ScanPhase.ThreatFound,
            ThreatInfo = threat,
            CurrentFilePath = threat.FilePath,
            YaraFilesScanned = 3,
            YaraMatchesFound = 1,
            ClamFilesScanned = 4,
            ClamThreatsFound = 0,
        };

        var clone = source.Clone();
        Assert.Equal(source.Message, clone.Message);
        Assert.Equal(source.FilesScanned, clone.FilesScanned);
        Assert.Equal(source.TotalFiles, clone.TotalFiles);
        Assert.Equal(source.Phase, clone.Phase);
        Assert.NotSame(source.ThreatInfo, clone.ThreatInfo);
        Assert.Equal(threat.VirusName, clone.ThreatInfo!.VirusName);
        Assert.Equal(source.YaraFilesScanned, clone.YaraFilesScanned);
        Assert.Equal(source.ClamFilesScanned, clone.ClamFilesScanned);
        Assert.Equal(source.CurrentFilePath, clone.CurrentFilePath);

        var dest = new ScanProgress();
        dest.UpdateFrom(source);
        Assert.Equal(source.FilesScanned, dest.FilesScanned);
        Assert.Equal(ScanPhase.ThreatFound, dest.Phase);
        Assert.Equal(threat.FilePath, dest.ThreatInfo!.FilePath);

        dest.UpdateFrom(null!);
        Assert.Equal(7, dest.FilesScanned);
    }

    [Fact]
    public void Copy_ctor_ignores_null_other()
    {
        var p = new ScanProgress(null!);
        Assert.Equal(ScanPhase.Starting, p.Phase);
        Assert.Equal(0, p.FilesScanned);
    }

    [Fact]
    public void Reset_clears_all_counters_and_phase()
    {
        var p = ScanProgress.Scanning("x", 9, 2);
        p.TotalFiles = 100;
        p.YaraFilesScanned = 5;
        p.ClamFilesScanned = 4;
        p.CurrentFilePath = @"C:\a";
        p.ThreatInfo = new ThreatInfo { VirusName = "v", FilePath = @"C:\a" };

        p.Reset();
        Assert.Equal(string.Empty, p.Message);
        Assert.Equal(0, p.FilesScanned);
        Assert.Equal(0, p.ThreatsFound);
        Assert.Equal(ScanPhase.Starting, p.Phase);
        Assert.Null(p.ThreatInfo);
        Assert.Equal(0, p.YaraFilesScanned);
        Assert.Equal(0, p.ClamFilesScanned);
        Assert.Equal(0, p.TotalFiles);
        Assert.Null(p.CurrentFilePath);
    }

    [Fact]
    public void Factory_methods_set_expected_phases()
    {
        var start = ScanProgress.Starting("go");
        Assert.Equal(ScanPhase.Starting, start.Phase);
        Assert.Equal("go", start.Message);
        Assert.False(start.IsFinished);
        Assert.True(start.IsActive);

        var threat = new ThreatInfo { FilePath = @"C:\t.exe", VirusName = "X" };
        var found = ScanProgress.ThreatFound(threat);
        Assert.Equal(ScanPhase.ThreatFound, found.Phase);
        Assert.Equal(1, found.ThreatsFound);
        Assert.Same(threat, found.ThreatInfo);
        Assert.Equal(threat.FilePath, found.CurrentFilePath);

        var scanning = ScanProgress.Scanning("run", 3, 1);
        Assert.Equal(ScanPhase.Scanning, scanning.Phase);
        Assert.True(scanning.IsActive);

        var done = ScanProgress.Completed("ok", 10, 0);
        Assert.Equal(ScanPhase.Completed, done.Phase);
        Assert.True(done.IsFinished);

        var cancelled = ScanProgress.Cancelled();
        Assert.Equal(ScanPhase.Cancelled, cancelled.Phase);
        Assert.True(cancelled.IsFinished);

        var error = ScanProgress.Error("boom");
        Assert.Equal(ScanPhase.Error, error.Phase);
        Assert.True(error.IsFinished);
        Assert.Contains("boom", error.ToString(), StringComparison.Ordinal);
    }
}
