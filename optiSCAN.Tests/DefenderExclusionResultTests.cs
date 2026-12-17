// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class DefenderExclusionResultTests
{
    [Fact]
    public void Result_factories_set_status_count_and_message()
    {
        Assert.Equal(DefenderExclusionStatus.NotApplicable, DefenderExclusionResult.NotApplicable().Status);
        Assert.Equal("absent", DefenderExclusionResult.Unavailable("absent").Message);
        Assert.Equal(DefenderExclusionStatus.AlreadyConfigured, DefenderExclusionResult.AlreadyConfigured().Status);
        Assert.Equal(3, DefenderExclusionResult.Added(3).AddedCount);
        Assert.Equal(DefenderExclusionStatus.AccessDenied, DefenderExclusionResult.AccessDenied().Status);
        var partial = DefenderExclusionResult.Partial("manque", 1);
        Assert.Equal(DefenderExclusionStatus.PartialFailure, partial.Status);
        Assert.Equal(1, partial.AddedCount);
        Assert.Equal("manque", partial.Message);
    }

    [Fact]
    public void Legacy_bare_names_include_optiscan_and_engines()
    {
        var names = WindowsDefenderExclusionService.LegacyBareProcessNames;
        Assert.Contains("optiSCAN.exe", names, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("clamscan.exe", names, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("yara64.exe", names, StringComparer.OrdinalIgnoreCase);
        Assert.Null(WindowsDefenderExclusionService.LastExclusionResult);
    }

    [Fact]
    public void TryDeleteNoFollow_removes_a_readonly_file_and_rejects_a_missing_one()
    {
        var path = Path.Combine(Path.GetTempPath(), "optiscan_nofollow_" + Guid.NewGuid().ToString("N") + ".bin");
        try
        {
            File.WriteAllText(path, "x");
            File.SetAttributes(path, FileAttributes.ReadOnly);
            Assert.True(OptiScanProgramData.TryDeleteNoFollow(path));
            Assert.False(File.Exists(path));
            Assert.False(OptiScanProgramData.TryDeleteNoFollow(path));
        }
        finally
        {
            if (File.Exists(path))
            {
                File.SetAttributes(path, FileAttributes.Normal);
                File.Delete(path);
            }
        }
    }
}
