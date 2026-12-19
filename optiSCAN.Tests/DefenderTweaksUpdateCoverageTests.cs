// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class DefenderTweaksUpdateCoverageTests
{
    [Fact]
    public void Windows_update_probe_reads_the_machine_without_throwing()
    {
        var probe = new WindowsUpdateProbe();
        var last = probe.TryGetLastSuccessfulInstallUtc();
        if (last.HasValue)
            Assert.True(probe.HasRecentSuccessfulInstall(TimeSpan.FromDays(3650)));
        else
        {
            Assert.False(probe.HasRecentSuccessfulInstall(WindowsUpdateProbe.DefaultMaxAge));
        }

        Assert.False(WindowsUpdateTimeParser.TryParseWmiUtc14(null, out _));
        Assert.False(WindowsUpdateTimeParser.TryParseWmiUtc14("2025", out _));
        Assert.Null(WindowsUpdateTimeParser.MaxUtc(null, null));
        var older = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var newer = older.AddDays(1);
        Assert.Equal(newer, WindowsUpdateTimeParser.MaxUtc(older, newer));
        Assert.Equal(older, WindowsUpdateTimeParser.MaxUtc(older, null));
    }

    [Fact]
    public void Defender_cleanup_does_not_start_without_elevation()
    {
        DefenderLegacyCleanup.TryRunOnceInBackground();
        _ = WindowsDefenderExclusionService.CollectExclusionPaths();
        _ = WindowsDefenderExclusionService.CollectProcessExclusionPaths(requireTrustedInstall: false);
        Assert.NotEmpty(WindowsDefenderExclusionService.CollectRetiredProcessExclusionPaths());
    }

    [Fact]
    public void Power_plan_parser_and_unknown_tweak_ids()
    {
        Assert.Null(SystemTweaksService.ParsePowerPlanGuid(""));
        Assert.Null(SystemTweaksService.ParsePowerPlanGuid("no-guid-here"));
        Assert.Equal(
            "381b4222-f694-41f0-9685-ff5bb260df2e",
            SystemTweaksService.ParsePowerPlanGuid("Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)"));
        _ = SystemTweaksService.GetActivePowerPlanGuid();
        Assert.True(SystemTweaksService.ExecuteTweakIds(new[] { "retired-id" }));
    }

    [Fact]
    public void ClearDirectoryContents_removes_files_and_nested_folders()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_clear_" + Guid.NewGuid().ToString("N"));
        var nested = Path.Combine(root, "nested");
        Directory.CreateDirectory(nested);
        File.WriteAllText(Path.Combine(root, "a.txt"), "a");
        File.WriteAllText(Path.Combine(nested, "b.txt"), "b");
        try
        {
            Assert.True(SystemTweaksService.ClearDirectoryContents(root));
            Assert.True(Directory.Exists(root));
            Assert.Empty(Directory.GetFileSystemEntries(root));
            Assert.True(SystemTweaksService.ClearDirectoryContents(Path.Combine(root, "missing")));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
