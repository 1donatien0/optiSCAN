// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ScheduledScanPolicyTests
{
    [Theory]
    [InlineData(false, false, ScheduledScanDecision.Start)]
    [InlineData(false, true, ScheduledScanDecision.PostponeForGameMode)]
    [InlineData(true, false, ScheduledScanDecision.SkipBecauseScanRunning)]
    [InlineData(true, true, ScheduledScanDecision.SkipBecauseScanRunning)]
    public void Decide_returns_the_blocking_reason(
        bool scanInProgress, bool gameModeSuppressed, ScheduledScanDecision expected)
    {
        Assert.Equal(expected, ScheduledScanPolicy.Decide(scanInProgress, gameModeSuppressed));
    }

    [Theory]
    [InlineData(false, false, true)]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, false)]
    public void CanStartScheduledScan_requires_no_scan_in_progress_and_no_game_mode(
        bool scanInProgress, bool gameModeSuppressed, bool expected)
    {
        Assert.Equal(expected, ScheduledScanPolicy.CanStartScheduledScan(scanInProgress, gameModeSuppressed));
    }

    [Theory]
    [InlineData(HeadlessScanArguments.Mode.FullScan, ScanType.FullScan)]
    [InlineData(HeadlessScanArguments.Mode.QuickScan, ScanType.QuickScan)]
    public void ResolveHeadlessScanType_keeps_the_requested_mode(
        HeadlessScanArguments.Mode mode, ScanType expected)
    {
        Assert.Equal(expected, ScheduledScanPolicy.ResolveHeadlessScanType(mode));
    }

    [Theory]
    [InlineData(HeadlessScanArguments.Mode.None)]
    [InlineData(HeadlessScanArguments.Mode.Guard)]
    [InlineData(HeadlessScanArguments.Mode.ServiceQuarantine)]
    public void ResolveHeadlessScanType_returns_null_for_non_scan_modes(HeadlessScanArguments.Mode mode)
    {
        Assert.Null(ScheduledScanPolicy.ResolveHeadlessScanType(mode));
    }

    [Theory]
    [InlineData((int)ScanType.FullScan, ScanType.FullScan)]
    [InlineData((int)ScanType.QuickScan, ScanType.QuickScan)]
    public void ResolveRequestedScanType_decodes_the_ipc_mode(int requested, ScanType expected)
    {
        Assert.Equal(expected, ScheduledScanPolicy.ResolveRequestedScanType(requested));
    }

    [Theory]
    [InlineData((int)ScanType.File)]
    [InlineData((int)ScanType.Folder)]
    [InlineData(999)]
    public void ResolveRequestedScanType_rejects_unsupported_modes(int requested)
    {
        Assert.Null(ScheduledScanPolicy.ResolveRequestedScanType(requested));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Scheduled_scan_is_silent_and_does_not_touch_user_state(bool notificationsEnabled)
    {
        Assert.False(ScheduledScanPolicy.TracksUserPreferences(ScanInvocation.Scheduled));
        Assert.False(ScheduledScanPolicy.NavigatesToAntivirus(ScanInvocation.Scheduled));
        Assert.False(ScheduledScanPolicy.ShowsCompletionNotification(ScanInvocation.Scheduled, notificationsEnabled));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Interactive_scan_tracks_preferences_and_navigates(bool notificationsEnabled)
    {
        Assert.True(ScheduledScanPolicy.TracksUserPreferences(ScanInvocation.Interactive));
        Assert.True(ScheduledScanPolicy.NavigatesToAntivirus(ScanInvocation.Interactive));
        Assert.Equal(notificationsEnabled,
            ScheduledScanPolicy.ShowsCompletionNotification(ScanInvocation.Interactive, notificationsEnabled));
    }
}
