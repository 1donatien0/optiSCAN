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
    [InlineData((long)ScanType.FullScan, ScanType.FullScan)]
    [InlineData((long)ScanType.QuickScan, ScanType.QuickScan)]
    public void ResolveRequestedScanType_decodes_the_ipc_mode(long requested, ScanType expected)
    {
        Assert.Equal(expected, ScheduledScanPolicy.ResolveRequestedScanType(requested));
    }

    [Theory]
    [InlineData((long)ScanType.File)]
    [InlineData((long)ScanType.Folder)]
    [InlineData(999)]
    [InlineData(-1)]
    [InlineData(0x1_0000_0001L)]   // wParam 64 bits dont les 32 bits bas valent FullScan
    [InlineData(long.MaxValue)]
    public void ResolveRequestedScanType_rejects_unsupported_modes(long requested)
    {
        Assert.Null(ScheduledScanPolicy.ResolveRequestedScanType(requested));
    }

    [Theory]
    [InlineData(ScheduledScanDecision.Start, null, ScanType.FullScan, ScheduledScanOutcome.Started)]
    [InlineData(ScheduledScanDecision.SkipBecauseScanRunning, ScanType.FullScan, ScanType.FullScan, ScheduledScanOutcome.AlreadyCovered)]
    [InlineData(ScheduledScanDecision.SkipBecauseScanRunning, ScanType.FullScan, ScanType.QuickScan, ScheduledScanOutcome.AlreadyCovered)]
    [InlineData(ScheduledScanDecision.SkipBecauseScanRunning, ScanType.QuickScan, ScanType.QuickScan, ScheduledScanOutcome.AlreadyCovered)]
    [InlineData(ScheduledScanDecision.SkipBecauseScanRunning, ScanType.QuickScan, ScanType.FullScan, ScheduledScanOutcome.Deferred)]
    [InlineData(ScheduledScanDecision.SkipBecauseScanRunning, ScanType.Folder, ScanType.FullScan, ScheduledScanOutcome.Deferred)]
    [InlineData(ScheduledScanDecision.PostponeForGameMode, null, ScanType.FullScan, ScheduledScanOutcome.Deferred)]
    public void Resolve_defers_unless_the_running_scan_covers_the_request(
        ScheduledScanDecision decision, ScanType? running, ScanType requested, ScheduledScanOutcome expected) =>
        Assert.Equal(expected, ScheduledScanPolicy.Resolve(decision, running, requested));

    [Theory]
    [InlineData(null, ScanType.QuickScan, ScanType.QuickScan)]
    [InlineData(ScanType.QuickScan, ScanType.FullScan, ScanType.FullScan)]
    [InlineData(ScanType.FullScan, ScanType.QuickScan, ScanType.FullScan)]
    public void Pending_requests_merge_with_full_scan_winning(ScanType? pending, ScanType requested, ScanType expected) =>
        Assert.Equal(expected, ScheduledScanPolicy.MergePending(pending, requested));

    [Fact]
    public void Deferred_request_expires_after_the_maximum_delay()
    {
        var since = new DateTime(2026, 12, 19, 2, 0, 0, DateTimeKind.Utc);
        Assert.False(ScheduledScanPolicy.HasExpired(since, since + ScheduledScanPolicy.MaxDeferral - TimeSpan.FromMinutes(1)));
        Assert.True(ScheduledScanPolicy.HasExpired(since, since + ScheduledScanPolicy.MaxDeferral));
        Assert.True(ScheduledScanPolicy.RetryInterval < ScheduledScanPolicy.MaxDeferral);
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
