// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ScheduledScanPolicyTests
{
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
}
