// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>Issue 64 : le watchdog à droits limités doit voir un mutex élevé comme déjà ouvert.</summary>
public sealed class WatchdogMutexTests
{
    [Fact]
    public void Access_denied_on_elevated_mutex_is_treated_as_running()
    {
        var running = AppInstanceGate.IsInstanceRunning(() => throw new UnauthorizedAccessException());

        Assert.True(running);
    }

    [Fact]
    public void Missing_mutex_is_treated_as_not_running()
    {
        var running = AppInstanceGate.IsInstanceRunning(() => null);

        Assert.False(running);
    }

    [Fact]
    public void Existing_mutex_is_treated_as_running_and_disposed()
    {
        var disposed = false;

        var running = AppInstanceGate.IsInstanceRunning(() => new TrackedMutex(() => disposed = true));

        Assert.True(running);
        Assert.True(disposed);
    }

    [Fact]
    public void Unexpected_exception_propagates_to_the_watchdog_branch()
    {
        Assert.Throws<InvalidOperationException>(() =>
            AppInstanceGate.IsInstanceRunning(() => throw new InvalidOperationException()));
    }

    private sealed class TrackedMutex(Action onDispose) : IDisposable
    {
        public void Dispose() => onDispose();
    }
}
