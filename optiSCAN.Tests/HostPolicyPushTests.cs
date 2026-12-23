// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class HostPolicyPushTests : IDisposable
{
    public HostPolicyPushTests()
    {
        HostPolicyStore.RemoteActiveOverride = true;
    }

    public void Dispose()
    {
        HostPolicyStore.SendOverride = null;
        HostPolicyStore.ElevateOverride = null;
        HostPolicyStore.RemoteActiveOverride = null;
    }

    [Fact]
    public void Elevation_refused_leaves_the_previous_realtime_setting()
    {
        var prefs = Prefs();
        var exclusions = new ExclusionSettings { RealTimeEnabled = true };
        HostPolicyStore.SendOverride = _ => ProtectionPipeResponse.Error("Non autorisé");
        HostPolicyStore.ElevateOverride = _ => HostPolicyPushResult.ElevationRefused;

        exclusions.RealTimeEnabled = false;
        var result = HostPolicyStore.PushToService(prefs, new MemoryExclusions(exclusions));
        Assert.Equal(HostPolicyPushResult.ElevationRefused, result);
        Assert.False(HostPolicyStore.CommitLocalChange(result, () => exclusions.RealTimeEnabled = true));
        Assert.True(exclusions.RealTimeEnabled);
    }

    [Fact]
    public void Strengthening_after_a_refusal_does_not_carry_the_refused_value()
    {
        var prefs = Prefs();
        var exclusions = new ExclusionSettings { RealTimeEnabled = true };
        ProtectionPipeRequest? sent = null;
        HostPolicyStore.SendOverride = request =>
        {
            sent = request;
            return request.RealTimeEnabled == false
                ? ProtectionPipeResponse.Error("Non autorisé")
                : ProtectionPipeResponse.SuccessClean();
        };
        HostPolicyStore.ElevateOverride = _ => HostPolicyPushResult.ElevationRefused;

        exclusions.RealTimeEnabled = false;
        var refused = HostPolicyStore.PushToService(prefs, new MemoryExclusions(exclusions));
        HostPolicyStore.CommitLocalChange(refused, () => exclusions.RealTimeEnabled = true);

        prefs.Current.SignatureAutoUpdateEnabled = true;
        var kept = HostPolicyStore.PushToService(prefs, new MemoryExclusions(exclusions));
        Assert.Equal(HostPolicyPushResult.Applied, kept);
        Assert.NotNull(sent);
        Assert.True(sent!.RealTimeEnabled);
        Assert.True(sent.SignatureAutoUpdateEnabled);
    }

    [Fact]
    public void Applied_push_keeps_the_new_value()
    {
        var prefs = Prefs();
        var exclusions = new ExclusionSettings { RealTimeEnabled = true };
        HostPolicyStore.SendOverride = _ => ProtectionPipeResponse.SuccessClean();

        exclusions.RealTimeEnabled = false;
        var result = HostPolicyStore.PushToService(prefs, new MemoryExclusions(exclusions));
        Assert.Equal(HostPolicyPushResult.Applied, result);
        Assert.True(HostPolicyStore.CommitLocalChange(result, () => exclusions.RealTimeEnabled = true));
        Assert.False(exclusions.RealTimeEnabled);
    }

    [Fact]
    public void Failed_elevated_push_does_not_keep_the_new_value()
    {
        var prefs = Prefs();
        var exclusions = new ExclusionSettings { RealTimeEnabled = true };
        HostPolicyStore.SendOverride = _ => ProtectionPipeResponse.Error("Non autorisé");
        HostPolicyStore.ElevateOverride = _ => HostPolicyPushResult.Refused;

        exclusions.RealTimeEnabled = false;
        var result = HostPolicyStore.PushToService(prefs, new MemoryExclusions(exclusions));
        Assert.Equal(HostPolicyPushResult.Refused, result);
        Assert.False(HostPolicyStore.CommitLocalChange(result, () => exclusions.RealTimeEnabled = true));
        Assert.True(exclusions.RealTimeEnabled);
    }

    private static MemoryPrefs Prefs() => new(new UserPreferences
    {
        UsePlatformProtectionService = true,
        SignatureAutoUpdateEnabled = false,
        ProcessMonitorEnabled = false,
        RemovableDriveScanEnabled = false,
    });

    private sealed class MemoryPrefs(UserPreferences current) : IUserPreferencesAccessor
    {
        public UserPreferences Current { get; } = current;
    }

    private sealed class MemoryExclusions(ExclusionSettings current) : IExclusionSettingsAccessor
    {
        public ExclusionSettings Current { get; } = current;
    }
}
