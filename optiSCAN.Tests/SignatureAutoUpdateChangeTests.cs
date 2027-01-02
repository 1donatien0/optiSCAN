// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Minuteries de mise à jour des signatures après l'envoi de la politique au service, selon sa
/// réponse. La règle de retour arrière est la vraie ; le service et les minuteries sont simulés.
/// </summary>
public sealed class SignatureAutoUpdateChangeTests
{
    private readonly UserPreferences _prefs = new();
    private readonly FakeTarget _clam = new();
    private readonly FakeTarget _yara = new();
    private int _saves;

    private bool Change(bool enabled, string reply)
    {
        var result = Enum.Parse<HostPolicyPushResult>(reply);
        return SignatureUpdatePolicy.ChangeAutoUpdate(
            _clam, _yara, enabled, new FixedPreferences(_prefs),
            () => _saves++,
            rollback => HostPolicyStore.CommitLocalChange(result, rollback));
    }

    [Theory]
    [InlineData("NotApplicable", true)]
    [InlineData("Applied", true)]
    [InlineData("ElevationRefused", false)]
    [InlineData("Refused", false)]
    [InlineData("Unreachable", false)]
    public void Startup_runs_the_timers_whatever_the_service_answers(string reply, bool kept)
    {
        // Au démarrage, la valeur envoyée est celle déjà enregistrée.
        _prefs.SignatureAutoUpdateEnabled = true;

        Assert.Equal(kept, Change(enabled: true, reply));

        Assert.True(_prefs.SignatureAutoUpdateEnabled);
        Assert.Equal(TimeSpan.FromHours(4), _clam.Interval);
        Assert.Equal(TimeSpan.FromHours(24), _yara.Interval);
    }

    [Theory]
    [InlineData("Refused")]
    [InlineData("Unreachable")]
    public void Startup_keeps_disabled_updates_disabled(string reply)
    {
        _prefs.SignatureAutoUpdateEnabled = false;

        Assert.False(Change(enabled: false, reply));

        Assert.False(_prefs.SignatureAutoUpdateEnabled);
        Assert.Null(_clam.Interval);
        Assert.Null(_yara.Interval);
    }

    [Fact]
    public void Frequent_updates_take_effect_even_if_the_service_refuses()
    {
        _prefs.SignatureAutoUpdateEnabled = true;
        Change(enabled: true, "Applied");
        _prefs.AggressiveSignatureUpdates = true;

        Assert.False(Change(enabled: true, "Refused"));

        Assert.Equal(TimeSpan.FromHours(2), _clam.Interval);
        Assert.Equal(TimeSpan.FromHours(12), _yara.Interval);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Refused_change_restores_the_setting_and_its_timers(bool previous)
    {
        _prefs.SignatureAutoUpdateEnabled = previous;
        Change(previous, "Applied");
        _saves = 0;

        Assert.False(Change(!previous, "ElevationRefused"));

        Assert.Equal(previous, _prefs.SignatureAutoUpdateEnabled);
        Assert.Equal(previous, _clam.Interval != null);
        Assert.Equal(previous, _yara.Interval != null);
        Assert.Equal(2, _saves); // nouvelle valeur, puis retour à l'ancienne
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Accepted_change_is_saved_and_applied(bool enabled)
    {
        _prefs.SignatureAutoUpdateEnabled = !enabled;

        Assert.True(Change(enabled, "Applied"));

        Assert.Equal(enabled, _prefs.SignatureAutoUpdateEnabled);
        Assert.Equal(enabled, _clam.Interval != null);
        Assert.Equal(enabled, _yara.Interval != null);
        Assert.Equal(1, _saves);
    }

    private sealed class FixedPreferences(UserPreferences current) : IUserPreferencesAccessor
    {
        public UserPreferences Current { get; } = current;
    }

    private sealed class FakeTarget : ISignatureAutoUpdateTarget
    {
        public TimeSpan? Interval { get; private set; }
        public void EnableAutoUpdate(TimeSpan? interval = null) => Interval = interval;
        public void DisableAutoUpdate() => Interval = null;
    }
}
