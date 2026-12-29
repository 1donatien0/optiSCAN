// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Composition de l'hôte SYSTEM. Seuls la construction et l'arrêt sont exercés : appliquer la
/// politique démarrerait le temps réel, le moniteur de processus et clamd sur le poste de test,
/// et modifierait les préférences statiques partagées par les autres tests.
/// </summary>
public sealed class ProtectionHostContainerTests
{
    [Fact]
    public void Container_wires_every_engine_service_without_a_user_interface()
    {
        using var container = new ProtectionHostContainer();

        Assert.NotNull(container.FreshclamUpdater);
        Assert.NotNull(container.RulesUpdater);
        Assert.NotNull(container.Yara);
        Assert.NotNull(container.Quarantine);
        Assert.NotNull(container.Logger);
        Assert.NotNull(container.CloudThreatIntel);
        Assert.NotNull(container.Orchestrator);
        Assert.NotNull(container.RealTimeProtection);
        Assert.NotNull(container.ProcessStartMonitor);
        Assert.NotNull(container.RemovableDriveScan);
        Assert.NotNull(container.UserPreferencesAccessor);
        Assert.NotNull(container.ExclusionSettingsAccessor);
    }

    [Fact]
    public void Shutdown_is_idempotent_and_Dispose_delegates_to_it()
    {
        var container = new ProtectionHostContainer();

        container.Shutdown();
        container.Shutdown();
        container.Dispose();

        Assert.False(container.RealTimeProtection.IsEnabled);
    }
}
