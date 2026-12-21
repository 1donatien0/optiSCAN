// SPDX-License-Identifier: GPL-3.0-or-later
namespace optiSCAN.Services;

/// <summary>
/// Services exposés au panneau Options (préférences de protection).
/// <see cref="ServiceContainer"/> l'implémente ; assigner via <c>Bind()</c> depuis <see cref="MainWindow"/>.
/// </summary>
public interface IOptionsServices : IViewServices
{
    void ApplySignatureAutoUpdate(bool enabled);

    void ApplyRealtimeProtection(bool enabled);

    void ApplyProcessMonitor(bool enabled);

    void ApplyTamperProtection(bool enabled);

    void ApplyPlatformProtectionService(bool enabled);

    void ApplyRemovableDriveScan(bool enabled);

    void ApplyAutoQuarantine(bool enabled);

    /// <summary>Message quand le service n'a pas appliqué le dernier réglage de protection.</summary>
    string? PolicyPushNotice { get; }

    DefenderCoexistenceStatus GetDefenderCoexistenceStatus();

    void RefreshDefenderExclusions();
}
