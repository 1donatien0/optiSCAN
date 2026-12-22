// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Platform;

namespace optiSCAN.Services;

/// <summary>Choix du lancement de freshclam selon le jeton, sans demarrer le processus.</summary>
internal enum FreshclamLaunchKind
{
    Direct,
    Confined,
    Refused,
}

internal static class FreshclamLaunch
{
    /// <summary>
    /// SYSTEM confine freshclam. Un administrateur eleve refuse le lancement.
    /// Un compte standard garde le processus ordinaire.
    /// </summary>
    internal static FreshclamLaunchKind Choose(ProcessTrust trust) => trust switch
    {
        ProcessTrust.System => FreshclamLaunchKind.Confined,
        ProcessTrust.ElevatedAdministrator => FreshclamLaunchKind.Refused,
        _ => FreshclamLaunchKind.Direct,
    };
}
