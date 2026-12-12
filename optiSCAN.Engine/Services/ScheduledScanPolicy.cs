// SPDX-License-Identifier: GPL-3.0-or-later
namespace optiSCAN.Services;

/// <summary>
/// Décision du scan planifié transféré à une instance déjà en cours (fenêtre ouverte) :
/// l'interface ne démarre une analyse que si aucune n'est en cours et que le mode
/// jeu / plein écran n'est pas actif.
/// </summary>
public static class ScheduledScanPolicy
{
    /// <summary>Vrai si l'interface doit démarner le scan planifié : aucune analyse en cours, mode jeu absent.</summary>
    public static bool CanStartScheduledScan(bool scanInProgress, bool gameModeSuppressed)
        => !scanInProgress && !gameModeSuppressed;
}
