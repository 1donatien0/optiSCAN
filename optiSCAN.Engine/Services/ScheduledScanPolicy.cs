// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;

namespace optiSCAN.Services;

/// <summary>Origine d'un scan : action de l'utilisateur ou exécution planifiée en arrière-plan.</summary>
public enum ScanInvocation
{
    /// <summary>Scan demandé par l'utilisateur : navigation, préférences et notification habituelles.</summary>
    Interactive,

    /// <summary>Scan planifié en arrière-plan : aucune navigation, préférence ni notification.</summary>
    Scheduled
}

/// <summary>Résultat de la décision de démarrer un scan planifié transféré à l'interface.</summary>
public enum ScheduledScanDecision
{
    Start,
    SkipBecauseScanRunning,
    PostponeForGameMode
}

/// <summary>
/// Décision du scan planifié transféré à une instance déjà en cours (fenêtre ouverte) :
/// l'interface ne démarre une analyse que si aucune n'est en cours et que le mode
/// jeu / plein écran n'est pas actif. Les scans d'arrière-plan ne modifient pas ce que
/// l'utilisateur regarde ni ses préférences.
/// </summary>
public static class ScheduledScanPolicy
{
    /// <summary>
    /// Décide si le scan planifié peut démarrer, doit être ignoré (analyse en cours)
    /// ou reporté (mode jeu / plein écran).
    /// </summary>
    public static ScheduledScanDecision Decide(bool scanInProgress, bool gameModeSuppressed)
    {
        if (scanInProgress)
            return ScheduledScanDecision.SkipBecauseScanRunning;
        if (gameModeSuppressed)
            return ScheduledScanDecision.PostponeForGameMode;
        return ScheduledScanDecision.Start;
    }

    /// <summary>Vrai si l'interface doit démarrer le scan planifié : aucune analyse en cours, mode jeu absent.</summary>
    public static bool CanStartScheduledScan(bool scanInProgress, bool gameModeSuppressed)
        => Decide(scanInProgress, gameModeSuppressed) == ScheduledScanDecision.Start;

    /// <summary>Mode de scan correspondant à une demande headless, ou null si ce mode n'est pas un scan.</summary>
    public static ScanType? ResolveHeadlessScanType(HeadlessScanArguments.Mode mode) => mode switch
    {
        HeadlessScanArguments.Mode.FullScan => ScanType.FullScan,
        HeadlessScanArguments.Mode.QuickScan => ScanType.QuickScan,
        _ => null
    };

    /// <summary>Mode transmis dans wParam du message IPC ; null si la valeur est inconnue.</summary>
    public static ScanType? ResolveRequestedScanType(int requested) => requested switch
    {
        (int)ScanType.FullScan => ScanType.FullScan,
        (int)ScanType.QuickScan => ScanType.QuickScan,
        _ => null
    };

    /// <summary>Un scan planifié ne doit pas changer le type favori, les cibles récentes ni le compteur.</summary>
    public static bool TracksUserPreferences(ScanInvocation invocation)
        => invocation == ScanInvocation.Interactive;

    /// <summary>Un scan planifié ne doit pas changer l'onglet affiché.</summary>
    public static bool NavigatesToAntivirus(ScanInvocation invocation)
        => invocation == ScanInvocation.Interactive;

    /// <summary>Un scan planifié reste silencieux (pas de notification de fin).</summary>
    public static bool ShowsCompletionNotification(ScanInvocation invocation, bool notificationsEnabled)
        => invocation == ScanInvocation.Interactive && notificationsEnabled;
}
