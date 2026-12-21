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

/// <summary>Ce qu'est devenue une demande de scan planifié adressée à l'interface.</summary>
public enum ScheduledScanOutcome
{
    /// <summary>Aucune interface n'a traité la demande.</summary>
    NotHandled,

    /// <summary>Le scan a démarré.</summary>
    Started,

    /// <summary>Une analyse en cours couvre déjà la demande (complète, ou du même type) : rien à faire.</summary>
    AlreadyCovered,

    /// <summary>Reportée : un nouvel essai aura lieu (analyse d'un autre type en cours, mode jeu).</summary>
    Deferred,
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

    /// <summary>Intervalle entre deux essais d'un scan planifié reporté.</summary>
    public static readonly TimeSpan RetryInterval = TimeSpan.FromMinutes(10);

    /// <summary>Au-delà, un scan planifié toujours reporté est abandonné jusqu'à la prochaine échéance.</summary>
    public static readonly TimeSpan MaxDeferral = TimeSpan.FromHours(6);

    /// <summary>
    /// Devenir d'une demande : démarrée, déjà couverte par l'analyse en cours, ou reportée.
    /// Une analyse en cours ne couvre la demande que si elle est complète ou du même type : une
    /// analyse rapide ou d'un dossier en cours ne remplace pas l'analyse complète planifiée.
    /// </summary>
    public static ScheduledScanOutcome Resolve(ScheduledScanDecision decision, ScanType? runningScan, ScanType requested) =>
        decision switch
        {
            ScheduledScanDecision.Start => ScheduledScanOutcome.Started,
            ScheduledScanDecision.SkipBecauseScanRunning when runningScan is ScanType running
                && (running == ScanType.FullScan || running == requested) => ScheduledScanOutcome.AlreadyCovered,
            _ => ScheduledScanOutcome.Deferred,
        };

    /// <summary>Deux demandes reportées se fondent en une seule ; une analyse complète l'emporte.</summary>
    public static ScanType MergePending(ScanType? pending, ScanType requested) =>
        pending == ScanType.FullScan || requested == ScanType.FullScan ? ScanType.FullScan : requested;

    /// <summary>Vrai si la demande reportée depuis <paramref name="pendingSinceUtc"/> doit être abandonnée.</summary>
    public static bool HasExpired(DateTime pendingSinceUtc, DateTime nowUtc) => nowUtc - pendingSinceUtc >= MaxDeferral;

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

    /// <summary>
    /// Mode transmis dans wParam du message IPC ; null si la valeur est inconnue. Le message est
    /// diffusé à toute la session : la valeur vient d'un processus quelconque et n'est jamais
    /// convertie sans contrôle (un wParam 64 bits hors plage ne lève pas d'exception).
    /// </summary>
    public static ScanType? ResolveRequestedScanType(long requested) => requested switch
    {
        (long)ScanType.FullScan => ScanType.FullScan,
        (long)ScanType.QuickScan => ScanType.QuickScan,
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
