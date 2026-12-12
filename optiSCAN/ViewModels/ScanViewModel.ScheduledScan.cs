// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.ViewModels
{
    /// <summary>
    /// Scan planifié : exécuter le mode demandé par une instance secondaire
    /// (tâche planifiée) ou le bouton « Exécuter maintenant ».
    /// Le scan s'exécute dans le fond de l'interface (comme --quiet, sans fenêtre) :
    /// si une analyse est déjà en cours ou si le mode jeu / plein écran est actif,
    /// la demande est ignorée (aucun second scan) et le journal de scan dit pourquoi.
    /// </summary>
    public partial class ScanViewModel
    {
        /// <summary>
        /// Exécute le scan planifié dans cette instance. Retourne true si un scan a été
        /// lancé, false si la demande a été ignorée (analyse déjà en cours ou mode jeu).
        /// </summary>
        public bool RequestScheduledScanNow(ScanType type)
        {
            switch (ScheduledScanPolicy.Decide(IsScanning, ScheduledScanPostponed))
            {
                case ScheduledScanDecision.Start:
                    _logger.WriteToLog($"[Planifié] Analyse {type} démarrée dans l'interface.");
                    AppLogger.Info("ScanViewModel", $"Scan planifié démarré (mode {type}, arrière-plan)");
                    _ = StartScanAsync(type, invocation: ScanInvocation.Scheduled);
                    return true;

                case ScheduledScanDecision.SkipBecauseScanRunning:
                    _logger.WriteToLog("[Planifié] Scan ignoré — une analyse est déjà en cours.");
                    AppLogger.Warn("ScanViewModel", "Scan planifié ignoré : une analyse est déjà en cours");
                    return false;

                case ScheduledScanDecision.PostponeForGameMode:
                    _logger.WriteToLog("[Planifié] Scan reporté — mode jeu / plein écran actif.");
                    AppLogger.Warn("ScanViewModel", "Scan planifié reporté : mode jeu / plein écran actif");
                    return false;

                default:
                    return false;
            }
        }

        private bool ScheduledScanPostponed
        {
            get
            {
                var prefs = _prefs.Current;
                return prefs.GameModeAutoEnabled && DistractionFreeMonitor.ShouldSuppressNotifications();
            }
        }
    }
}
