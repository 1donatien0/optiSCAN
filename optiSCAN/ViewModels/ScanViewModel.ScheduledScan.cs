// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.ViewModels
{
    /// <summary>
    /// Scan planifié : exécuter le scan complet demandé par une instance secondaire
    /// (tâche planifiée) ou le bouton « Exécuter maintenant ».
    /// Le scan s'exécute dans le fond de l'interface (comme --quiet, sans fenêtre) :
    /// si une analyse est déjà en cours ou si le mode jeu / plein écran est actif,
    /// la demande est ignorée (aucun second scan).
    /// </summary>
    public partial class ScanViewModel
    {
        /// <summary>
        /// Exécute le scan planifié dans cette instance. Retourne true si un scan a été
        /// lancé, false si la demande a été ignorée (analyse déjà en cours ou mode jeu).
        /// </summary>
        public bool RequestScheduledScanNow()
        {
            if (!ScheduledScanPolicy.CanStartScheduledScan(IsScanning, ScheduledScanPostponed))
            {
                AppLogger.Warn("ScanViewModel", "Scan planifié ignoré : une analyse est déjà en cours ou mode jeu / plein écran actif");
                return false;
            }
            AppLogger.Info("ScanViewModel", "Scan planifié démarré (mode --quiet)");
            _ = StartScanAsync(ScanType.FullScan, quiet: true);
            return true;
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
