// SPDX-License-Identifier: GPL-3.0-or-later
using System.Windows.Threading;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.ViewModels
{
    /// <summary>
    /// Scan planifié exécuté par l'interface ouverte : demande transmise par une instance secondaire
    /// (tâche planifiée) ou par le bouton « Exécuter maintenant ». Le scan tourne en arrière-plan,
    /// sans changer d'onglet ni de préférences.
    /// Une demande qui ne peut pas démarrer n'est pas perdue : si une analyse qui ne la couvre pas
    /// est en cours, ou si le mode jeu / plein écran est actif, elle est gardée et réessayée toutes
    /// les <see cref="ScheduledScanPolicy.RetryInterval"/>, pendant au plus
    /// <see cref="ScheduledScanPolicy.MaxDeferral"/>. Une analyse complète en cours la couvre.
    /// </summary>
    public partial class ScanViewModel
    {
        private DispatcherTimer? _scheduledRetryTimer;
        private ScanType? _pendingScheduledType;
        private DateTime _pendingScheduledSinceUtc;

        /// <summary>Type de l'analyse en cours (null au repos), pour savoir si elle couvre une demande planifiée.</summary>
        private ScanType? _activeScanType;

        /// <summary>Vrai si une demande de scan planifié attend un nouvel essai.</summary>
        internal bool HasPendingScheduledScan => _pendingScheduledType.HasValue;

        /// <summary>Traite une demande de scan planifié et rend ce qu'elle est devenue.</summary>
        public ScheduledScanOutcome RequestScheduledScanNow(ScanType type)
        {
            var decision = ScheduledScanPolicy.Decide(IsScanning, ScheduledScanPostponed);
            var outcome = ScheduledScanPolicy.Resolve(decision, IsScanning ? _activeScanType : null, type);
            switch (outcome)
            {
                case ScheduledScanOutcome.Started:
                    ClearPendingScheduledScan();
                    StartScheduledScan(type);
                    break;

                case ScheduledScanOutcome.AlreadyCovered:
                    _logger.WriteToLog($"[Planifié] Analyse {type} non relancée : l'analyse {_activeScanType} en cours la couvre.");
                    AppLogger.Info("ScanViewModel", $"Scan planifié couvert par l'analyse {_activeScanType} en cours");
                    break;

                case ScheduledScanOutcome.Deferred:
                    DeferScheduledScan(type, decision);
                    break;
            }
            return outcome;
        }

        private void StartScheduledScan(ScanType type)
        {
            _logger.WriteToLog($"[Planifié] Analyse {type} démarrée dans l'interface.");
            AppLogger.Info("ScanViewModel", $"Scan planifié démarré (mode {type}, arrière-plan)");
            _ = StartScanAsync(type, invocation: ScanInvocation.Scheduled);
        }

        private void DeferScheduledScan(ScanType type, ScheduledScanDecision reason)
        {
            if (_pendingScheduledType is null)
                _pendingScheduledSinceUtc = DateTime.UtcNow;
            _pendingScheduledType = ScheduledScanPolicy.MergePending(_pendingScheduledType, type);

            var why = reason == ScheduledScanDecision.PostponeForGameMode
                ? "mode jeu / plein écran actif"
                : $"analyse {_activeScanType} en cours";
            var minutes = (int)ScheduledScanPolicy.RetryInterval.TotalMinutes;
            _logger.WriteToLog($"[Planifié] Analyse {_pendingScheduledType} reportée ({why}) — nouvel essai dans {minutes} min.");
            AppLogger.Info("ScanViewModel", $"Scan planifié reporté ({why})");

            var timer = _scheduledRetryTimer ??= CreateScheduledRetryTimer();
            timer.Stop();
            timer.Start();
        }

        private DispatcherTimer CreateScheduledRetryTimer()
        {
            var timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = ScheduledScanPolicy.RetryInterval };
            timer.Tick += SurEssaiScanPlanifie;
            return timer;
        }

        private void SurEssaiScanPlanifie(object? sender, EventArgs e)
        {
            _scheduledRetryTimer?.Stop();
            if (_disposed || _pendingScheduledType is not ScanType pending)
                return;

            if (ScheduledScanPolicy.HasExpired(_pendingScheduledSinceUtc, DateTime.UtcNow))
            {
                var hours = (int)ScheduledScanPolicy.MaxDeferral.TotalHours;
                _logger.WriteToLog($"[Planifié] Analyse {pending} abandonnée : toujours impossible après {hours} h. Prochain essai à la prochaine échéance.");
                AppLogger.Warn("ScanViewModel", "Scan planifié abandonné après le délai de report");
                ClearPendingScheduledScan();
                return;
            }

            var decision = ScheduledScanPolicy.Decide(IsScanning, ScheduledScanPostponed);
            switch (ScheduledScanPolicy.Resolve(decision, IsScanning ? _activeScanType : null, pending))
            {
                case ScheduledScanOutcome.Started:
                    ClearPendingScheduledScan();
                    StartScheduledScan(pending);
                    break;

                case ScheduledScanOutcome.AlreadyCovered:
                    _logger.WriteToLog($"[Planifié] Analyse {pending} reportée couverte par l'analyse {_activeScanType} en cours.");
                    ClearPendingScheduledScan();
                    break;

                default:
                    _scheduledRetryTimer?.Start();
                    break;
            }
        }

        private void ClearPendingScheduledScan()
        {
            _pendingScheduledType = null;
            _scheduledRetryTimer?.Stop();
        }

        private void StopScheduledRetry()
        {
            if (_scheduledRetryTimer is null)
                return;
            _scheduledRetryTimer.Stop();
            _scheduledRetryTimer.Tick -= SurEssaiScanPlanifie;
            _scheduledRetryTimer = null;
            _pendingScheduledType = null;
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
