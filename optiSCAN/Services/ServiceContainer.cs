// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.Versioning;
using Microsoft.Extensions.DependencyInjection;
using optiSCAN.Localization;

namespace optiSCAN.Services
{
    /// <summary>
    /// Regroupe les services à longue durée de vie (singleton <see cref="Default"/>).
    /// Construction via <see cref="Microsoft.Extensions.DependencyInjection"/> (v3).
    /// Points d'entrée légitimes pour <see cref="Default"/> : <see cref="App"/> (bootstrap),
    /// <see cref="ProtectionServiceHost"/>, et <see cref="ViewModels.ScanViewModel"/> sans paramètre (designer).
    /// Les vues reçoivent <see cref="IViewServices"/> / <see cref="IOptionsServices"/> via <c>Bind()</c>.
    /// Le bus UI est implémenté par <see cref="UiEventBus"/> (singleton DI partagé).
    /// </summary>
    [SupportedOSPlatform("windows")]
    public sealed class ServiceContainer : IViewServices, IHistoryServices, IOptionsServices, IProtectionServiceHostDependencies
    {
        private static readonly Lazy<ServiceContainer> _default =
            new(() => new ServiceContainer(), LazyThreadSafetyMode.ExecutionAndPublication);

        public static ServiceContainer Default => _default.Value;

        /// <summary>Vrai si <see cref="Default"/> a déjà été construit (sans le construire).</summary>
        public static bool IsCreated => _default.IsValueCreated;

        /// <summary>Bus UI (événements inter-panneaux) — même instance que <see cref="Default"/>.</summary>
        public static IUiEventBus UiEvents => Default._uiEventBus;

        /// <summary>Façade vues (bus + services) — même instance que <see cref="Default"/>.</summary>
        public static IViewServices Views => Default;

        private readonly IServiceProvider _services;
        private readonly UiEventBus _uiEventBus;
        private readonly IUserPreferencesAccessor _userPreferences;
        private readonly IExclusionSettingsAccessor _exclusionSettings;
        private bool _shutdownDone;

        // ── Services singleton ───────────────────────────────────────────────────
        public ClamAvEngine ClamAv { get; }

        /// <summary>Moteur Clam effectif (clamd avec repli clamscan).</summary>
        internal CompositeClamAvBackend ClamAvBackend { get; }

        /// <summary><c>clamd</c> ou <c>clamscan</c> selon le dernier scan.</summary>
        public string ClamActiveEngine => ClamAvBackend.ActiveEngine;
        public YaraEngine Yara { get; }
        public ScanOrchestrator Orchestrator { get; }

        public FreshclamUpdater FreshclamUpdater { get; }
        public YaraForgeUpdater RulesUpdater { get; }
        public QuarantineManager Quarantine { get; }
        public ScanLogManager Logger { get; }
        public ActivityLogService ActivityLog { get; }
        public NotificationService Notifications { get; }
        /// <summary>Protection temps réel (désactivable via Options / exclusions).</summary>
        public RealTimeProtection RealTimeProtection { get; }

        /// <summary>Surveillance WMI des lancements de processus.</summary>
        public ProcessStartMonitor ProcessStartMonitor { get; }

        /// <summary>Watchdog planifié contre l'arrêt non autorisé de la protection.</summary>
        public ProtectionWatchdogService ProtectionWatchdog { get; }

        /// <summary>Scan automatique des lecteurs amovibles à l'insertion.</summary>
        public RemovableDriveScanService RemovableDriveScan { get; }

        /// <summary>Tâche planifiée Windows (schtasks) — instance partagée pour Options et diagnostics.</summary>
        public ScheduledScanService ScheduledScan { get; }

        // Adapters interfaces — à utiliser pour les futurs tests ou substitutions
        public IScanEngine ScanEngine { get; }

        /// <summary>Actions UI antivirus (quarantaine, suppression, stop updates).</summary>
        public AntivirusActions Actions { get; }

        public ThreatReputationService ThreatReputation { get; }

        public CloudThreatIntelService CloudThreatIntel { get; }

        public ISecurityPostureService SecurityPosture { get; }

        /// <summary>Versions signatures ClamAV/YARA avec cache TTL (accueil, onglet Signatures).</summary>
        public SignatureStatusService SignatureStatus { get; }

        // Navigation entre panneaux. Initialisé par MainWindow.OnLoaded une fois
        // que tous les UserControls sont créés (RegisterPanel a besoin de leur
        // référence). Les vues peuvent alors appeler Navigation.NavigateTo("...")
        // sans connaître MainWindow.
        public INavigationService? Navigation { get; set; }

        /// <summary>Résout une menace connue par chemin (liste live du ViewModel, enregistrée par MainWindow).</summary>
        public Func<string, Models.ThreatInfo?>? ThreatLookup { get; set; }

        public Models.ThreatInfo? FindKnownThreat(string filePath) =>
            string.IsNullOrEmpty(filePath) ? null : ThreatLookup?.Invoke(filePath);

        public IUserPreferencesAccessor UserPreferencesAccessor => _userPreferences;

        public IExclusionSettingsAccessor ExclusionSettingsAccessor => _exclusionSettings;

        /// <summary>
        /// Émis par une vue qui veut déclencher une mise à jour manuelle des
        /// signatures (ex. carte « Mise à jour » de l’accueil). Écouté par MainWindow.
        /// Évite que les vues appellent directement BtnManualUpdateSignatures_Click.
        /// </summary>
        public event EventHandler? RequestSignatureUpdate
        {
            add => _uiEventBus.RequestSignatureUpdate += value;
            remove => _uiEventBus.RequestSignatureUpdate -= value;
        }

        public void TriggerSignatureUpdate() => _uiEventBus.TriggerSignatureUpdate();

        /// <summary>Active ou arrête la protection temps réel et persiste dans <see cref="ExclusionSettings"/>.</summary>
        public void ApplyRealtimeProtection(bool enabled)
        {
            var previous = _exclusionSettings.Current.RealTimeEnabled;
            _exclusionSettings.Current.RealTimeEnabled = enabled;
            NoteProtectionSave(_exclusionSettings.Current.Save(), "temps réel");
            if (!KeepPolicyOrRollback(() =>
                {
                    _exclusionSettings.Current.RealTimeEnabled = previous;
                    NoteProtectionSave(_exclusionSettings.Current.Save(), "temps réel");
                }))
                return;

            if (_userPreferences.Current.UsePlatformProtectionService
                && PlatformProtectionBootstrap.IsRemoteProtectionActive())
            {
                if (enabled)
                {
                    PlatformProtectionBootstrap.EnsurePlatformProtectionRunning();
                    if (_userPreferences.Current.TamperProtectionEnabled)
                        ProtectionWatchdog.EnsureWatchdogTask();
                }
                RequestProtectionStateRefresh();
                return;
            }

            if (enabled)
            {
                RealTimeProtection.Start();
                if (_userPreferences.Current.ProcessMonitorEnabled)
                    ProcessStartMonitor.Start();
                if (_userPreferences.Current.TamperProtectionEnabled)
                    ProtectionWatchdog.EnsureWatchdogTask();
            }
            else
            {
                RealTimeProtection.Stop();
                ProcessStartMonitor.Stop();
            }

            RequestProtectionStateRefresh();
        }

        /// <summary>Active le service Windows de protection système.</summary>
        public void ApplyPlatformProtectionService(bool enabled)
        {
            _userPreferences.Current.UsePlatformProtectionService = enabled;
            NoteProtectionSave(_userPreferences.Current.Save(), "service de protection");

            if (enabled)
            {
                PlatformProtectionBootstrap.TryInstallWindowsService();
                PlatformProtectionBootstrap.EnsurePlatformProtectionRunning();
                if (PlatformProtectionBootstrap.IsRemoteProtectionActive())
                {
                    RealTimeProtection.Stop();
                    ProcessStartMonitor.Stop();
                    RemovableDriveScan.Stop();
                    HostPolicyStore.PushToService(_userPreferences, _exclusionSettings);
                }
            }
            else
            {
                PlatformProtectionBootstrap.TryStopWindowsService();
                PlatformRegistration.TryUnregisterAmsiProvider();
                PlatformProtectionBootstrap.InvalidateReachabilityCache();
                if (_exclusionSettings.Current.RealTimeEnabled)
                {
                    RealTimeProtection.Start();
                    if (_userPreferences.Current.ProcessMonitorEnabled)
                        ProcessStartMonitor.Start();
                }
                if (_userPreferences.Current.RemovableDriveScanEnabled)
                    RemovableDriveScan.Start();
            }

            RequestProtectionStateRefresh();
        }

        /// <summary>Active ou arrête la surveillance des lecteurs amovibles.</summary>
        public void ApplyRemovableDriveScan(bool enabled)
        {
            var previous = _userPreferences.Current.RemovableDriveScanEnabled;
            _userPreferences.Current.RemovableDriveScanEnabled = enabled;
            NoteProtectionSave(_userPreferences.Current.Save(), "lecteurs amovibles");
            if (!KeepPolicyOrRollback(() =>
                {
                    _userPreferences.Current.RemovableDriveScanEnabled = previous;
                    NoteProtectionSave(_userPreferences.Current.Save(), "lecteurs amovibles");
                }))
                return;
            if (enabled && !ProtectionDelegatedToService()) RemovableDriveScan.Start();
            else RemovableDriveScan.Stop();
            RequestProtectionStateRefresh();
        }

        /// <summary>Persiste la quarantaine automatique (RTP + mode headless).</summary>
        public void ApplyAutoQuarantine(bool enabled)
        {
            var previous = _exclusionSettings.Current.AutoQuarantineEnabled;
            _exclusionSettings.Current.AutoQuarantineEnabled = enabled;
            NoteProtectionSave(_exclusionSettings.Current.Save(), "quarantaine automatique");
            if (!KeepPolicyOrRollback(() =>
                {
                    _exclusionSettings.Current.AutoQuarantineEnabled = previous;
                    NoteProtectionSave(_exclusionSettings.Current.Save(), "quarantaine automatique");
                }))
                return;
            RequestProtectionStateRefresh();
        }

        public DefenderCoexistenceStatus GetDefenderCoexistenceStatus() =>
            DefenderCoexistenceService.BuildStatus(_userPreferences);

        public void RefreshDefenderExclusions() =>
            WindowsDefenderExclusionService.EnsureOptiscanExclusionsAsync();

        /// <summary>Active ou coupe les timers freshclam / règles YARA.</summary>
        public void ApplySignatureAutoUpdate(bool enabled)
        {
            var previous = _userPreferences.Current.SignatureAutoUpdateEnabled;
            _userPreferences.Current.SignatureAutoUpdateEnabled = enabled;
            NoteProtectionSave(_userPreferences.Current.Save(), "mise à jour des signatures");
            if (!KeepPolicyOrRollback(() =>
                {
                    _userPreferences.Current.SignatureAutoUpdateEnabled = previous;
                    NoteProtectionSave(_userPreferences.Current.Save(), "mise à jour des signatures");
                }))
                return;
            SignatureUpdatePolicy.ApplyAutoUpdateTimers(FreshclamUpdater, RulesUpdater, enabled, _userPreferences);
            RequestProtectionStateRefresh();
        }

        /// <summary>Active ou arrête la surveillance des créations de processus.</summary>
        public void ApplyProcessMonitor(bool enabled)
        {
            var previous = _userPreferences.Current.ProcessMonitorEnabled;
            _userPreferences.Current.ProcessMonitorEnabled = enabled;
            NoteProtectionSave(_userPreferences.Current.Save(), "surveillance des processus");
            if (!KeepPolicyOrRollback(() =>
                {
                    _userPreferences.Current.ProcessMonitorEnabled = previous;
                    NoteProtectionSave(_userPreferences.Current.Save(), "surveillance des processus");
                }))
                return;
            if (enabled && _exclusionSettings.Current.RealTimeEnabled && !ProtectionDelegatedToService())
                ProcessStartMonitor.Start();
            else
                ProcessStartMonitor.Stop();
            RequestProtectionStateRefresh();
        }

        /// <summary>Message court quand le service n'a pas appliqué le dernier réglage.</summary>
        public string? PolicyPushNotice { get; private set; }

        private bool KeepPolicyOrRollback(Action rollback)
        {
            var result = HostPolicyStore.PushToService(_userPreferences, _exclusionSettings);
            if (HostPolicyStore.CommitLocalChange(result, rollback))
            {
                PolicyPushNotice = null;
                return true;
            }

            PolicyPushNotice = LocalizationService.GetString(
                result == HostPolicyPushResult.ElevationRefused
                    ? "Opt_PolicyElevationRefused"
                    : "Opt_PolicyNotApplied");
            RequestProtectionStateRefresh();
            return false;
        }

        private static void NoteProtectionSave(bool saved, string setting)
        {
            if (!saved)
                AppLogger.Warn("ServiceContainer", "Réglage de protection non enregistré : " + setting);
        }

        /// <summary>Enregistre ou supprime la tâche watchdog anti-manipulation.</summary>
        public void ApplyTamperProtection(bool enabled)
        {
            _userPreferences.Current.TamperProtectionEnabled = enabled;
            NoteProtectionSave(_userPreferences.Current.Save(), "surveillance de la protection");
            if (enabled)
                ProtectionWatchdog.EnsureWatchdogTask();
            else
                ProtectionWatchdog.DeleteWatchdogTask();
        }

        public event EventHandler? ProtectionStateRefreshRequested
        {
            add => _uiEventBus.ProtectionStateRefreshRequested += value;
            remove => _uiEventBus.ProtectionStateRefreshRequested -= value;
        }

        public void RequestProtectionStateRefresh() => _uiEventBus.RequestProtectionStateRefresh();

        public event EventHandler? QuickScanRequested
        {
            add => _uiEventBus.QuickScanRequested += value;
            remove => _uiEventBus.QuickScanRequested -= value;
        }

        public void RequestQuickScan() => _uiEventBus.RequestQuickScan();

        public event EventHandler<ScheduledScanRequestedEventArgs>? ScheduledScanRequested
        {
            add => _uiEventBus.ScheduledScanRequested += value;
            remove => _uiEventBus.ScheduledScanRequested -= value;
        }

        public ScheduledScanOutcome RequestScheduledScan(Models.ScanType scanType) =>
            _uiEventBus.RequestScheduledScan(scanType);

        /// <summary>Préférences de l'hôte lancé par le service Windows, sans se relancer lui-même.</summary>
        public void ApplyHostPreferences()
        {
            HostPolicyStore.Changed -= OnHostPolicyChanged;
            HostPolicyStore.Changed += OnHostPolicyChanged;
            // Reprise du dossier (et purge de ce qui y a été déposé) avant toute lecture.
            if (!optiSCAN.Platform.OptiScanProgramData.EnsureTrusted())
                throw new InvalidOperationException("Le dossier ProgramData d'optiSCAN n'a pas pu être sécurisé.");
            if (HostPolicyStore.TryRead(out var policy))
                CopyHostPolicy(policy);

            // Pas de logique de premier lancement ici : elle sert à l'interface (choix entre
            // Defender et optiSCAN). Dans l'hôte SYSTEM, les préférences du profil systemprofile
            // gardaient « premier lancement en attente » pour toujours, et cette logique coupait
            // le temps réel du service à chaque démarrage dès que Defender était actif, contre la
            // politique de l'administrateur. L'hôte suit la politique et rien d'autre.
            ApplySignatureAutoUpdate(_userPreferences.Current.SignatureAutoUpdateEnabled);
            SignatureUpdatePolicy.NotifyAndScheduleStartupRefresh(
                FreshclamUpdater, RulesUpdater, _userPreferences,
                Notifications.ShowSignatureDownloadStarted, Notifications.ShowSignatureUpdateNeeded);

            if (_exclusionSettings.Current.RealTimeEnabled)
            {
                RealTimeProtection.Start();
                if (_userPreferences.Current.ProcessMonitorEnabled)
                    ProcessStartMonitor.Start();
            }
            else
            {
                RealTimeProtection.Stop();
                ProcessStartMonitor.Stop();
            }

            ApplyRemovableDriveAndEnginePrefs();
        }

        private void OnHostPolicyChanged(HostPolicy policy)
        {
            CopyHostPolicy(policy);
            if (_exclusionSettings.Current.RealTimeEnabled)
            {
                RealTimeProtection.Start();
                if (_userPreferences.Current.ProcessMonitorEnabled)
                    ProcessStartMonitor.Start();
                else
                    ProcessStartMonitor.Stop();
            }
            else
            {
                RealTimeProtection.Stop();
                ProcessStartMonitor.Stop();
            }

            ApplySignatureAutoUpdate(_userPreferences.Current.SignatureAutoUpdateEnabled);
            ApplyRemovableDriveAndEnginePrefs();
        }

        private void CopyHostPolicy(HostPolicy policy)
        {
            _exclusionSettings.Current.RealTimeEnabled = policy.RealTimeEnabled;
            _exclusionSettings.Current.AutoQuarantineEnabled = policy.AutoQuarantineEnabled;
            _userPreferences.Current.ProcessMonitorEnabled = policy.ProcessMonitorEnabled;
            _userPreferences.Current.SignatureAutoUpdateEnabled = policy.SignatureAutoUpdateEnabled;
            _userPreferences.Current.RemovableDriveScanEnabled = policy.RemovableDriveScanEnabled;
        }

        private ServiceDetectionWatcher? _serviceDetectionWatcher;

#if OPTISCAN_TEST_HOOKS
        /// <summary>
        /// Les tests du coordinateur de démarrage ne doivent pas lancer la protection réelle,
        /// ni toucher aux tâches planifiées ou aux préférences de la session.
        /// </summary>
        internal static bool SuppressStartupSideEffectsForTests { get; set; }
#endif

        /// <summary>Restaure RTP et MAJ auto selon les préférences persistées (appel au démarrage UI).</summary>
        public void ApplyPreferencesOnStartup()
        {
#if OPTISCAN_TEST_HOOKS
            if (SuppressStartupSideEffectsForTests)
                return;
#endif
            _ = Task.Run(() => ScanStaging.PurgeStale());
            _ = Task.Run(() => ThreatRemediationService.PurgeSafetyCopies());
            // Menaces trouvées par le service SYSTEM : relevées ici pour être notifiées et
            // inscrites dans l'historique de l'utilisateur.
            _serviceDetectionWatcher ??= new ServiceDetectionWatcher(_userPreferences, Notifications, Logger, _uiEventBus);
            _serviceDetectionWatcher.Start();
            // Tâche créée par une version antérieure (/SC DAILY) : recréée avec rattrapage au réveil.
            _ = Task.Run(() => ScheduledScan.UpgradeLegacyTask());
            DefenderCoexistenceService.EnsureFirstLaunchExclusionSettings(_exclusionSettings, _userPreferences);

            ApplySignatureAutoUpdate(_userPreferences.Current.SignatureAutoUpdateEnabled);
            SignatureUpdatePolicy.NotifyAndScheduleStartupRefresh(
                FreshclamUpdater, RulesUpdater, _userPreferences,
                Notifications.ShowSignatureDownloadStarted, Notifications.ShowSignatureUpdateNeeded);

            if (_userPreferences.Current.UsePlatformProtectionService)
            {
                PlatformProtectionBootstrap.EnsurePlatformProtectionRunning();
                if (PlatformProtectionBootstrap.IsRemoteProtectionActive())
                {
                    if (_userPreferences.Current.TamperProtectionEnabled)
                        ProtectionWatchdog.EnsureWatchdogTask();
                    ApplyRemovableDriveAndEnginePrefs();
                    return;
                }

                AppLogger.Warn("ServiceContainer", "Service plateforme injoignable — repli RTP locale");
            }

            if (_exclusionSettings.Current.RealTimeEnabled)
            {
                RealTimeProtection.Start();
                if (_userPreferences.Current.ProcessMonitorEnabled)
                    ProcessStartMonitor.Start();
            }
            else
            {
                RealTimeProtection.Stop();
                ProcessStartMonitor.Stop();
            }

            if (_userPreferences.Current.TamperProtectionEnabled)
                ProtectionWatchdog.EnsureWatchdogTask();
            else
                ProtectionWatchdog.DeleteWatchdogTask();

            ApplyRemovableDriveAndEnginePrefs();
            // Exclusions Defender : opt-in uniquement (Options → Réappliquer), pas au démarrage.
        }

        /// <summary>
        /// Vrai dans l'interface quand le service SYSTEM assure la protection : la surveillance des
        /// lecteurs amovibles et des processus n'a pas à tourner une seconde fois dans la session
        /// (chaque clé USB était analysée deux fois, chaque lancement de processus aussi), et clamd
        /// n'a pas à être préchargé (environ 1 Go de mémoire) : il démarre au premier scan manuel.
        /// Jamais vrai dans l'hôte SYSTEM lui-même, qui se « verrait » sinon par son propre pipe.
        /// </summary>
        private bool ProtectionDelegatedToService()
        {
            try
            {
                using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    if (identity.IsSystem)
                        return false;
                }
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return false;
            }

            return _userPreferences.Current.UsePlatformProtectionService
                && PlatformProtectionBootstrap.IsRemoteProtectionActive();
        }

        private void ApplyRemovableDriveAndEnginePrefs()
        {
            if (_userPreferences.Current.GameModeAutoEnabled)
                DistractionFreeMonitor.Start();
            else
                DistractionFreeMonitor.Stop();

            var delegated = ProtectionDelegatedToService();
            if (_userPreferences.Current.UseClamdEngine && !delegated)
            {
                _ = Task.Run(async () =>
                {
                    try { await ClamdHost.Shared.EnsureRunningAsync().ConfigureAwait(false); }
                    catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ServiceContainer", "Préchauffage clamd", ex); }
                });
            }

            if (_userPreferences.Current.RemovableDriveScanEnabled && !delegated)
                RemovableDriveScan.Start();
            else
                RemovableDriveScan.Stop();
        }

        // Demandes UI (export, onglet Signatures, etc.) : déléguées à <see cref="UiEventBus"/>.

        public event EventHandler? FocusAntivirusSignaturesRequested
        {
            add => _uiEventBus.FocusAntivirusSignaturesRequested += value;
            remove => _uiEventBus.FocusAntivirusSignaturesRequested -= value;
        }

        public void RequestFocusAntivirusSignaturesTab() =>
            _uiEventBus.RequestFocusAntivirusSignaturesTab();

        public event EventHandler? ScanHistoryViewsRefreshRequested
        {
            add => _uiEventBus.ScanHistoryViewsRefreshRequested += value;
            remove => _uiEventBus.ScanHistoryViewsRefreshRequested -= value;
        }

        public void RequestScanHistoryViewsRefresh() =>
            _uiEventBus.RequestScanHistoryViewsRefresh();

        public event EventHandler? ExportScanHistoryHtmlRequested
        {
            add => _uiEventBus.ExportScanHistoryHtmlRequested += value;
            remove => _uiEventBus.ExportScanHistoryHtmlRequested -= value;
        }

        public void RequestExportScanHistoryHtml() =>
            _uiEventBus.RequestExportScanHistoryHtml();

        public event EventHandler<Models.ScanSession>? ExportScanSessionPdfRequested
        {
            add => _uiEventBus.ExportScanSessionPdfRequested += value;
            remove => _uiEventBus.ExportScanSessionPdfRequested -= value;
        }

        public void RequestExportScanSessionPdf(Models.ScanSession session) =>
            _uiEventBus.RequestExportScanSessionPdf(session);

        public event EventHandler<Models.ScanSession>? ReviewHistorySessionRequested
        {
            add => _uiEventBus.ReviewHistorySessionRequested += value;
            remove => _uiEventBus.ReviewHistorySessionRequested -= value;
        }

        public void RequestReviewHistorySession(Models.ScanSession session) =>
            _uiEventBus.RequestReviewHistorySession(session);

        public event EventHandler? OpenQuarantineTabRequested
        {
            add => _uiEventBus.OpenQuarantineTabRequested += value;
            remove => _uiEventBus.OpenQuarantineTabRequested -= value;
        }

        public void RequestOpenQuarantineTab() =>
            _uiEventBus.RequestOpenQuarantineTab();

        private ServiceContainer()
        {
            var collection = new ServiceCollection();
            DependencyInjection.ServiceRegistration.AddOptiscanCoreServices(collection);
            _services = collection.BuildServiceProvider();

            _uiEventBus = _services.GetRequiredService<UiEventBus>();
            _userPreferences = _services.GetRequiredService<IUserPreferencesAccessor>();
            _exclusionSettings = _services.GetRequiredService<IExclusionSettingsAccessor>();

            DistractionFreeMonitor.Initialize(_userPreferences);
            PlatformProtectionBootstrap.Initialize(_userPreferences);
            LocalizationService.ConfigurePreferencesAccessor(_userPreferences);

            ClamAv = _services.GetRequiredService<ClamAvEngine>();
            ClamAvBackend = _services.GetRequiredService<CompositeClamAvBackend>();
            Yara = _services.GetRequiredService<YaraEngine>();
            FreshclamUpdater = _services.GetRequiredService<FreshclamUpdater>();
            RulesUpdater = _services.GetRequiredService<YaraForgeUpdater>();
            Quarantine = _services.GetRequiredService<QuarantineManager>();
            Logger = _services.GetRequiredService<ScanLogManager>();
            ActivityLog = _services.GetRequiredService<ActivityLogService>();
            Notifications = _services.GetRequiredService<NotificationService>();
            Orchestrator = _services.GetRequiredService<ScanOrchestrator>();
            ScanEngine = _services.GetRequiredService<IScanEngine>();
            ThreatReputation = _services.GetRequiredService<ThreatReputationService>();
            CloudThreatIntel = _services.GetRequiredService<CloudThreatIntelService>();
            SecurityPosture = _services.GetRequiredService<ISecurityPostureService>();
            SignatureStatus = _services.GetRequiredService<SignatureStatusService>();
            RealTimeProtection = _services.GetRequiredService<RealTimeProtection>();
            ProcessStartMonitor = _services.GetRequiredService<ProcessStartMonitor>();
            ProtectionWatchdog = _services.GetRequiredService<ProtectionWatchdogService>();
            RemovableDriveScan = _services.GetRequiredService<RemovableDriveScanService>();
            ScheduledScan = _services.GetRequiredService<ScheduledScanService>();

            Logger.BindActivityLog(ActivityLog);
            Quarantine.BindActivityLog(ActivityLog);
            ActivityLog.EnsureMigrated(Quarantine);
            Actions = new AntivirusActions(
                Quarantine, FreshclamUpdater, RulesUpdater, FindKnownThreat,
                ((IProtectionServiceHostDependencies)this).ExclusionSettingsAccessor);

            AppLogger.Info("ServiceContainer", "Services initialisés (DI)");

            var yara = Yara;
            _ = Task.Run(async () =>
            {
                try
                {
                    if (!await yara.CompileRulesAsync().ConfigureAwait(false) && yara.IsAvailable)
                    {
                        AppLogger.Warn("ServiceContainer",
                            "Précompilation YARA (.yarc) absente ou échouée au démarrage — sera retentée au premier scan.");
                    }
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    AppLogger.Warn("ServiceContainer", "Précompilation YARA au démarrage", ex);
                }
            });
        }

        IScheduledScanService IViewServices.ScheduledScan => ScheduledScan;

        IExclusionSettingsAccessor IProtectionServiceHostDependencies.ExclusionSettingsAccessor => _exclusionSettings;

        IUserPreferencesAccessor IProtectionServiceHostDependencies.UserPreferencesAccessor => _userPreferences;

        /// <summary>
        /// Libère proprement tous les services disposables.
/// Appelé depuis App.OnExit.
        /// </summary>
        public void Shutdown()
        {
            if (_shutdownDone)
                return;
            _shutdownDone = true;
            _uiEventBus.ClearHandlers();
            _serviceDetectionWatcher?.Dispose();
            try { RealTimeProtection.Dispose(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ServiceContainer", "RealTimeProtection.Dispose", ex); }
            try { ProcessStartMonitor.Dispose(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ServiceContainer", "ProcessStartMonitor.Dispose", ex); }
            try { RemovableDriveScan.Dispose(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ServiceContainer", "RemovableDriveScan.Dispose", ex); }
            try { FreshclamUpdater.DisableAutoUpdate(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ServiceContainer", "FreshclamUpdater.DisableAutoUpdate", ex); }
            try { RulesUpdater.DisableAutoUpdate(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ServiceContainer", "RulesUpdater.DisableAutoUpdate", ex); }
            try { ClamdHost.Shared.Stop(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ServiceContainer", "ClamdHost.Stop", ex); }
            try { DistractionFreeMonitor.Stop(); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ServiceContainer", "DistractionFreeMonitor.Stop", ex); }
            (ClamAv as IDisposable)?.Dispose();
            (Yara as IDisposable)?.Dispose();
            if (_services is IDisposable disposable)
                disposable.Dispose();
            AppLogger.Info("ServiceContainer", "Services fermés");
        }
    }
}
