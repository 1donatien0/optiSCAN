// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;
using optiSCAN.Strings;
using optiSCAN.ViewModels;
using System.Windows;
using System.Windows.Threading;

namespace optiSCAN.Coordinators;

/// <summary>Scan menu contextuel Explorateur (IPC second instance + chemin en attente au démarrage).</summary>
public sealed class ShellScanCoordinator
{
    private readonly Dispatcher _dispatcher;
    private readonly NavigationService _navigation;
    private readonly Func<ScanViewModel?> _viewModel;
    private readonly IUiEventBus _uiEvents;
    private readonly Action _showWindow;

    public ShellScanCoordinator(
        Dispatcher dispatcher,
        NavigationService navigation,
        Func<ScanViewModel?> viewModel,
        IUiEventBus uiEvents,
        Action showWindow)
    {
        _dispatcher = dispatcher;
        _navigation = navigation;
        _viewModel = viewModel;
        _uiEvents = uiEvents;
        _showWindow = showWindow;
    }

    public void Hook(Window window) =>
        IpcManager.HookShellScanRequest(window, OnShellScanRequested);

    /// <summary>
    /// Écoute les demandes de scan planifié (instance secondaire ou « Exécuter maintenant »).
    /// Le scan s'exécute dans le fond de l'interface : pas de fenêtre.
    /// </summary>
    public void HookScheduledScanRequest(Window window) =>
        IpcManager.HookScheduledScanRequest(window, OnScheduledScanRequested);

    private bool _draining;

    private void OnShellScanRequested()
    {
        _dispatcher.BeginInvoke(async () =>
        {
            await DrainQueueAsync();
            _showWindow();
        }, DispatcherPriority.Normal);
    }

    private void OnScheduledScanRequested(long requestedType)
    {
        var scanType = ScheduledScanPolicy.ResolveRequestedScanType(requestedType);
        if (scanType == null)
        {
            AppLogger.Warn("ShellScanCoordinator", $"Demande de scan planifié ignorée : mode inconnu ({requestedType})");
            return;
        }

        AppLogger.Info("ShellScanCoordinator", $"Demande de scan planifié reçue (mode {scanType}) — exécution dans le fond de l'interface");
        // La demande passe par le bus UI ; la vue modèle décide (analyse déjà en cours,
        // mode jeu / plein écran) et journalise le résultat dans le journal de scan.
        _dispatcher.BeginInvoke(
            () => _uiEvents.RequestScheduledScan(scanType.Value),
            DispatcherPriority.Normal);
    }

    /// <summary>
    /// Analyse une à une toutes les demandes en attente (sélection multiple dans l'Explorateur :
    /// un processus, donc une demande, par élément). Une seule boucle à la fois : les demandes
    /// arrivées pendant une analyse sont reprises par la boucle en cours au lieu d'être ignorées
    /// (StartScanAsync ne lance rien tant qu'une analyse tourne).
    /// </summary>
    public async Task DrainQueueAsync()
    {
        if (_draining)
            return;
        _draining = true;
        try
        {
            while (true)
            {
                var paths = ShellScanRequest.TryConsumeAll();
                if (paths.Count == 0)
                    break;
                foreach (var path in paths)
                    await RunShellScanAsync(path);
            }
        }
        finally
        {
            _draining = false;
        }
    }

    public async Task RunShellScanAsync(string path)
    {
        var vm = _viewModel();
        if (vm == null || !ShellScanArguments.IsValidScanTarget(path))
            return;

        _navigation.NavigateTo(OptiscanStrings.PanelIds.Antivirus);
        _showWindow();
        await vm.RequestContextMenuScanAsync(path);
    }
}
