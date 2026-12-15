// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Localization;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Host;

/// <summary>
/// Hôte de la protection système. Deux modes seulement :
/// <list type="bullet">
/// <item><c>--service-host</c> : lancé par le service <c>optiSCANProtection</c> sous SYSTEM ;</item>
/// <item><c>--clamd-relay</c> : relais de clamd, lancé dans son AppContainer par l'hôte.</item>
/// <item><c>--clamd-dial</c> : ouvre la socket locale et la remet à l'hôte.</item>
/// </list>
/// Avant 3.1, ces modes vivaient dans l'exécutable WPF (vingt modes, une seule image chargée sous
/// SYSTEM). Tout autre argument est refusé.
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        var mode = HeadlessScanArguments.ParseMode(args);

#if OPTISCAN_TEST_HOOKS
        // Faux clamd des tests d'isolation : absent du binaire publié.
        if (mode == HeadlessScanArguments.Mode.ClamdStub)
        {
            if (string.Equals(Environment.GetEnvironmentVariable("OPTISCAN_CLAMD_STUB"), "1", StringComparison.Ordinal)
                && HeadlessScanArguments.TryParseClamdStub(args, out var stubPort, out var readyFile))
            {
                try { ClamdLoopbackStub.Run(stubPort, readyFile); }
                catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException or ObjectDisposedException) { /* arrêté */ }
            }
            return 0;
        }
#endif

        if (mode == HeadlessScanArguments.Mode.ClamdRelay)
        {
            // Relais lancé dans l'AppContainer de clamd : aucun autre service n'est créé.
            if (HeadlessScanArguments.TryParseClamdRelay(args, out var relayFile))
            {
                try { ClamdRelay.Run(relayFile); }
                catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException or ObjectDisposedException or InvalidOperationException) { /* arrêté */ }
            }
            return 0;
        }

        if (mode == HeadlessScanArguments.Mode.ClamdDial)
        {
            if (HeadlessScanArguments.TryParseClamdDial(args, out var dialPort, out var dialFile, out var dialControl))
            {
                try { ClamdDialer.Run(dialPort, dialFile, dialControl); }
                catch (Exception ex) when (ex is IOException or System.Net.Sockets.SocketException or ObjectDisposedException or InvalidOperationException) { /* arrêté */ }
            }
            return 0;
        }

        if (mode != HeadlessScanArguments.Mode.ServiceHost)
        {
            AppLogger.Warn("Host", "Argument refusé : optiSCAN.Host n'accepte que --service-host, --clamd-relay et --clamd-dial");
            return 2;
        }

        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (e.ExceptionObject is Exception ex)
                AppLogger.Error("Host", "Exception non gérée", ex);
        };
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            AppLogger.Error("Host", "Tâche non observée", e.Exception);
            e.SetObserved();
        };

        if (ProcessTrustLevel.Current != ProcessTrust.System)
        {
            AppLogger.Warn("Host", "Refus de --service-host : réservé au service Windows");
            return 3;
        }

        // Clients AMSI/IPC non élevés : OpenProcess(QUERY_LIMITED) sur cet hôte SYSTEM.
        if (!ProcessQueryAcl.TryAllowAuthenticatedQueryLimited(out var queryAclReason))
            AppLogger.Warn("Host", "ACE PROCESS_QUERY_LIMITED_INFORMATION absente : " + queryAclReason);

        if (!optiSCAN.Platform.InstallLocationTrust.IsCurrentInstallTrusted(out var installReason))
        {
            AppLogger.Warn("Host", "Hôte de service refusé : dossier d'installation modifiable par un utilisateur (" + installReason + ")");
            return 4;
        }

        // Échec fermé du dossier : pas de verrou dedans (il ne serait pas de confiance),
        // mais l'hôte reste pour que le tube transmette storage_untrusted à l'interface.
        if (!OptiScanProgramData.EnsureTrusted())
            AppLogger.Warn("Host", "ProgramData non fiable : pas de verrou, le tube signale storage_untrusted");
        else if (!ServiceHostLock.TryAcquire())
        {
            AppLogger.Warn("Host", "Hôte de service refusé : verrou occupé");
            return 5;
        }

        LocalizationService.Initialize();
        try
        {
            // Arrêt demandé par le service (pipe, jeton vérifié), fin du processus ou Ctrl+C :
            // dans tous les cas, l'hôte s'arrête proprement avant que le processus ne quitte.
            var stop = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var container = new ProtectionHostContainer();
            using var host = new ProtectionServiceHost(container, () => stop.TrySetResult());
            host.Start();
            container.Logger.WriteToLog("[ServiceHost] Protection système active (IPC + RTP + processus)");

            AppDomain.CurrentDomain.ProcessExit += (_, _) => stop.TrySetResult();
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                stop.TrySetResult();
            };
            await stop.Task.ConfigureAwait(false);
            await host.StopAsync().ConfigureAwait(false);
            return 0;
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Error("Host", "Hôte de service arrêté sur erreur", ex);
            return 1;
        }
    }

}
