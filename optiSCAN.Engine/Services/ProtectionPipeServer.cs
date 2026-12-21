// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Platform;
using System.IO;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;

namespace optiSCAN.Services;

/// <summary>Serveur IPC du moteur de protection (mode --service-host / AMSI / UI distante).</summary>
[SupportedOSPlatform("windows")]
public sealed class ProtectionPipeServer : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    // Borne anti-DoS : le pipe est accessible aux utilisateurs authentifiés (cf. ProtectionPipeAcl).
    // La requête entière est déjà plafonnée par le cadrage JSON (ProtectionPipeJsonFraming, 1 Mo) :
    // un buffer base64 ne peut donc pas dépasser cette taille. La borne est alignée dessus.
    internal const int MaxScanBufferBase64Length = ProtectionPipeJsonFraming.DefaultMaxBytes;

    /// <summary>
    /// Contenu brut maximal d'un seul <c>scan_buffer</c>. Le fournisseur AMSI découpe le flux
    /// en blocs de 512 Kio ; 640 Kio en base64 restent sous le cadrage JSON de 1 Mo.
    /// </summary>
    internal const int MaxScanBufferBytes = 640 * 1024;

    /// <summary>Résultats de <c>scan_buffer</c> gardés en mémoire (empreinte SHA-256 du contenu).</summary>
    internal const int ScanBufferCacheCapacity = 4096;

    /// <summary>Durée d'un résultat en cache : une mise à jour des signatures s'applique au plus tard après.</summary>
    internal static readonly TimeSpan ScanBufferCacheLifetime = TimeSpan.FromMinutes(10);

    /// <summary>Sérialise le contrôle et l'écriture de <c>set_policy</c>.</summary>
    private static readonly object PolicyGate = new();

    /// <summary>Temps maximal pour recevoir une requête complète.</summary>
    private static readonly TimeSpan RequestReadTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Temps maximal pour écrire la réponse.</summary>
    private static readonly TimeSpan ResponseWriteTimeout = TimeSpan.FromSeconds(10);

    private readonly ScanOrchestrator _orchestrator;
    private readonly IpcScanRateLimiter _scanRateLimiter;
    private readonly string _pipeName;
    private readonly string? _shutdownTokenOverride;
    private readonly Action? _onShutdown;
    private readonly ServiceQuarantineAdmin? _quarantineAdmin;
    private readonly bool _scanPathEnabled;
    private readonly bool _scanBufferEnabled;
    private readonly AmsiScanAdmission _amsi = new();
    private long _amsiDegradedUntilTicks;
    private readonly Dictionary<string, int> _silentByAccount = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _saturatedUntilTicks = new(StringComparer.Ordinal);
    private int _listening;
    private int _starved;
    private int _promoted;

    /// <summary>Instances qui attendent une connexion. La boucle n'en laisse jamais zéro.</summary>
    internal const int ListeningInstances = 6;

    /// <summary>Connexions d'un compte qui n'ont encore rien envoyé.</summary>
    internal const int SilentConnectionsPerAccount = 4;

    /// <summary>Délai pour le premier JSON d'une connexion muette ou en surnombre.</summary>
    internal static readonly TimeSpan SilentFirstByteTimeout = TimeSpan.FromMilliseconds(200);

    /// <summary>Fenêtre pendant laquelle un compte reste limité après une rafale de connexions muettes.</summary>
    internal static readonly TimeSpan SilentSaturationCooldown = TimeSpan.FromSeconds(5);

    /// <summary>Nombre d'instances actuellement en attente de connexion.</summary>
    internal int ListeningNow => Volatile.Read(ref _listening);

    /// <summary>Vrai si la boucle a attendu sans aucune instance en écoute.</summary>
    internal bool AcceptLoopStarved => Volatile.Read(ref _starved) != 0;
    private readonly Dictionary<string, (DateTime At, ProtectionPipeResponse Response)> _bufferCache = new(StringComparer.Ordinal);
    private readonly ServiceDetectionLog? _detections;
    private readonly Func<int?>? _realTimeDegradedFolders;
    private string? _shutdownToken;
    private CancellationTokenSource? _cts;
    private Task? _listenTask;

    public ProtectionPipeServer(
        ScanOrchestrator orchestrator,
        string? pipeName = null,
        string? shutdownToken = null,
        Action? onShutdown = null,
        IpcScanRateLimiter? scanRateLimiter = null,
        QuarantineManager? serviceQuarantine = null,
        bool enableScanPath = false,
        ServiceDetectionLog? detections = null,
        Func<int?>? realTimeDegradedFolders = null,
        bool enableScanBuffer = false)
    {
        // scan_buffer : client unique, le fournisseur AMSI (natif, signé avec le reste). Ouverte
        // par l'hôte du service ; débit propre, contenu borné, résultats en cache.
        _scanBufferEnabled = enableScanBuffer;
        _detections = detections;
        _realTimeDegradedFolders = realTimeDegradedFolders;
        // scan_path : aucun client livré ne l'appelle (l'interface scanne elle-même, AMSI n'est pas
        // livré). Ouverte à tout compte authentifié, l'opération ferait analyser en SYSTEM des
        // contenus choisis par n'importe qui. Fermée par défaut, comme scan_buffer (audit Z4, A5).
        _scanPathEnabled = enableScanPath;
        _quarantineAdmin = serviceQuarantine == null ? null : new ServiceQuarantineAdmin(serviceQuarantine);
        _orchestrator = orchestrator;
        _scanRateLimiter = scanRateLimiter ?? new IpcScanRateLimiter();
        _pipeName = pipeName ?? ProtectionPipeNames.Protection;
        _shutdownTokenOverride = shutdownToken;
        _onShutdown = onShutdown;
    }

    public void Start()
    {
        if (_listenTask != null)
            return;

        _shutdownToken = _shutdownTokenOverride ?? ProtectionPipeShutdownToken.Generate();
        try { ProtectionPipeShutdownToken.Persist(_shutdownToken); }
        catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("ProtectionPipeServer", "Persist shutdown token", ex); }

        _cts = new CancellationTokenSource();
        _listenTask = Task.Run(() => ListenLoopAsync(_cts.Token));
        AppLogger.Info("ProtectionPipeServer", $"IPC démarré ({_pipeName})");
    }

    public async Task StopAsync()
    {
        if (_cts == null)
            return;

        _cts.Cancel();
        try
        {
            if (_listenTask != null)
                await _listenTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Attendu lors de l'annulation
        }

        _cts.Dispose();
        _cts = null;
        _listenTask = null;
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        var first = true;
        var createFailures = 0;
        var listeners = new List<Task<NamedPipeServerStream>>();
        var handlers = new List<Task>();
        try
        {
            while (!ct.IsCancellationRequested)
            {
                while (listeners.Count < ListeningInstances && !ct.IsCancellationRequested)
                {
                    NamedPipeServerStream pipe;
                    try
                    {
                        pipe = ProtectionPipeAcl.CreateListeningStream(_pipeName, first);
                        first = false;
                        createFailures = 0;
                    }
                    catch (Exception ex) when (!ex.IsFatal())
                    {
                        // Nom pris ou ressource refusée : on réessaie, sans lâcher les instances
                        // déjà en écoute. Seul l'échec de toutes les instances retarde la boucle.
                        createFailures++;
                        AppLogger.Warn("ProtectionPipeServer", $"Création du pipe refusée (essai {createFailures})", ex);
                        break;
                    }

                    Interlocked.Increment(ref _listening);
                    listeners.Add(WaitForOneAsync(pipe, ct));
                }

                if (listeners.Count == 0)
                {
                    Volatile.Write(ref _starved, 1);
                    var wait = TimeSpan.FromMilliseconds(Math.Min(1000, 50 * Math.Max(1, createFailures)));
                    try { await Task.Delay(wait, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                    continue;
                }

                var ready = await Task.WhenAny(listeners).ConfigureAwait(false);
                listeners.Remove(ready);
                NamedPipeServerStream connected;
                try
                {
                    connected = await ready.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    AppLogger.Debug("ProtectionPipeServer", "Acceptation : " + ex.Message);
                    continue;
                }

                // Remplacer l'instance prise avant de la retirer du compte : une autre
                // reste en écoute pendant ce remplacement.
                while (listeners.Count < ListeningInstances && !ct.IsCancellationRequested)
                {
                    try
                    {
                        var replacement = ProtectionPipeAcl.CreateListeningStream(_pipeName, first);
                        first = false;
                        Interlocked.Increment(ref _listening);
                        listeners.Add(WaitForOneAsync(replacement, ct));
                    }
                    catch (Exception ex) when (!ex.IsFatal())
                    {
                        AppLogger.Warn("ProtectionPipeServer", "Remplacement d'instance refusé", ex);
                        break;
                    }
                }

                Interlocked.Decrement(ref _listening);

                // Le plafond se traite après l'acceptation. On ne l'attend pas ici :
                // les autres instances restent en écoute, et celle qui vient d'être prise est remplacée.
                // Le compte est lu dans la tâche : OpenProcess et WindowsIdentity ne doivent pas
                // retenir cette boucle. Sous charge, le scan arrivait après la fin du quota.
                handlers.Add(AcceptClientAsync(connected, ct));
                if (handlers.Count > 128)
                {
                    foreach (var handler in handlers)
                    {
                        if (handler.IsFaulted)
                            AppLogger.Warn("ProtectionPipeServer", "Gestionnaire de pipe en échec", handler.Exception);
                    }
                    handlers.RemoveAll(t => t.IsCompleted);
                }
            }
        }
        finally
        {
            try { await Task.WhenAll(listeners).ConfigureAwait(false); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Debug("ProtectionPipeServer", "Fin des écoutes : " + ex.Message); }
            try { await Task.WhenAll(handlers).ConfigureAwait(false); }
            catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Debug("ProtectionPipeServer", $"Fin d'écoute : {ex.Message}"); }
        }
    }

    private async Task AcceptClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        var account = await Task.Run(() => NamedPipeClientAccess.GetClientAccount(pipe), ct).ConfigureAwait(false);
        if (account is NamedPipeClientAccess.SelfAccount or NamedPipeClientAccess.SystemAccount)
            await HandleAndDisposeAsync(pipe, account, ct).ConfigureAwait(false);
        else
            await AcceptLimitedAsync(pipe, account, ct).ConfigureAwait(false);
    }

    private async Task<NamedPipeServerStream> WaitForOneAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        var connected = false;
        try
        {
            await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
            connected = true;
            return pipe;
        }
        finally
        {
            if (!connected)
            {
                Interlocked.Decrement(ref _listening);
                await DisposePipeAsync(pipe).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Compte extérieur à l'hôte. Quatre connexions muettes au plus, 200 ms pour le premier
    /// JSON. Au-delà, un <c>scan_buffer</c> de ce compte est bloqué. Ces tâches ne comptent
    /// pas dans le plafond des analyses, et la boucle d'écoute ne les attend pas.
    /// </summary>
    private async Task AcceptLimitedAsync(NamedPipeServerStream pipe, string account, CancellationToken ct)
    {
        var heldSilent = TryBeginSilent(account);
        var overflow = !heldSilent;
        if (overflow)
            NoteAccountSaturated(account);
        try
        {
            string? text = null;
            using (var read = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                read.CancelAfter(SilentFirstByteTimeout);
                try
                {
                    text = await ProtectionPipeJsonFraming.ReadJsonPayloadAsync(pipe, read.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    text = null;
                    AppLogger.Debug("ProtectionPipeServer", "Connexion sans requête : " + ex.Message);
                }
            }

            if (heldSilent)
            {
                EndSilent(account);
                heldSilent = false;
            }

            if (string.IsNullOrEmpty(text))
            {
                // Le JSON n'est pas arrivé dans les 200 ms. Si le compte est déjà saturé,
                // répondre quand même : fermer sans octet faisait échouer le scan lent
                // (n=0, pas de AMSI.RateLimit) sur un runner chargé.
                if (overflow || AccountIsSaturated(account))
                    await WriteResponseAsync(pipe, NoteAmsiRateLimit(), ct, TimeSpan.FromSeconds(1)).ConfigureAwait(false);
                return;
            }

            ProtectionPipeRequest? request;
            try
            {
                request = JsonSerializer.Deserialize<ProtectionPipeRequest>(text, JsonOptions);
            }
            catch (Exception ex) when (!ex.IsFatal())
            {
                // Aucune place d'analyse n'est encore prise : ne pas en libérer une.
                AppLogger.Warn("ProtectionPipeServer", "Requête IPC", ex);
                await WriteResponseAsync(pipe, ProtectionPipeResponse.Error("Requête refusée"), ct, ResponseWriteTimeout).ConfigureAwait(false);
                return;
            }

            var scan = request?.Operation == ProtectionPipeOperations.ScanBuffer;
            var saturated = overflow || AccountIsSaturated(account);
            var atCap = Volatile.Read(ref _promoted) >= MaxConcurrentClients;
            if (saturated || atCap || !TryReserveClientSlot(account))
            {
                if (saturated && scan)
                    NoteAccountSaturated(account);
                var response = saturated && scan
                    ? NoteAmsiRateLimit()
                    : ProtectionPipeResponse.Error("Trop de requêtes simultanées pour ce compte");
                await WriteResponseAsync(pipe, response, ct, TimeSpan.FromSeconds(1)).ConfigureAwait(false);
                return;
            }

            Interlocked.Increment(ref _promoted);
            try
            {
                ProtectionPipeResponse response;
                try
                {
                    var verified = NamedPipeClientAccess.GetImpersonatedClientSid(pipe) ?? NamedPipeClientAccess.UnknownAccount;
                    response = request == null
                        ? ProtectionPipeResponse.Error("Requête refusée")
                        : Dispatch(request, pipe, verified);
                }
                catch (Exception ex) when (!ex.IsFatal())
                {
                    AppLogger.Warn("ProtectionPipeServer", "Requête IPC", ex);
                    response = ProtectionPipeResponse.Error("Requête refusée");
                }

                await WriteResponseAsync(pipe, response, ct, ResponseWriteTimeout).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref _promoted);
                ReleaseClientSlot(account);
            }
        }
        finally
        {
            if (heldSilent)
                EndSilent(account);
            await DisposePipeAsync(pipe).ConfigureAwait(false);
        }
    }

    private async Task WriteResponseAsync(NamedPipeServerStream pipe, ProtectionPipeResponse response, CancellationToken ct, TimeSpan budget)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(response, JsonOptions));
        using var write = CancellationTokenSource.CreateLinkedTokenSource(ct);
        write.CancelAfter(budget);
        try
        {
            await pipe.WriteAsync(bytes, write.Token).ConfigureAwait(false);
            await pipe.FlushAsync(write.Token).ConfigureAwait(false);
            await WaitForClientReadAsync(pipe, write.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Debug("ProtectionPipeServer", "Réponse non lue : " + ex.Message);
        }
    }

    private bool TryBeginSilent(string account)
    {
        lock (_silentByAccount)
        {
            _silentByAccount.TryGetValue(account, out var used);
            if (used >= SilentConnectionsPerAccount)
                return false;
            _silentByAccount[account] = used + 1;
            return true;
        }
    }

    private void EndSilent(string account)
    {
        lock (_silentByAccount)
        {
            if (!_silentByAccount.TryGetValue(account, out var used))
                return;
            if (used <= 1)
                _silentByAccount.Remove(account);
            else
                _silentByAccount[account] = used - 1;
        }
    }

    private void NoteAccountSaturated(string account)
    {
        lock (_silentByAccount)
            _saturatedUntilTicks[account] = DateTime.UtcNow.Ticks + SilentSaturationCooldown.Ticks;
    }

    private bool AccountIsSaturated(string account)
    {
        lock (_silentByAccount)
        {
            _silentByAccount.TryGetValue(account, out var silent);
            _saturatedUntilTicks.TryGetValue(account, out var until);
            return silent >= SilentConnectionsPerAccount || DateTime.UtcNow.Ticks < until;
        }
    }

    private async Task HandleAndDisposeAsync(NamedPipeServerStream pipe, string account, CancellationToken ct)
    {
        try
        {
            await HandleClientAsync(pipe, account, ct).ConfigureAwait(false);
        }
        finally
        {
            await DisposePipeAsync(pipe).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Places d'écoute au total. Deux comptes peuvent chacun tenir leurs places d'analyse
    /// et la marge qui porte le verdict ; l'interface et l'hôte s'y ajoutent.
    /// </summary>
    internal const int MaxConcurrentClients = MaxConcurrentPerAccount * 2 + 8;

    /// <summary>
    /// Connexions d'un compte : les places d'analyse (3 partagées et 8 réservées)
    /// plus une marge pour rendre le verdict sans rejeter la requête avant de la lire.
    /// </summary>
    internal const int MaxConcurrentPerAccount =
        AmsiScanAdmission.SharedPerAccount + AmsiScanAdmission.ReservedProcessesPerAccount + AmsiScanAdmission.VerdictConnections;

    private readonly Dictionary<string, int> _slotsByAccount = new(StringComparer.Ordinal);
    private readonly Dictionary<string, IpcScanRateLimiter> _limitersByAccount = new(StringComparer.Ordinal);

    internal bool TryReserveClientSlot(string account)
    {
        lock (_slotsByAccount)
        {
            _slotsByAccount.TryGetValue(account, out var used);
            // Compte lu sur le PID client avant toute lecture : un PID réutilisé pourrait le
            // faire passer pour SYSTEM. Seul l'hôte lui-même (même PID que le serveur) est exempté.
            var exempt = account is NamedPipeClientAccess.SelfAccount;
            if (!exempt && used >= MaxConcurrentPerAccount)
                return false;
            _slotsByAccount[account] = used + 1;
            return true;
        }
    }

    internal void ReleaseClientSlot(string account)
    {
        lock (_slotsByAccount)
        {
            if (!_slotsByAccount.TryGetValue(account, out var used))
                return;
            if (used <= 1)
                _slotsByAccount.Remove(account);
            else
                _slotsByAccount[account] = used - 1;
        }
    }

    /// <summary>Débit de scan par compte : la moitié du plafond global, pour qu'un compte ne l'épuise pas seul.</summary>
    private IpcScanRateLimiter LimiterFor(string account)
    {
        lock (_limitersByAccount)
        {
            if (!_limitersByAccount.TryGetValue(account, out var limiter))
            {
                limiter = new IpcScanRateLimiter(maxPerMinute: 30, maxConcurrent: 2);
                _limitersByAccount[account] = limiter;
            }

            return limiter;
        }
    }

    private static async Task DisposePipeAsync(NamedPipeServerStream pipe)
    {
        try
        {
            if (pipe.IsConnected)
                pipe.Disconnect();
        }
        catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Debug("ProtectionPipeServer", $"Pipe disconnect: {ex.Message}"); }
        await pipe.DisposeAsync().ConfigureAwait(false);
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, string account, CancellationToken ct)
    {
        ProtectionPipeResponse response;
        try
        {
            // Délai global : un client qui envoie un octet toutes les quelques secondes
            // ne garde pas une des places d'écoute indéfiniment.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(RequestReadTimeout);
            var text = await ProtectionPipeJsonFraming.ReadJsonPayloadAsync(pipe, deadline.Token).ConfigureAwait(false);
            var request = JsonSerializer.Deserialize<ProtectionPipeRequest>(text, JsonOptions)
                ?? throw new InvalidOperationException("Requête IPC vide");
            // Pour la requête elle-même, le compte est relu sur le jeton usurpé du client (pas sur
            // son PID, réutilisable) : il décide du débit de scan et des chemins rendus.
            // L'hôte lui-même (même PID que le serveur, non réutilisable tant qu'il tourne) garde son statut.
            var verified = account == NamedPipeClientAccess.SelfAccount
                ? account
                : NamedPipeClientAccess.GetImpersonatedClientSid(pipe) ?? NamedPipeClientAccess.UnknownAccount;
            response = Dispatch(request, pipe, verified);
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("ProtectionPipeServer", "Requête IPC", ex);
            response = ProtectionPipeResponse.Error("Requête refusée");
        }

        // Un client qui ne lit pas sa réponse, ou qui part avant de la lire, ne fait pas échouer la tâche.
        await WriteResponseAsync(pipe, response, ct, ResponseWriteTimeout).ConfigureAwait(false);
    }

    /// <summary>
    /// <c>Disconnect</c> (DisconnectNamedPipe) jette ce que le client n'a pas encore lu, et
    /// <c>FlushAsync</c> n'attend pas sa lecture : sans cette attente, un client lent recevait
    /// une réponse vide. L'attente reste bornée par <paramref name="ct"/> ; passé ce délai, la
    /// déconnexion débloque <c>WaitForPipeDrain</c>.
    /// </summary>
    private static async Task WaitForClientReadAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        var drain = Task.Run(pipe.WaitForPipeDrain, CancellationToken.None);
        _ = drain.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        var finished = await Task.WhenAny(drain, Task.Delay(Timeout.Infinite, ct)).ConfigureAwait(false);
        if (finished != drain)
            throw new OperationCanceledException(ct);
        try
        {
            await drain.ConfigureAwait(false);
        }
        catch (IOException)
        {
            // Client déjà parti : rien à attendre.
        }
    }

#if OPTISCAN_TEST_HOOKS
    internal static bool ThrowOnNextDispatch { get; set; }

    internal int PromotedNow => Volatile.Read(ref _promoted);

    internal int SilentNow(string account)
    {
        lock (_silentByAccount)
        {
            _silentByAccount.TryGetValue(account, out var used);
            return used;
        }
    }

    internal int SlotsNow(string account)
    {
        lock (_slotsByAccount)
        {
            _slotsByAccount.TryGetValue(account, out var used);
            return used;
        }
    }
#endif

    private ProtectionPipeResponse Dispatch(ProtectionPipeRequest request, NamedPipeServerStream pipe, string account)
    {
#if OPTISCAN_TEST_HOOKS
        if (ThrowOnNextDispatch)
        {
            ThrowOnNextDispatch = false;
            throw new InvalidOperationException("échec injecté dans Dispatch");
        }
#endif

        // Client absent du champ "proto" = client historique (v1). Un client plus récent que le
        // serveur est refusé explicitement plutôt que mal interprété.
        var clientProto = request.ProtocolVersion ?? 1;
        if (clientProto < 1 || clientProto > ProtectionIdentifiers.ProtocolVersion)
            return ProtectionPipeResponse.Error($"Protocole IPC non supporté : {clientProto} (serveur : {ProtectionIdentifiers.ProtocolVersion})");

        switch (request.Operation)
        {
            case ProtectionPipeOperations.Ping:
                return ProtectionPipeResponse.SuccessClean();

            case ProtectionPipeOperations.SetPolicy:
                // Un compte standard peut renforcer la protection (activer) ; la réduire, ou
                // toucher à la quarantaine automatique, exige SYSTEM ou un administrateur élevé.
                // L'interface relance alors une instance élevée (--push-host-policy).
                // Contrôle et écriture sous le même verrou : sinon une requête « renforcer » lue
                // avant la décision d'un administrateur pouvait l'écraser juste après (et rétablir
                // l'ancien réglage de quarantaine automatique).
                lock (PolicyGate)
                {
                    if (!HostPolicyStore.IsStrengtheningOnly(request)
                        && !NamedPipeClientAccess.IsElevatedAdministrator(pipe))
                        return ProtectionPipeResponse.Error("Non autorisé");
                    return HostPolicyStore.TryApply(request);
                }

            case ProtectionPipeOperations.GetStatus:
                return new ProtectionPipeResponse
                {
                    Ok = true,
                    Clean = true,
                    Message = $"clam={_orchestrator.IsClamAvAvailable};yara={_orchestrator.IsYaraAvailable}",
                    StorageUntrusted = ReportStorage(),
                    AmsiDegraded = AmsiDegradedNow(),
                };

            case ProtectionPipeOperations.Shutdown:
                if (!ProtectionPipeShutdownToken.Validate(_shutdownToken, request.AuthToken))
                    return ProtectionPipeResponse.Error("Non autorisé");
                if (_onShutdown != null)
                    _onShutdown();
                else
                {
                    // Sans gestionnaire (tests, hôte local) : seule l'écoute IPC s'arrête. L'hôte du
                    // service passe toujours onShutdown, qui arrête RTP, IPC et conteneur puis quitte.
                    AppLogger.Warn("ProtectionPipeServer", "Arrêt demandé sans gestionnaire : seule l'écoute IPC s'arrête.");
                    _cts?.Cancel();
                }
                return ProtectionPipeResponse.SuccessClean();

            case ProtectionPipeOperations.ScanPath:
                if (!_scanPathEnabled)
                    return ProtectionPipeResponse.Error("Opération non disponible");
                if (string.IsNullOrWhiteSpace(request.Path))
                    return ProtectionPipeResponse.Error("Chemin invalide");
                string fullPath;
                try { fullPath = Path.GetFullPath(request.Path); }
                catch (Exception ignored) when (!ignored.IsFatal()) { return ProtectionPipeResponse.Error("Chemin invalide"); }
                if (QuarantineManager.IsSensitivePath(fullPath))
                    return ProtectionPipeResponse.Error("Chemin refusé");
                // Aucun accès au chemin avec les droits du service (pas même File.Exists) :
                // le fichier est ouvert par le client, et c'est cette poignée qui est scannée.
                return ExecuteScanWithRateLimit(account, () => ScanClientFile(pipe, fullPath));

            case ProtectionPipeOperations.ScanBuffer:
                if (!_scanBufferEnabled)
                    return ProtectionPipeResponse.Error("Opération non disponible");
                if (string.IsNullOrWhiteSpace(request.BufferBase64))
                    return ProtectionPipeResponse.Error("Buffer vide");
                if (request.BufferBase64.Length > MaxScanBufferBase64Length)
                    return ProtectionPipeResponse.Error("Buffer trop volumineux");
                return ScanBufferRequest(account, NamedPipeClientAccess.ReadClientProcess(pipe), request.BufferBase64, request.ContentName);

            case ProtectionPipeOperations.RecentDetections:
            {
                var log = _detections ?? ServiceDetectionLog.Shared;
                var elevated = NamedPipeClientAccess.IsElevatedAdministrator(pipe);
                var items = log.Since(request.SinceSequence ?? 0, account, elevated);
                // Réponse bornée par le cadrage du pipe : les plus récentes seulement.
                if (items.Count > 100)
                    items = items.GetRange(items.Count - 100, 100);
                int? degraded = null;
                try { degraded = _realTimeDegradedFolders?.Invoke(); }
                catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Debug("ProtectionPipeServer", "Santé du temps réel : " + ex.Message); }
                return new ProtectionPipeResponse
                {
                    Ok = true,
                    Detections = items,
                    LatestSequence = log.LatestSequence,
                    RealTimeDegradedFolders = degraded,
                    QuarantineAvailable = _quarantineAdmin?.IsAvailable,
                    StorageUntrusted = ReportStorage(),
                    AmsiDegraded = AmsiDegradedNow(),
                };
            }

            case ProtectionPipeOperations.QuarantineSummary:
                // Nombre et taille seulement : aucun chemin ni nom de fichier d'un autre compte.
                return _quarantineAdmin?.Summary() ?? QuarantineUnavailable();

            case ProtectionPipeOperations.QuarantineList:
            case ProtectionPipeOperations.QuarantineRestore:
            case ProtectionPipeOperations.QuarantineDelete:
            case ProtectionPipeOperations.QuarantinePurge:
                if (_quarantineAdmin == null)
                    return QuarantineUnavailable();
                // Les chemins d'origine concernent tous les comptes de la machine, et restaurer
                // remet un fichier détecté en place : réservé à un administrateur élevé.
                if (!NamedPipeClientAccess.IsElevatedAdministrator(pipe))
                    return ProtectionPipeResponse.Error("Non autorisé");
                return request.Operation switch
                {
                    ProtectionPipeOperations.QuarantineList => _quarantineAdmin.List(),
                    ProtectionPipeOperations.QuarantineDelete => _quarantineAdmin.Delete(request.QuarantineId),
                    ProtectionPipeOperations.QuarantinePurge => _quarantineAdmin.Purge(),
                    _ => _quarantineAdmin.Restore(
                        request.QuarantineId,
                        request.DestinationFolder,
                        path => NamedPipeClientAccess.CreateNewForClient(pipe, path)),
                };

            default:
                return ProtectionPipeResponse.Error($"Opération inconnue : {request.Operation}");
        }
    }

    /// <summary>
    /// Relit l'état du dossier. Un échec ancien est retenté ici : l'interface interroge
    /// le tube sans relancer l'hôte SYSTEM.
    /// </summary>
    private static bool ReportStorage()
    {
        OptiScanProgramData.EnsureTrusted();
        return OptiScanProgramData.StorageUntrusted;
    }

    private static ProtectionPipeResponse QuarantineUnavailable() =>
        ProtectionPipeResponse.Error("Quarantaine du service indisponible");

    private ProtectionPipeResponse ExecuteScanWithRateLimit(string account, Func<ProtectionPipeResponse> scan)
    {
        var exempt = account is NamedPipeClientAccess.SystemAccount or NamedPipeClientAccess.SelfAccount;
        IDisposable? accountLease = null;
        if (!exempt && !LimiterFor(account).TryEnter(out accountLease))
            return ProtectionPipeResponse.Error("Limite de débit atteinte");

        using (accountLease)
        {
            if (!_scanRateLimiter.TryEnter(out var lease))
                return ProtectionPipeResponse.Error("Limite de débit atteinte");

            using (lease)
                return scan();
        }
    }

    private ProtectionPipeResponse ScanClientFile(NamedPipeServerStream pipe, string fullPath)
    {
        using var source = NamedPipeClientAccess.OpenForClient(pipe, fullPath);
        if (source == null)
            return ProtectionPipeResponse.Error("Chemin refusé");
        if (source.Length > ScanStaging.MaxIpcStagedBytes)
            return ProtectionPipeResponse.Error("Fichier trop volumineux pour un scan IPC");

        try
        {
            using var staged = ScanStaging.Stage(source, Path.GetFileName(fullPath));
            return ScanStaged(staged.Path);
        }
        catch (IOException ex)
        {
            AppLogger.Warn("ProtectionPipeServer", "Copie pour scan IPC", ex);
            return ProtectionPipeResponse.Error("Scan impossible");
        }
    }

    private ProtectionPipeResponse ScanStaged(string path)
    {
        var result = _orchestrator.ScanFileAsync(path).GetAwaiter().GetResult();
        if (result.Threats.Count > 0)
        {
            var threat = result.Threats[0];
            return ProtectionPipeResponse.Threat(
                threat.VirusName,
                threat.DetectedBy,
                incomplete: result.Status != Models.ScanStatus.Completed || result.HasCoverageGaps);
        }

        // Seul un scan terminé sans menace peut répondre « propre ».
        if (result.Status != Models.ScanStatus.Completed || result.HasCoverageGaps)
            return ProtectionPipeResponse.Error("Scan incomplet");

        return ProtectionPipeResponse.SuccessClean();
    }

    /// <summary>Point d'entrée des tests : le tube réel passe par <see cref="ScanBufferRequest"/>.</summary>
    internal ProtectionPipeResponse SubmitScanBuffer(string account, AmsiClientProcess process, byte[] bytes, string? contentName) =>
        ScanBufferRequest(account, process, Convert.ToBase64String(bytes), contentName);

    internal AmsiScanAdmission BufferAdmission => _amsi;

    /// <summary>
    /// Analyse d'un contenu transmis par le fournisseur AMSI. Un résultat récent pour le même
    /// contenu est rendu sans nouvelle analyse, et ne consomme pas de place.
    /// Une erreur rend <c>ok=false</c> : le fournisseur laisse passer. Un blocage de débit
    /// du compte lui-même rend <c>AMSI.RateLimit</c>, jamais mis en cache ni journalisé comme menace.
    /// </summary>
    private ProtectionPipeResponse ScanBufferRequest(string account, AmsiClientProcess process, string bufferBase64, string? contentName)
    {
        byte[] bytes;
        try { bytes = Convert.FromBase64String(bufferBase64); }
        catch (FormatException) { return ProtectionPipeResponse.Error("Buffer invalide"); }
        if (bytes.Length == 0)
            return ProtectionPipeResponse.Error("Buffer vide");
        if (bytes.Length > MaxScanBufferBytes)
            return ProtectionPipeResponse.Error("Buffer trop volumineux");

        var name = AmsiContentName(contentName);
        bytes = NormalizeAmsiText(bytes);
        var key = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)) + "|" + Path.GetExtension(name);
        if (TryGetCachedBufferResult(key, out var cached))
            return cached;

        var admission = _amsi.TryAcquire(account, process, AmsiScanAdmission.SlotWait, out var lease);
        if (admission == AmsiAdmission.OwnAccount)
            return NoteAmsiRateLimit();
        if (admission != AmsiAdmission.Admitted)
        {
            NoteAmsiDegraded();
            return ProtectionPipeResponse.Error("Limite de débit atteinte");
        }

        using (lease)
        {
            var response = ScanBuffer(bytes, name);
            if (response.Ok && !response.Incomplete && !IsAmsiRateLimit(response))
                StoreBufferResult(key, response);
            if (response.Ok && !response.Clean && !IsAmsiRateLimit(response))
                AppLogger.Warn("ProtectionPipeServer", "AMSI : contenu bloqué (" + response.ThreatName + ", " + name + ", compte " + account + ")");
            return response;
        }
    }

    private static bool IsAmsiRateLimit(ProtectionPipeResponse response) =>
        response.ThreatName == AmsiScanAdmission.RateLimitThreatName;

    private ProtectionPipeResponse NoteAmsiRateLimit()
    {
        NoteAmsiDegraded();
        return ProtectionPipeResponse.Threat(AmsiScanAdmission.RateLimitThreatName);
    }

    private void NoteAmsiDegraded() =>
        Volatile.Write(ref _amsiDegradedUntilTicks, DateTime.UtcNow.Ticks + TimeSpan.TicksPerMinute);

    private bool AmsiDegradedNow() => DateTime.UtcNow.Ticks < Volatile.Read(ref _amsiDegradedUntilTicks);

    /// <summary>
    /// PowerShell et les hôtes de scripts soumettent leur texte en UTF-16LE. Les signatures ClamAV
    /// et la plupart des règles YARA visent le texte ASCII/UTF-8 : un contenu reconnu comme
    /// UTF-16LE (BOM, ou structure de texte UTF-16LE) est analysé en UTF-8. Tout autre contenu est
    /// analysé tel quel.
    /// </summary>
    internal static byte[] NormalizeAmsiText(byte[] bytes)
    {
        if (bytes.Length < 4)
            return bytes;
        var start = 0;
        var hasBom = bytes[0] == 0xFF && bytes[1] == 0xFE;
        if (hasBom)
            start = 2;
        else if (!LooksLikeUtf16LeText(bytes))
            return bytes;

        var length = bytes.Length - start;
        if (length % 2 != 0)
            length--; // décoder tout sauf le dernier octet
        if (length < 2)
            return bytes;
        var text = new System.Text.UnicodeEncoding(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: false)
            .GetString(bytes, start, length);
        return System.Text.Encoding.UTF8.GetBytes(text);
    }

    private static bool LooksLikeUtf16LeText(byte[] bytes)
    {
        var pairCount = bytes.Length / 2;
        if (pairCount < 2)
            return false;

        const int windowPairs = 256;
        int asciiText = 0;
        int badAscii = 0;
        int zeroLo = 0;
        int badOther = 0;
        int surrogates = 0;
        int sampled = 0;

        Span<int> starts = stackalloc int[5];
        starts[0] = 0;
        starts[1] = Math.Max(0, pairCount / 4 - windowPairs / 2);
        starts[2] = Math.Max(0, pairCount / 2 - windowPairs / 2);
        starts[3] = Math.Max(0, (pairCount * 3) / 4 - windowPairs / 2);
        starts[4] = Math.Max(0, pairCount - windowPairs);

        int lastEnd = 0;
        for (int w = 0; w < starts.Length; w++)
        {
            int startPair = starts[w];
            int endPair = Math.Min(pairCount, startPair + windowPairs);
            if (startPair < lastEnd)
                startPair = lastEnd;
            if (startPair >= endPair)
                continue;
            for (int p = startPair; p < endPair; p++)
            {
                int i = p * 2;
                byte lo = bytes[i];
                byte hi = bytes[i + 1];
                var cu = (char)(lo | (hi << 8));
                if (char.IsSurrogate(cu))
                {
                    // paire (ou moitié) de substitution : unité de texte légitime, jamais U+XX00
                    surrogates++;
                }
                else if (hi == 0)
                {
                    if (lo == 0x09 || lo == 0x0A || lo == 0x0D || (lo >= 0x20 && lo <= 0x7E) || lo >= 0xA0)
                        asciiText++;
                    else
                        badAscii++; // NUL, contrôles C0, DEL, contrôles C1
                }
                else if (lo == 0)
                {
                    zeroLo++; // unité U+XX00, rare dans du texte
                    if (char.IsControl(cu))
                        badOther++;
                }
                else if (char.IsControl(cu))
                {
                    badOther++;
                }
                sampled++;
            }
            lastEnd = endPair;
        }

        if (sampled < 2)
            return false;
        // L'ASCII brut lu comme UTF-16LE ne contient jamais d'octet nul ; un vrai texte UTF-16LE
        // contient des unités ASCII (espace, retour ligne, ponctuation, mots-clés) à octet haut nul.
        // Les surrogates ne sont pas des unités ASCII : la borne porte sur les unités restantes,
        // sinon un court texte UTF-16 contenant une paire coupée serait rejeté.
        var minAscii = Math.Min(4, sampled - surrogates);
        if (asciiText < minAscii)
            return false;
        if ((zeroLo + badAscii) > sampled * 0.10)
            return false;
        if (badOther > sampled * 0.05)
            return false;
        // Soit une part notable d'ASCII, soit un texte quasi propre (préfixe non-latin + commandes ASCII).
        var cleanText = (zeroLo + badAscii) <= sampled * 0.02 && badOther <= sampled * 0.02;
        var ratioOk = asciiText >= sampled * 0.05;
        return ratioOk || cleanText;
    }

    /// <summary>Nom de la copie : seules les extensions envoyées par le fournisseur sont gardées.</summary>
    internal static string AmsiContentName(string? requested) =>
        Path.GetExtension(requested ?? string.Empty).ToLowerInvariant() switch
        {
            ".ps1" => "amsi_content.ps1",
            ".js" => "amsi_content.js",
            ".vbs" => "amsi_content.vbs",
            ".vba" => "amsi_content.vba",
            ".bin" => "amsi_content.bin",
            _ => "amsi_content.txt",
        };

    private bool TryGetCachedBufferResult(string key, out ProtectionPipeResponse response)
    {
        lock (_bufferCache)
        {
            if (_bufferCache.TryGetValue(key, out var entry) && DateTime.UtcNow - entry.At < ScanBufferCacheLifetime)
            {
                response = entry.Response;
                return true;
            }
        }
        response = null!;
        return false;
    }

    private void StoreBufferResult(string key, ProtectionPipeResponse response)
    {
        lock (_bufferCache)
        {
            if (_bufferCache.Count >= ScanBufferCacheCapacity)
            {
                var now = DateTime.UtcNow;
                foreach (var stale in _bufferCache.Where(e => now - e.Value.At >= ScanBufferCacheLifetime).Select(e => e.Key).ToList())
                    _bufferCache.Remove(stale);
                if (_bufferCache.Count >= ScanBufferCacheCapacity)
                    _bufferCache.Clear();
            }
            _bufferCache[key] = (DateTime.UtcNow, response);
        }
    }

    private ProtectionPipeResponse ScanBuffer(byte[] bytes, string contentName)
    {
        try
        {
            using var source = new MemoryStream(bytes, writable: false);
            using var staged = ScanStaging.Stage(source, contentName);
            return ScanStaged(staged.Path);
        }
        catch (IOException ex)
        {
            AppLogger.Warn("ProtectionPipeServer", "Copie pour scan IPC", ex);
            return ProtectionPipeResponse.Error("Scan impossible");
        }
    }

    public void Dispose() => _ = StopAsync();
}
