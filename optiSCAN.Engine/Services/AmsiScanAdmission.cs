// SPDX-License-Identifier: GPL-3.0-or-later
namespace optiSCAN.Services;

/// <summary>Processus client du tube : le PID seul est réattribué, l'heure de création non.</summary>
internal readonly record struct AmsiClientProcess(uint Pid, long CreationTimeUtcTicks);

/// <summary>Issue d'une demande de place d'analyse AMSI.</summary>
internal enum AmsiAdmission
{
    /// <summary>Une place est prise ; l'appelant doit libérer le jeton.</summary>
    Admitted,

    /// <summary>Le compte du demandeur occupe déjà son débit : la réponse bloque ce contenu.</summary>
    OwnAccount,

    /// <summary>La limite globale est tenue par d'autres comptes : le contenu passe, sans blocage.</summary>
    Foreign,
}

/// <summary>
/// Places d'analyse <c>scan_buffer</c>. Un compte a trois places partagées et une place
/// réservée par processus (huit processus). La limite globale laisse au moins une place
/// à chaque compte : elle ne peut pas faire bloquer les scripts d'un autre.
/// </summary>
internal sealed class AmsiScanAdmission
{
    internal const int SharedPerAccount = 3;
    internal const int ReservedProcessesPerAccount = 8;
    internal const int PerAccountPerMinute = 600;
    internal const int GlobalSharedConcurrent = 6;
    internal const int GlobalPerMinute = 1200;
    internal const int ReservedGlobalPerMinute = 60;

    /// <summary>Connexions qui ne font que porter le verdict, au-delà des places d'analyse.</summary>
    internal const int VerdictConnections = 4;

    internal static readonly TimeSpan SlotWait = TimeSpan.FromMilliseconds(400);
    internal const string RateLimitThreatName = "AMSI.RateLimit";

#if OPTISCAN_TEST_HOOKS
    /// <summary>
    /// Appelé sous le verrou, juste avant l'attente d'une place. Le rappel ne doit pas
    /// reprendre ce verrou. Les tests le remettent à null.
    /// </summary>
    internal Action? BeforeSlotWait { get; set; }
#endif

    private readonly int _sharedPerAccount;
    private readonly int _reservedProcesses;
    private readonly int _perMinute;
    private readonly int _globalSharedMax;
    private readonly int _globalPerMinute;
    private readonly int _reservedGlobalPerMinute;
    private readonly object _gate = new();
    private readonly Dictionary<string, AccountHold> _accounts = new(StringComparer.Ordinal);
    private int _globalShared;
    private readonly Queue<long> _globalMinutes = new();

    internal AmsiScanAdmission()
        : this(SharedPerAccount, ReservedProcessesPerAccount, PerAccountPerMinute, GlobalSharedConcurrent, GlobalPerMinute, ReservedGlobalPerMinute)
    {
    }

    internal AmsiScanAdmission(
        int sharedPerAccount,
        int reservedProcesses,
        int perMinute,
        int globalShared,
        int globalPerMinute,
        int reservedGlobalPerMinute)
    {
        _sharedPerAccount = Math.Max(1, sharedPerAccount);
        _reservedProcesses = Math.Max(1, reservedProcesses);
        _perMinute = Math.Max(1, perMinute);
        _globalSharedMax = Math.Max(1, globalShared);
        _globalPerMinute = Math.Max(1, globalPerMinute);
        _reservedGlobalPerMinute = Math.Max(1, reservedGlobalPerMinute);
    }

    internal AmsiAdmission TryAcquire(string account, AmsiClientProcess process, TimeSpan wait, out IDisposable? lease)
    {
        if (account is NamedPipeClientAccess.SystemAccount or NamedPipeClientAccess.SelfAccount)
        {
            lease = NoopLease.Instance;
            return AmsiAdmission.Admitted;
        }

        var deadline = Environment.TickCount64 + (long)wait.TotalMilliseconds;
        lock (_gate)
        {
            while (true)
            {
                var take = TryTake(account, process, out lease);
                if (take == AmsiAdmission.Admitted)
                    return take;
                if (take == AmsiAdmission.OwnAccount && AccountMinuteExhausted(account))
                    return take;

                var left = deadline - Environment.TickCount64;
                if (left <= 0)
                    return take;
#if OPTISCAN_TEST_HOOKS
                var beforeWait = BeforeSlotWait;
                BeforeSlotWait = null;
                beforeWait?.Invoke();
#endif
                Monitor.Wait(_gate, (int)Math.Min(left, int.MaxValue));
            }
        }
    }

    private AmsiAdmission TryTake(string account, AmsiClientProcess process, out IDisposable? lease)
    {
        lease = null;
        var state = State(account);
        var now = DateTime.UtcNow.Ticks;
        Prune(state.Minutes, now);
        if (state.Minutes.Count >= _perMinute)
            return AmsiAdmission.OwnAccount;

        if (!TryTakeAccountSlot(state, process, out var processReserved, out var accountShared))
            return AmsiAdmission.OwnAccount;

        if (!TryTakeGlobal(state, now, out var globalShared, out var globalReserved, out var foreign))
        {
            GiveBackAccountSlot(state, process, processReserved, accountShared);
            return foreign ? AmsiAdmission.Foreign : AmsiAdmission.OwnAccount;
        }

        state.Minutes.Enqueue(now);
        lease = new Hold(this, account, process, processReserved, accountShared, globalShared, globalReserved);
        return AmsiAdmission.Admitted;
    }

    private bool AccountMinuteExhausted(string account)
    {
        var state = State(account);
        Prune(state.Minutes, DateTime.UtcNow.Ticks);
        return state.Minutes.Count >= _perMinute;
    }

    private bool TryTakeAccountSlot(AccountHold state, AmsiClientProcess process, out bool processReserved, out bool accountShared)
    {
        processReserved = false;
        accountShared = false;
        state.InFlight.TryGetValue(process, out var held);
        var alreadyHere = held.Reserved > 0 || held.Shared > 0;
        if (!alreadyHere && state.ReservedProcessCount < _reservedProcesses)
        {
            held.Reserved = 1;
            state.InFlight[process] = held;
            processReserved = true;
            return true;
        }

        if (state.Shared >= _sharedPerAccount)
            return false;

        held.Shared++;
        state.InFlight[process] = held;
        state.Shared++;
        accountShared = true;
        return true;
    }

    private bool TryTakeGlobal(AccountHold state, long now, out bool globalShared, out bool globalReserved, out bool foreign)
    {
        globalShared = false;
        globalReserved = false;
        foreign = false;
        Prune(_globalMinutes, now);
        Prune(state.ReservedMinutes, now);

        var sharedMinute = _globalMinutes.Count < _globalPerMinute;
        var reservedMinute = state.ReservedMinutes.Count < _reservedGlobalPerMinute;
        if (!sharedMinute && !reservedMinute)
        {
            // Le plafond du compte est déjà vérifié : ce qui reste est tenu par les autres.
            foreign = true;
            return false;
        }

        if (_globalShared < _globalSharedMax && sharedMinute)
        {
            _globalShared++;
            state.GlobalSharedHeld++;
            _globalMinutes.Enqueue(now);
            globalShared = true;
            return true;
        }

        if (!state.GlobalReserveHeld && reservedMinute)
        {
            state.GlobalReserveHeld = true;
            state.ReservedMinutes.Enqueue(now);
            globalReserved = true;
            return true;
        }

        // La place partagée globale est pleine. Si c'est ce compte qui la tient, son propre
        // budget (places réservées et partagées) autorise encore l'analyse.
        if (_globalShared - state.GlobalSharedHeld <= 0)
            return true;

        foreign = true;
        return false;
    }

    private void Release(Hold hold)
    {
        lock (_gate)
        {
            if (_accounts.TryGetValue(hold.Account, out var state))
            {
                GiveBackAccountSlot(state, hold.Process, hold.ProcessReserved, hold.AccountShared);
                if (hold.GlobalShared)
                {
                    state.GlobalSharedHeld = Math.Max(0, state.GlobalSharedHeld - 1);
                    _globalShared = Math.Max(0, _globalShared - 1);
                }

                if (hold.GlobalReserved)
                    state.GlobalReserveHeld = false;

                if (state.IsIdle)
                    _accounts.Remove(hold.Account);
            }

            Monitor.PulseAll(_gate);
        }
    }

    private static void GiveBackAccountSlot(AccountHold state, AmsiClientProcess process, bool processReserved, bool accountShared)
    {
        if (!state.InFlight.TryGetValue(process, out var held))
            return;
        if (processReserved)
            held.Reserved = 0;
        if (accountShared && held.Shared > 0)
        {
            held.Shared--;
            state.Shared = Math.Max(0, state.Shared - 1);
        }

        if (held.Reserved == 0 && held.Shared == 0)
            state.InFlight.Remove(process);
        else
            state.InFlight[process] = held;
    }

    private AccountHold State(string account)
    {
        if (!_accounts.TryGetValue(account, out var state))
        {
            state = new AccountHold();
            _accounts[account] = state;
        }

        return state;
    }

    private static void Prune(Queue<long> stamps, long now)
    {
        var cutoff = now - TimeSpan.TicksPerMinute;
        while (stamps.Count > 0 && stamps.Peek() < cutoff)
            stamps.Dequeue();
    }

    private struct ProcessHold
    {
        public int Reserved;
        public int Shared;
    }

    private sealed class AccountHold
    {
        public int Shared;
        public int ReservedProcessCount => InFlight.Count(static pair => pair.Value.Reserved > 0);
        public readonly Dictionary<AmsiClientProcess, ProcessHold> InFlight = new();
        public readonly Queue<long> Minutes = new();
        public readonly Queue<long> ReservedMinutes = new();
        public int GlobalSharedHeld;
        public bool GlobalReserveHeld;

        public bool IsIdle =>
            Shared == 0
            && InFlight.Count == 0
            && Minutes.Count == 0
            && ReservedMinutes.Count == 0
            && GlobalSharedHeld == 0
            && !GlobalReserveHeld;
    }

    private sealed class Hold(
        AmsiScanAdmission owner,
        string account,
        AmsiClientProcess process,
        bool processReserved,
        bool accountShared,
        bool globalShared,
        bool globalReserved) : IDisposable
    {
        public string Account { get; } = account;
        public AmsiClientProcess Process { get; } = process;
        public bool ProcessReserved { get; } = processReserved;
        public bool AccountShared { get; } = accountShared;
        public bool GlobalShared { get; } = globalShared;
        public bool GlobalReserved { get; } = globalReserved;
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            owner.Release(this);
        }
    }

    private sealed class NoopLease : IDisposable
    {
        internal static readonly NoopLease Instance = new();
        public void Dispose() { }
    }
}
