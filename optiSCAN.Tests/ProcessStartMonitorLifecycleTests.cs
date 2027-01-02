// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using Moq;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Démarrage et arrêt de <see cref="ProcessStartMonitor"/> quand WMI est lent, refuse ou répond
/// après l'arrêt. L'abonnement WMI est remplacé : chaque test choisit quand et comment il répond.
/// </summary>
public sealed class ProcessStartMonitorLifecycleTests : IDisposable
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_psl_" + Guid.NewGuid().ToString("N"));
    private readonly FakeWmi _wmi = new();
    private readonly ProcessStartMonitor _monitor;

    public ProcessStartMonitorLifecycleTests()
    {
        Directory.CreateDirectory(_root);
        _monitor = new ProcessStartMonitor(
            new ScanOrchestrator(new NoClam(), new NoYara()),
            new QuarantineManager(Path.Combine(_root, "q")),
            Mock.Of<INotificationSink>())
        {
            SubscribeForTests = _wmi.Open,
        };
    }

    public void Dispose()
    {
        _wmi.Gate.Set();
        _monitor.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    [Fact]
    public async Task Start_and_stop_return_while_wmi_is_still_answering()
    {
        _wmi.Gate.Reset();

        // Si Start attendait WMI, ce fil resterait bloqué : la porte n'est ouverte qu'après.
        await Task.Run(_monitor.Start).WaitAsync(Limit);
        await _wmi.Entered.WaitAsync(Limit);
        Assert.False(_monitor.IsRunning);
        await Task.Run(_monitor.Stop).WaitAsync(Limit);

        _wmi.Gate.Set();
        await _monitor.PendingWork.WaitAsync(Limit);

        Assert.False(_monitor.IsRunning);
        Assert.Equal(1, _wmi.Opened);
        Assert.Equal(0, _wmi.Active);
    }

    [Fact]
    public async Task Stop_then_start_during_a_slow_subscription_keeps_a_single_one()
    {
        _wmi.Gate.Reset();
        _monitor.Start();
        await _wmi.Entered.WaitAsync(Limit);

        _monitor.Stop();
        _monitor.Start();
        _wmi.Gate.Set();
        await _monitor.PendingWork.WaitAsync(Limit);

        Assert.True(_monitor.IsRunning);
        Assert.True(_monitor.UsesStartTrace);
        Assert.Equal(1, _wmi.Opened);
        Assert.Equal(1, _wmi.Active);
    }

    [Fact]
    public async Task Refused_trace_falls_back_to_polling()
    {
        _wmi.Refuse = query => query == ProcessStartMonitor.TraceQuery;

        _monitor.Start();
        await _monitor.PendingWork.WaitAsync(Limit);

        Assert.True(_monitor.IsRunning);
        Assert.False(_monitor.UsesStartTrace);
        Assert.Equal([ProcessStartMonitor.TraceQuery, ProcessStartMonitor.PollingQuery], _wmi.Queries);
    }

    [Fact]
    public async Task Stop_during_the_refused_trace_skips_the_polling_subscription()
    {
        _wmi.Refuse = _ => true;
        _wmi.Gate.Reset();
        _monitor.Start();
        await _wmi.Entered.WaitAsync(Limit);

        _monitor.Stop();
        _wmi.Gate.Set();
        await _monitor.PendingWork.WaitAsync(Limit);

        Assert.Equal([ProcessStartMonitor.TraceQuery], _wmi.Queries);
        Assert.False(_monitor.IsRunning);
    }

    [Fact]
    public async Task Refused_subscription_is_retried_by_the_next_start_only()
    {
        _wmi.Refuse = _ => true;
        _monitor.Start();
        await _monitor.PendingWork.WaitAsync(Limit);
        Assert.False(_monitor.IsRunning);
        Assert.Equal(2, _wmi.Queries.Count);

        _wmi.Refuse = null;
        _monitor.Start();
        await _monitor.PendingWork.WaitAsync(Limit);

        Assert.True(_monitor.IsRunning);
        Assert.Equal(1, _wmi.Active);
    }

    [Fact]
    public async Task Start_requested_again_during_a_failing_attempt_is_not_lost()
    {
        _wmi.Refuse = _ => true;
        _wmi.Gate.Reset();
        _monitor.Start();
        await _wmi.Entered.WaitAsync(Limit);

        _monitor.Stop();
        _monitor.Start();
        _wmi.AfterRefusal = () => _wmi.Refuse = null;
        _wmi.Gate.Set();
        await _monitor.PendingWork.WaitAsync(Limit);

        Assert.True(_monitor.IsRunning);
        Assert.Equal(1, _wmi.Active);
    }

    [Fact]
    public async Task Dispose_does_not_wait_for_a_stuck_wmi_and_releases_it_later()
    {
        _wmi.Gate.Reset();
        _monitor.Start();
        await _wmi.Entered.WaitAsync(Limit);

        var clock = Stopwatch.StartNew();
        await Task.Run(_monitor.Dispose).WaitAsync(Limit);
        Assert.True(clock.Elapsed < Limit);
        var pending = _monitor.PendingWork;
        Assert.False(pending.IsCompleted);

        _monitor.Start();
        _wmi.Gate.Set();
        await pending.WaitAsync(Limit);

        Assert.False(_monitor.IsRunning);
        Assert.Equal(1, _wmi.Opened);
        Assert.Equal(0, _wmi.Active);
    }

    [Fact]
    public async Task Failing_release_does_not_prevent_a_new_start()
    {
        _wmi.ThrowOnRelease = true;
        _monitor.Start();
        await _monitor.PendingWork.WaitAsync(Limit);
        _monitor.Stop();
        await _monitor.PendingWork.WaitAsync(Limit);

        _monitor.Start();
        await _monitor.PendingWork.WaitAsync(Limit);

        Assert.True(_monitor.IsRunning);
        Assert.Equal(2, _wmi.Opened);
    }

    [Fact]
    public async Task Concurrent_starts_and_stops_never_hold_two_subscriptions()
    {
        var calls = Enumerable.Range(0, 400)
            .Select(i => Task.Run(i % 2 == 0 ? _monitor.Start : _monitor.Stop))
            .ToArray();
        await Task.WhenAll(calls).WaitAsync(Limit);

        _monitor.Start();
        await _monitor.PendingWork.WaitAsync(Limit);
        Assert.True(_monitor.IsRunning);
        Assert.Equal(1, _wmi.Active);

        _monitor.Stop();
        await _monitor.PendingWork.WaitAsync(Limit);
        Assert.Equal(0, _wmi.Active);
        Assert.Equal(1, _wmi.MaxActive);
    }

    private sealed class FakeWmi
    {
        private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _sync = new();

        public ManualResetEventSlim Gate { get; } = new(initialState: true);
        public Task Entered => _entered.Task;
        public Func<string, bool>? Refuse { get; set; }
        public Action? AfterRefusal { get; set; }
        public bool ThrowOnRelease { get; set; }
        public ConcurrentQueue<string> Queries { get; } = new();
        public int Opened { get; private set; }
        public int Active { get; private set; }
        public int MaxActive { get; private set; }

        public IDisposable Open(string query)
        {
            Queries.Enqueue(query);
            _entered.TrySetResult();
            Gate.Wait();
            if (Refuse?.Invoke(query) == true)
            {
                AfterRefusal?.Invoke();
                throw new UnauthorizedAccessException("abonnement refusé par le test");
            }

            lock (_sync)
            {
                Opened++;
                Active++;
                MaxActive = Math.Max(MaxActive, Active);
            }
            return new Watch(this);
        }

        private sealed class Watch(FakeWmi owner) : IDisposable
        {
            public void Dispose()
            {
                lock (owner._sync)
                    owner.Active--;
                if (owner.ThrowOnRelease)
                    throw new InvalidOperationException("libération refusée par le test");
            }
        }
    }

    private sealed class NoClam : IClamAvOrchestratorBackend
    {
        public bool IsClamAvInstalled() => false;
        public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Status = ScanStatus.Completed, TargetPath = filePath, FilesScanned = 1 });
        public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Status = ScanStatus.Completed, TargetPath = folderPath });
        public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Status = ScanStatus.Completed, TargetPath = targetPath, FilesScanned = files.Count });
    }

    private sealed class NoYara : IYaraOrchestratorBackend
    {
        public bool IsAvailable => false;
        public int RulesCount => 0;
        public Task<List<YaraMatch>> ScanFileAsync(string filePath, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFolderAsync(string folderPath, IProgress<string>? progress = null, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFilesAsync(IReadOnlyList<string> files, IProgress<string>? progress = null, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
    }
}
