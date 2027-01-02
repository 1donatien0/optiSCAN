// SPDX-License-Identifier: GPL-3.0-or-later
using Moq;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Démarrage, arrêt et recherche de lecteurs de <see cref="RemovableDriveScanService"/> quand WMI est
/// lent. WMI est remplacé : aucun lecteur réel n'est lu et rien n'est analysé.
/// </summary>
public sealed class RemovableDriveScanLifecycleTests : IDisposable
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_usl_" + Guid.NewGuid().ToString("N"));
    private readonly ManualResetEventSlim _gate = new(initialState: true);
    private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly RemovableDriveScanService _service;
    private IReadOnlyList<string> _mounted = [];
    private IReadOnlyList<string> _ready = [];
    private int _opened;
    private int _released;

    public RemovableDriveScanLifecycleTests()
    {
        Directory.CreateDirectory(_root);
        var preferences = new UserPreferences { RemovableDriveScanEnabled = false };
        _service = new RemovableDriveScanService(
            new ScanOrchestrator(new NoClam(), new NoYara()),
            new QuarantineManager(Path.Combine(_root, "q")),
            Mock.Of<INotificationSink>(),
            new ScanLogManager(Path.Combine(_root, "logs")),
            Mock.Of<IUiEventBus>(),
            new FixedPreferences(preferences))
        {
            MountedRootsForTests = () => _mounted,
            ReadyRootsForTests = () =>
            {
                _entered.TrySetResult();
                _gate.Wait();
                return _ready;
            },
            OpenVolumeWatchForTests = () =>
            {
                Interlocked.Increment(ref _opened);
                return new Watch(() => Interlocked.Increment(ref _released));
            },
        };
    }

    public void Dispose()
    {
        _gate.Set();
        _service.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    [Fact]
    public async Task Start_and_stop_return_while_wmi_is_still_answering()
    {
        _gate.Reset();

        await Task.Run(_service.Start).WaitAsync(Limit);
        await _entered.Task.WaitAsync(Limit);
        var startup = _service.PendingWork;
        await Task.Run(_service.Stop).WaitAsync(Limit);
        Assert.False(startup.IsCompleted);

        _gate.Set();
        await startup.WaitAsync(Limit);

        // Démarrage abandonné : aucun abonnement n'a été demandé après l'arrêt.
        Assert.Equal(0, _opened);
    }

    [Fact]
    public async Task Stop_releases_the_subscription_and_start_opens_a_new_one()
    {
        _service.Start();
        _service.Start();
        await _service.PendingWork.WaitAsync(Limit);
        Assert.Equal(1, _opened);

        _service.Stop();
        await _service.PendingWork.WaitAsync(Limit);
        Assert.Equal(1, _released);

        _service.Start();
        await _service.PendingWork.WaitAsync(Limit);
        Assert.Equal(2, _opened);
        Assert.Equal(1, _released);
    }

    [Fact]
    public async Task Stop_during_the_subscription_releases_it_when_it_answers()
    {
        var subscribing = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var answer = new ManualResetEventSlim();
        _service.OpenVolumeWatchForTests = () =>
        {
            subscribing.TrySetResult();
            answer.Wait();
            return new Watch(() => Interlocked.Increment(ref _released));
        };
        _service.Start();
        await subscribing.Task.WaitAsync(Limit);
        var startup = _service.PendingWork;

        await Task.Run(_service.Stop).WaitAsync(Limit);
        answer.Set();
        await startup.WaitAsync(Limit);

        Assert.Equal(1, _released);
    }

    [Fact]
    public async Task Refused_subscription_keeps_polling_available()
    {
        _mounted = [@"E:\"];
        _ready = [@"E:\"];
        _service.OpenVolumeWatchForTests = () => throw new UnauthorizedAccessException("refus du test");

        _service.Start();
        await _service.PendingWork.WaitAsync(Limit);
        _ready = [@"E:\", @"F:\"];

        Assert.Equal([@"F:\"], _service.ClaimNewRoots());
    }

    [Fact]
    public async Task Drive_plugged_while_startup_waits_for_wmi_is_still_scanned()
    {
        _mounted = [@"C:\", @"E:\"];
        _ready = [@"e:\", @"F:\"]; // F: branché après la liste des lettres, avant la réponse de WMI

        _service.Start();
        await _service.PendingWork.WaitAsync(Limit);

        Assert.Equal([@"F:\"], _service.ClaimNewRoots());
        Assert.Empty(_service.ClaimNewRoots());
    }

    [Fact]
    public async Task Failure_while_listing_drives_does_not_prevent_the_start()
    {
        _service.MountedRootsForTests = () => throw new IOException("lecteurs illisibles");
        _ready = [@"E:\"];

        _service.Start();
        await _service.PendingWork.WaitAsync(Limit);

        Assert.Equal(1, _opened);
        // Dans le doute, le lecteur n'est pas supposé connu : il sera analysé.
        Assert.Equal([@"E:\"], _service.ClaimNewRoots());
    }

    [Fact]
    public async Task Only_one_slow_search_runs_at_a_time()
    {
        _ready = [@"E:\"];
        _gate.Reset();
        var first = Task.Run(_service.ClaimNewRoots);
        await _entered.Task.WaitAsync(Limit);

        Assert.Empty(await Task.Run(_service.ClaimNewRoots).WaitAsync(Limit));

        _gate.Set();
        Assert.Equal([@"E:\"], await first.WaitAsync(Limit));
    }

    [Fact]
    public async Task Drive_removed_during_a_search_is_claimed_again_when_it_returns()
    {
        _ready = [@"E:\"];
        Assert.Equal([@"E:\"], _service.ClaimNewRoots());

        _gate.Reset();
        _ready = [@"E:\"];
        var searching = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _service.ReadyRootsForTests = () =>
        {
            searching.TrySetResult();
            _gate.Wait();
            return _ready;
        };
        var stale = Task.Run(_service.ClaimNewRoots);
        await searching.Task.WaitAsync(Limit);
        await Task.Run(() => _service.ForgetRoot(@"E:\")).WaitAsync(Limit);
        _gate.Set();

        Assert.Empty(await stale.WaitAsync(Limit));
        Assert.Equal([@"E:\"], _service.ClaimNewRoots());
    }

    [Fact]
    public async Task Failing_search_does_not_block_the_next_one()
    {
        _service.ReadyRootsForTests = () => throw new IOException("recherche impossible");
        Assert.Throws<IOException>(() => _service.ClaimNewRoots());

        _service.ReadyRootsForTests = () => [@"E:\"];
        Assert.Equal([@"E:\"], await Task.Run(_service.ClaimNewRoots).WaitAsync(Limit));
    }

    private sealed class FixedPreferences(UserPreferences current) : IUserPreferencesAccessor
    {
        public UserPreferences Current { get; } = current;
    }

    private sealed class Watch(Action onDispose) : IDisposable
    {
        public void Dispose() => onDispose();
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
