// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.AccessControl;
using System.Security.Principal;
using optiSCAN.Models;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

[Collection(nameof(FreshclamUpdaterTests))]
public sealed class StorageFreshclamCoverageTests : IDisposable
{
    private readonly string _root;

    public StorageFreshclamCoverageTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "optiscan_store_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void ProgramData_trust_rejects_user_owned_temp_entries()
    {
        var dir = Path.Combine(_root, "user-dir");
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "note.txt");
        File.WriteAllText(file, "x");
        // Un jeton élevé crée le dossier au nom des Administrateurs.
        AssignCurrentUserOwner(dir, isDirectory: true);
        AssignCurrentUserOwner(file, isDirectory: false);

        Assert.False(OptiScanProgramData.IsTrustedOwner(dir));
        Assert.False(OptiScanProgramData.IsTrustedOwner(Path.Combine(_root, "missing")));
        Assert.False(OptiScanProgramData.IsTrustedFile(Path.Combine(_root, "absent.json")));
        Assert.False(OptiScanProgramData.IsTrustedFile(file));
        Assert.False(OptiScanProgramData.IsTrustedFileStrict(file));
        Assert.False(OptiScanProgramData.IsTrustedFileStrict(Path.Combine(_root, "absent.json")));
        Assert.False(OptiScanProgramData.IsTrustedEntry(dir, isDirectory: true));
        Assert.False(string.IsNullOrWhiteSpace(OptiScanProgramData.DirectoryPath));
        _ = OptiScanProgramData.StorageUntrusted;
    }

    [Fact]
    public void Storage_retry_delay_doubles_until_the_cap()
    {
        Assert.Equal(StorageRetry.InitialDelay, StorageRetry.DelayAfterFailure(0));
        Assert.Equal(StorageRetry.InitialDelay, StorageRetry.DelayAfterFailure(1));
        Assert.Equal(TimeSpan.FromMinutes(2), StorageRetry.DelayAfterFailure(2));
        Assert.Equal(StorageRetry.MaxDelay, StorageRetry.DelayAfterFailure(8));
        Assert.Equal(StorageRetry.MaxDelay, StorageRetry.DelayAfterFailure(20));
    }

    [Fact]
    public async Task Freshclam_reads_a_local_database_header_and_ignores_a_missing_cert()
    {
        using var isolation = new FreshclamDatabaseIsolation(_root);
        if (isolation.OwnsExclusiveDatabase)
        {
            File.WriteAllText(
                Path.Combine(isolation.DatabaseDir, "daily.cvd"),
                "ClamAV-VDB:build:27777:1:90:abcdef:sig:builder:1");
        }

        var updater = new FreshclamUpdater(_root);
        Assert.False(updater.IsUpdating);
        Assert.False(string.IsNullOrWhiteSpace(updater.DatabaseVersion));
        var version = await updater.GetLocalDatabaseVersionAsync();
        Assert.False(string.IsNullOrWhiteSpace(version));
        if (isolation.OwnsExclusiveDatabase)
            Assert.Equal("27777", version);
        _ = updater.GetLastSignatureChangeDisplay();

        updater.CancelUpdate();
        Assert.False(FreshclamUpdater.IsPinnedRootCert(Path.Combine(_root, "missing.crt")));
        var huge = Path.Combine(_root, "huge.crt");
        File.WriteAllBytes(huge, new byte[70 * 1024]);
        Assert.False(FreshclamUpdater.IsPinnedRootCert(huge));

        var empty = new FreshclamUpdater(Path.Combine(_root, "empty-clam"));
        Assert.False(string.IsNullOrWhiteSpace(empty.GetLastSignatureChangeDisplay()));
        Assert.False(string.IsNullOrWhiteSpace(await empty.GetLocalDatabaseVersionAsync()));
    }

    [Fact]
    public async Task Protection_host_stop_before_start_and_retention_are_safe()
    {
        var deps = new HostDeps(_root);
        var host = new ProtectionServiceHost(deps, onShutdownRequested: null, enablePlatformIntegration: false);
        await host.StopAsync();
        Assert.Equal(0, host.ApplyQuarantineRetention());
        host.Start();
        Assert.Equal(0, host.ApplyQuarantineRetention());
        host.Dispose();
        await host.StopAsync();
    }

    private sealed class HostDeps : IProtectionServiceHostDependencies
    {
        public HostDeps(string root)
        {
            var orchestrator = new ScanOrchestrator(new FakeClam(), new FakeYara());
            Quarantine = new QuarantineManager(Path.Combine(root, "q"));
            Logger = new ScanLogManager(Path.Combine(root, "logs"));
            var notifications = new NotificationService();
            RealTimeProtection = new RealTimeProtection(orchestrator, Quarantine, notifications);
            ProcessStartMonitor = new ProcessStartMonitor(orchestrator, Quarantine, notifications, () => RealTimeProtection.IsPaused);
            RemovableDriveScan = new RemovableDriveScanService(orchestrator, Quarantine, notifications, Logger, new UiEventBus());
            Orchestrator = orchestrator;
            CloudThreatIntel = new CloudThreatIntelService(new FakeReputation());
        }

        public RealTimeProtection RealTimeProtection { get; }
        public ProcessStartMonitor ProcessStartMonitor { get; }
        public RemovableDriveScanService RemovableDriveScan { get; }
        public IExclusionSettingsAccessor ExclusionSettingsAccessor { get; } = new DefaultExclusionSettingsAccessor();
        public IUserPreferencesAccessor UserPreferencesAccessor { get; } = new DefaultUserPreferencesAccessor();
        public ScanOrchestrator Orchestrator { get; }
        public QuarantineManager Quarantine { get; }
        public ScanLogManager Logger { get; }
        public CloudThreatIntelService CloudThreatIntel { get; }
        public void ApplyPreferencesOnStartup() { }
        public void ApplyHostPreferences() { }
        public void Shutdown() { }
    }

    private sealed class FakeClam : IClamAvOrchestratorBackend
    {
        public bool IsClamAvInstalled() => true;
        public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Status = ScanStatus.Completed, TargetPath = filePath });
        public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Status = ScanStatus.Completed, TargetPath = folderPath });
        public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Status = ScanStatus.Completed, TargetPath = targetPath, FilesScanned = files.Count });
    }

    private sealed class FakeYara : IYaraOrchestratorBackend
    {
        public bool IsAvailable => true;
        public int RulesCount => 1;
        public Task<List<YaraMatch>> ScanFileAsync(string filePath, CancellationToken ct = default) =>
            Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFolderAsync(string folderPath, IProgress<string>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFilesAsync(IReadOnlyList<string> files, IProgress<string>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new List<YaraMatch>());
    }

    private sealed class FakeReputation : IThreatReputationService
    {
        public Task<ThreatReputationService.ReputationResult> LookupFileAsync(string filePath, CancellationToken ct = default) =>
            Task.FromResult(new ThreatReputationService.ReputationResult());
    }

    private static void AssignCurrentUserOwner(string path, bool isDirectory)
    {
        var user = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("SID utilisateur introuvable.");
        if (isDirectory)
        {
            var info = new DirectoryInfo(path);
            var security = info.GetAccessControl();
            security.SetOwner(user);
            info.SetAccessControl(security);
            return;
        }

        var file = new FileInfo(path);
        var fileSecurity = file.GetAccessControl();
        fileSecurity.SetOwner(user);
        file.SetAccessControl(fileSecurity);
    }
}
