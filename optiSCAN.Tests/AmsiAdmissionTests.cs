// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>Débit AMSI : la saturation du compte bloque, celle des autres non.</summary>
public sealed class AmsiAdmissionTests
{
    private const string AccountA = "S-1-5-21-1-2-3-1001";
    private const string AccountB = "S-1-5-21-1-2-3-1002";

    [Fact]
    public void A_fifth_connection_is_not_rejected_busy()
    {
        var server = new ProtectionPipeServer(
            new ScanOrchestrator(new CleanClam(), new CleanYara()),
            "optiSCAN_AmsiSlots_" + Guid.NewGuid().ToString("N"));
        for (var i = 0; i < 4; i++)
            Assert.True(server.TryReserveClientSlot(AccountA));

        Assert.True(server.TryReserveClientSlot(AccountA));
        var response = server.SubmitScanBuffer(AccountA, new AmsiClientProcess(7, 1), "Get-Date"u8.ToArray(), "amsi_content.ps1");
        Assert.True(response.Ok, response.Message);
        Assert.NotEqual("Trop de requêtes simultanées pour ce compte", response.Message);
        Assert.True(
            ProtectionPipeServer.MaxConcurrentPerAccount
            >= AmsiScanAdmission.SharedPerAccount + AmsiScanAdmission.ReservedProcessesPerAccount);
    }

    [Fact]
    public void Ninth_process_is_blocked_when_the_account_holds_every_slot()
    {
        var admission = new AmsiScanAdmission();
        var held = HoldEverySlot(admission, AccountA);
        try
        {
            var ninth = admission.TryAcquire(AccountA, new AmsiClientProcess(900, 1), TimeSpan.Zero, out var lease);
            Assert.Equal(AmsiAdmission.OwnAccount, ninth);
            Assert.Null(lease);
        }
        finally
        {
            Release(held);
        }
    }

    [Fact]
    public void Another_account_is_not_blocked_when_the_global_pool_is_full()
    {
        var admission = new AmsiScanAdmission();
        var held = new List<IDisposable>();
        try
        {
            for (var i = 0; i < AmsiScanAdmission.GlobalSharedConcurrent; i++)
            {
                var taken = admission.TryAcquire(AccountA, new AmsiClientProcess((uint)(20 + i), 1), TimeSpan.Zero, out var lease);
                Assert.Equal(AmsiAdmission.Admitted, taken);
                held.Add(lease!);
            }

            var first = admission.TryAcquire(AccountB, new AmsiClientProcess(30, 1), TimeSpan.Zero, out var reserved);
            Assert.Equal(AmsiAdmission.Admitted, first);
            held.Add(reserved!);

            var extra = admission.TryAcquire(AccountB, new AmsiClientProcess(30, 1), TimeSpan.Zero, out var blocked);
            Assert.Equal(AmsiAdmission.Foreign, extra);
            Assert.Null(blocked);
        }
        finally
        {
            Release(held);
        }
    }

    [Fact]
    public void A_reused_pid_does_not_inherit_the_previous_process_slot()
    {
        var admission = new AmsiScanAdmission();
        var held = new List<IDisposable>();
        try
        {
            for (var i = 0; i < AmsiScanAdmission.SharedPerAccount; i++)
            {
                var process = new AmsiClientProcess((uint)(40 + i), 1);
                Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(AccountA, process, TimeSpan.Zero, out var reserved));
                held.Add(reserved!);
                Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(AccountA, process, TimeSpan.Zero, out var shared));
                held.Add(shared!);
            }

            var previous = new AmsiClientProcess(42, 1000);
            Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(AccountA, previous, TimeSpan.Zero, out var oldLease));
            held.Add(oldLease!);

            var reused = admission.TryAcquire(AccountA, new AmsiClientProcess(42, 2000), TimeSpan.Zero, out var fresh);
            Assert.Equal(AmsiAdmission.Admitted, reused);
            fresh!.Dispose();
        }
        finally
        {
            Release(held);
        }
    }

    [Fact]
    public void The_account_minute_budget_blocks_instead_of_failing_open()
    {
        var admission = new AmsiScanAdmission(
            AmsiScanAdmission.SharedPerAccount,
            AmsiScanAdmission.ReservedProcessesPerAccount,
            perMinute: 2,
            AmsiScanAdmission.GlobalSharedConcurrent,
            AmsiScanAdmission.GlobalPerMinute,
            AmsiScanAdmission.ReservedGlobalPerMinute);
        Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(AccountA, new AmsiClientProcess(1, 1), TimeSpan.Zero, out var first));
        first!.Dispose();
        Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(AccountA, new AmsiClientProcess(2, 1), TimeSpan.Zero, out var second));
        second!.Dispose();

        var third = admission.TryAcquire(AccountA, new AmsiClientProcess(3, 1), TimeSpan.Zero, out var lease);
        Assert.Equal(AmsiAdmission.OwnAccount, third);
        Assert.Null(lease);
    }

    [Fact]
    public async Task A_shared_slot_freed_during_the_wait_is_taken()
    {
        var admission = new AmsiScanAdmission(sharedPerAccount: 1, reservedProcesses: 1, perMinute: 100, globalShared: 6, globalPerMinute: 100, reservedGlobalPerMinute: 60);
        var holder = new AmsiClientProcess(1, 1);
        Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(AccountA, holder, TimeSpan.Zero, out var reserved));
        Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(AccountA, holder, TimeSpan.Zero, out var shared));
        IDisposable? taken = null;
        using var entered = new ManualResetEventSlim();
        admission.BeforeSlotWait = () => entered.Set();
        var waiting = Task.Run(() =>
            admission.TryAcquire(AccountA, new AmsiClientProcess(2, 1), TimeSpan.FromSeconds(5), out taken));
        var released = false;
        try
        {
            Assert.True(entered.Wait(TimeSpan.FromSeconds(5)));
            shared!.Dispose();
            released = true;
            Assert.Equal(AmsiAdmission.Admitted, await waiting);
        }
        finally
        {
            admission.BeforeSlotWait = null;
            if (!released)
                shared?.Dispose();
            if (!waiting.IsCompleted)
                await waiting.WaitAsync(TimeSpan.FromSeconds(6));
            taken?.Dispose();
            reserved!.Dispose();
        }
    }

    private static List<IDisposable> HoldEverySlot(AmsiScanAdmission admission, string account)
    {
        var held = new List<IDisposable>();
        for (var i = 0; i < AmsiScanAdmission.ReservedProcessesPerAccount; i++)
        {
            var process = new AmsiClientProcess((uint)(10 + i), 1);
            Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(account, process, TimeSpan.Zero, out var reserved));
            held.Add(reserved!);
            if (i >= AmsiScanAdmission.SharedPerAccount)
                continue;
            Assert.Equal(AmsiAdmission.Admitted, admission.TryAcquire(account, process, TimeSpan.Zero, out var shared));
            held.Add(shared!);
        }

        return held;
    }

    private static void Release(List<IDisposable> held)
    {
        foreach (var lease in held)
            lease.Dispose();
    }

    private sealed class CleanClam : IClamAvOrchestratorBackend
    {
        public bool IsClamAvInstalled() => true;
        public Task<ScanResult> ScanFileAsync(string filePath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.File, TargetPath = filePath, Status = ScanStatus.Completed, FilesScanned = 1 });
        public Task<ScanResult> ScanFolderAsync(string folderPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = folderPath, Status = ScanStatus.Completed });
        public Task<ScanResult> ScanFileListAsync(IReadOnlyList<string> files, string targetPath, IProgress<ScanProgress>? progress = null, CancellationToken ct = default) =>
            Task.FromResult(new ScanResult { Type = ScanType.Folder, TargetPath = targetPath, Status = ScanStatus.Completed });
    }

    private sealed class CleanYara : IYaraOrchestratorBackend
    {
        public bool IsAvailable => true;
        public int RulesCount => 1;
        public Task<List<YaraMatch>> ScanFileAsync(string filePath, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFolderAsync(string folderPath, IProgress<string>? progress = null, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
        public Task<List<YaraMatch>> ScanFilesAsync(IReadOnlyList<string> files, IProgress<string>? progress = null, CancellationToken ct = default) => Task.FromResult(new List<YaraMatch>());
    }
}
