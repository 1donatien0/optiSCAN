// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

[CollectionDefinition(nameof(HostPolicyStoreTests), DisableParallelization = true)]
public sealed class HostPolicyStoreTestsCollection;

[Collection(nameof(HostPolicyStoreTests))]
public sealed class HostPolicyStoreTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), "optiscan_policy_" + Guid.NewGuid().ToString("N") + ".json");

    public HostPolicyStoreTests() => HostPolicyStore.FilePathOverride = _path;

    public void Dispose()
    {
        HostPolicyStore.FilePathOverride = null;
        try { File.Delete(_path); } catch { /* déjà absent */ }
    }

    [Fact]
    public void TryRead_returns_false_when_the_override_file_is_missing()
    {
        Assert.False(HostPolicyStore.TryRead(out var policy));
        Assert.True(policy.RealTimeEnabled);
        Assert.True(policy.SignatureAutoUpdateEnabled);
    }

    [Fact]
    public void TryRead_loads_a_written_policy_and_rejects_invalid_json()
    {
        File.WriteAllText(_path, JsonSerializer.Serialize(new HostPolicy
        {
            RealTimeEnabled = false,
            ProcessMonitorEnabled = true,
            AutoQuarantineEnabled = true,
            SignatureAutoUpdateEnabled = false,
            RemovableDriveScanEnabled = true,
        }));

        Assert.True(HostPolicyStore.TryRead(out var policy));
        Assert.False(policy.RealTimeEnabled);
        Assert.True(policy.ProcessMonitorEnabled);
        Assert.True(policy.AutoQuarantineEnabled);
        Assert.False(policy.SignatureAutoUpdateEnabled);
        Assert.True(policy.RemovableDriveScanEnabled);

        File.WriteAllText(_path, "{");
        Assert.False(HostPolicyStore.TryRead(out _));

        File.WriteAllText(_path, "null");
        Assert.False(HostPolicyStore.TryRead(out _));
    }

    [Fact]
    public void IsStrengtheningOnly_rejects_an_incomplete_request()
    {
        Assert.False(HostPolicyStore.IsStrengtheningOnly(new ProtectionPipeRequest
        {
            Operation = ProtectionPipeOperations.SetPolicy,
            RealTimeEnabled = true,
        }));
    }

    [Fact]
    public void IsStrengtheningOnly_refuses_to_turn_off_an_enabled_monitor()
    {
        File.WriteAllText(_path, JsonSerializer.Serialize(new HostPolicy
        {
            RealTimeEnabled = true,
            ProcessMonitorEnabled = true,
            SignatureAutoUpdateEnabled = true,
        }));

        Assert.False(HostPolicyStore.IsStrengtheningOnly(Request(
            realtime: true, monitor: false, quarantine: false, signatures: true, removable: false)));
        Assert.True(HostPolicyStore.IsStrengtheningOnly(Request(
            realtime: true, monitor: true, quarantine: false, signatures: true, removable: true)));
    }

    [Fact]
    public void TryParseArgument_rejects_blank_unknown_and_null_text()
    {
        Assert.False(HostPolicyStore.TryParseArgument(null, out _));
        Assert.False(HostPolicyStore.TryParseArgument("  ", out _));
        Assert.False(HostPolicyStore.TryParseArgument("rt=1,monitor=0,quarantine=0,signatures=1,other=1", out _));
        Assert.False(HostPolicyStore.TryParseArgument("rt,monitor=0,quarantine=0,signatures=1,removable=0", out _));
    }

    [Fact]
    public void ToArgument_treats_missing_flags_as_off()
    {
        var text = HostPolicyStore.ToArgument(new ProtectionPipeRequest { Operation = ProtectionPipeOperations.SetPolicy });
        Assert.Equal("rt=0,monitor=0,quarantine=0,signatures=0,removable=0", text);
    }

    [Fact]
    public void TryApply_rejects_an_incomplete_request()
    {
        var response = HostPolicyStore.TryApply(new ProtectionPipeRequest
        {
            Operation = ProtectionPipeOperations.SetPolicy,
            RealTimeEnabled = true,
        });
        Assert.False(response.Ok);
        Assert.Equal("Politique incomplète", response.Message);
    }

    [Fact]
    public void TryApply_writes_when_the_program_data_root_is_trusted()
    {
        HostPolicy? seen = null;
        void OnChanged(HostPolicy policy) => seen = policy;
        HostPolicyStore.Changed += OnChanged;
        try
        {
            var response = HostPolicyStore.TryApply(Request(
                realtime: false, monitor: true, quarantine: false, signatures: true, removable: true));

            if (!OptiScanProgramData.EnsureTrusted())
            {
                Assert.False(response.Ok);
                Assert.Equal("Politique refusée", response.Message);
                return;
            }

            Assert.True(response.Ok);
            Assert.NotNull(seen);
            Assert.True(HostPolicyStore.TryRead(out var policy));
            Assert.False(policy.RealTimeEnabled);
            Assert.True(policy.ProcessMonitorEnabled);
            Assert.True(policy.RemovableDriveScanEnabled);
        }
        finally
        {
            HostPolicyStore.Changed -= OnChanged;
        }
    }

    [Fact]
    public void PushFromElevatedProcess_rejects_an_invalid_argument()
    {
        Assert.False(HostPolicyStore.PushFromElevatedProcess(null));
        Assert.False(HostPolicyStore.PushFromElevatedProcess("rt=1"));
    }

    private static ProtectionPipeRequest Request(
        bool realtime, bool monitor, bool quarantine, bool signatures, bool removable) => new()
    {
        Operation = ProtectionPipeOperations.SetPolicy,
        RealTimeEnabled = realtime,
        ProcessMonitorEnabled = monitor,
        AutoQuarantineEnabled = quarantine,
        SignatureAutoUpdateEnabled = signatures,
        RemovableDriveScanEnabled = removable,
    };
}
