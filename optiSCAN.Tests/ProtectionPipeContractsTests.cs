// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Platform;
using System.Text.Json;

namespace optiSCAN.Tests;

public sealed class ProtectionPipeContractsTests
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    [Fact]
    public void Request_serializes_scan_path_operation()
    {
        var request = new ProtectionPipeRequest
        {
            Operation = ProtectionPipeOperations.ScanPath,
            Path = @"C:\test\eicar.com",
        };

        var json = JsonSerializer.Serialize(request, JsonOptions);
        var roundTrip = JsonSerializer.Deserialize<ProtectionPipeRequest>(json, JsonOptions);

        Assert.NotNull(roundTrip);
        Assert.Equal(ProtectionPipeOperations.ScanPath, roundTrip!.Operation);
        Assert.Equal(request.Path, roundTrip.Path);
    }

    [Fact]
    public void Response_threat_factory_sets_fields()
    {
        var response = ProtectionPipeResponse.Threat("EICAR_Test", "YARA");

        Assert.True(response.Ok);
        Assert.False(response.Clean);
        Assert.Equal("EICAR_Test", response.ThreatName);
        Assert.Equal("YARA", response.Engine);
    }

    [Fact]
    public void Storage_untrusted_round_trips_as_its_own_field()
    {
        var response = new ProtectionPipeResponse { Ok = true, StorageUntrusted = true };

        var json = JsonSerializer.Serialize(response, JsonOptions);
        var roundTrip = JsonSerializer.Deserialize<ProtectionPipeResponse>(json, JsonOptions);

        Assert.Contains("\"storage_untrusted\":true", json, StringComparison.Ordinal);
        Assert.NotNull(roundTrip);
        Assert.True(roundTrip!.StorageUntrusted);
    }

    [Fact]
    public void Amsi_degraded_round_trips_as_its_own_field()
    {
        var response = new ProtectionPipeResponse { Ok = true, AmsiDegraded = true };

        var json = JsonSerializer.Serialize(response, JsonOptions);
        var roundTrip = JsonSerializer.Deserialize<ProtectionPipeResponse>(json, JsonOptions);

        Assert.Contains("\"amsi_degraded\":true", json, StringComparison.Ordinal);
        Assert.NotNull(roundTrip);
        Assert.True(roundTrip!.AmsiDegraded);
        Assert.Equal(ProtectionIdentifiers.ProtocolVersion, roundTrip.ProtocolVersion);
    }
}
