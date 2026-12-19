// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class HeadlessScanArgumentsTests
{
    [Theory]
    [InlineData(new[] { "--fullscan" }, HeadlessScanArguments.Mode.FullScan)]
    [InlineData(new[] { "--FULLSCAN", "--quiet" }, HeadlessScanArguments.Mode.FullScan)]
    [InlineData(new[] { "--quickscan" }, HeadlessScanArguments.Mode.QuickScan)]
    [InlineData(new[] { "--service-host" }, HeadlessScanArguments.Mode.ServiceHost)]
    [InlineData(new[] { "--clamd-broker" }, HeadlessScanArguments.Mode.ClamdBroker)]
    [InlineData(new[] { "--clamd-relay" }, HeadlessScanArguments.Mode.ClamdRelay)]
    [InlineData(new[] { "--clamd-dial" }, HeadlessScanArguments.Mode.ClamdDial)]
    [InlineData(new[] { "--clamd-stub" }, HeadlessScanArguments.Mode.ClamdStub)]
    [InlineData(new[] { "--clear-defender-history" }, HeadlessScanArguments.Mode.ClearDefenderHistory)]
    [InlineData(new[] { "--guard" }, HeadlessScanArguments.Mode.Guard)]
    [InlineData(new[] { "--service-quarantine" }, HeadlessScanArguments.Mode.ServiceQuarantine)]
    [InlineData(new string[0], HeadlessScanArguments.Mode.None)]
    public void ParseMode_returns_expected(string[] args, HeadlessScanArguments.Mode expected) =>
        Assert.Equal(expected, HeadlessScanArguments.ParseMode(args));

    [Theory]
    [InlineData("--watchdog", HeadlessScanArguments.Mode.Watchdog)]
    [InlineData("--defender-exclusions", HeadlessScanArguments.Mode.DefenderExclusions)]
    [InlineData("--remove-defender-exclusions", HeadlessScanArguments.Mode.RemoveDefenderExclusions)]
    [InlineData("--apply-tweaks", HeadlessScanArguments.Mode.ApplyTweaks)]
    [InlineData("--cleanup-legacy-defender-exclusions", HeadlessScanArguments.Mode.CleanupLegacyDefenderExclusions)]
    [InlineData("--push-host-policy", HeadlessScanArguments.Mode.PushHostPolicy)]
    public void ParseMode_covers_remaining_flags(string flag, HeadlessScanArguments.Mode expected) =>
        Assert.Equal(expected, HeadlessScanArguments.ParseMode(new[] { flag }));

    [Fact]
    public void ParseMode_returns_the_first_recognized_flag()
    {
        Assert.Equal(
            HeadlessScanArguments.Mode.FullScan,
            HeadlessScanArguments.ParseMode(new[] { "--fullscan", "--watchdog" }));
        Assert.Equal(
            HeadlessScanArguments.Mode.None,
            HeadlessScanArguments.ParseMode(new[] { "--unknown", "value" }));
    }

    [Fact]
    public void IsQuiet_detects_flag() =>
        Assert.True(HeadlessScanArguments.IsQuiet(new[] { "--fullscan", "--quiet" }));

    [Fact]
    public void IsQuiet_is_false_without_the_flag() =>
        Assert.False(HeadlessScanArguments.IsQuiet(new[] { "--fullscan" }));

    [Fact]
    public void GetPushHostPolicyArgument_returns_null_when_the_value_is_missing()
    {
        Assert.Null(HeadlessScanArguments.GetPushHostPolicyArgument(new[] { "--push-host-policy" }));
        Assert.Null(HeadlessScanArguments.GetPushHostPolicyArgument(new[] { "--quiet" }));
    }

    [Fact]
    public void ParseTweakIds_splits_trims_and_drops_empty_entries()
    {
        var ids = HeadlessScanArguments.ParseTweakIds(new[] { "--apply-tweaks", " telemetry, ,cortana " });
        Assert.Equal(new[] { "telemetry", "cortana" }, ids);
    }

    [Fact]
    public void ParseTweakIds_returns_empty_when_the_flag_or_value_is_missing()
    {
        Assert.Empty(HeadlessScanArguments.ParseTweakIds(new[] { "--apply-tweaks" }));
        Assert.Empty(HeadlessScanArguments.ParseTweakIds(new[] { "--quiet" }));
    }

    [Fact]
    public void TryParseClamdBroker_accepts_pipe_port_pid_and_sid()
    {
        Assert.True(HeadlessScanArguments.TryParseClamdBroker(
            new[] { "--clamd-broker", @"\\.\pipe\optiscan", "3310", "42", "S-1-5-18" },
            out var pipe, out var port, out var pid, out var sid));
        Assert.Equal(@"\\.\pipe\optiscan", pipe);
        Assert.Equal(3310, port);
        Assert.Equal(42, pid);
        Assert.Equal("S-1-5-18", sid);
    }

    [Fact]
    public void TryParseClamdBroker_rejects_incomplete_or_invalid_arguments()
    {
        string[][] cases =
        [
            ["--clamd-broker", "pipe", "3310", "42"],
            ["--clamd-broker", " ", "3310", "42", "S-1-5-18"],
            ["--clamd-broker", "pipe", "x", "42", "S-1-5-18"],
            ["--clamd-broker", "pipe", "3310", "42", "admin"],
            ["--quiet"],
        ];
        foreach (var args in cases)
            Assert.False(HeadlessScanArguments.TryParseClamdBroker(args, out _, out _, out _, out _));
    }

    [Fact]
    public void TryParseClamdRelay_requires_a_control_file()
    {
        Assert.True(HeadlessScanArguments.TryParseClamdRelay(
            new[] { "--clamd-relay", @"C:\Temp\relay.ctl" }, out var control));
        Assert.Equal(@"C:\Temp\relay.ctl", control);
        Assert.False(HeadlessScanArguments.TryParseClamdRelay(new[] { "--clamd-relay" }, out _));
        Assert.False(HeadlessScanArguments.TryParseClamdRelay(new[] { "--clamd-relay", "  " }, out _));
        Assert.False(HeadlessScanArguments.TryParseClamdRelay(new[] { "--quiet" }, out _));
    }

    [Fact]
    public void TryParseClamdDial_requires_a_port_in_range_and_two_files()
    {
        Assert.True(HeadlessScanArguments.TryParseClamdDial(
            new[] { "--clamd-dial", "3310", @"C:\dial.txt", @"C:\ctl.txt" },
            out var port, out var dial, out var control));
        Assert.Equal(3310, port);
        Assert.Equal(@"C:\dial.txt", dial);
        Assert.Equal(@"C:\ctl.txt", control);

        Assert.False(HeadlessScanArguments.TryParseClamdDial(
            new[] { "--clamd-dial", "0", @"C:\dial.txt", @"C:\ctl.txt" }, out _, out _, out _));
        Assert.False(HeadlessScanArguments.TryParseClamdDial(
            new[] { "--clamd-dial", "3310", " ", @"C:\ctl.txt" }, out _, out _, out _));
        Assert.False(HeadlessScanArguments.TryParseClamdDial(new[] { "--clamd-dial", "3310" }, out _, out _, out _));
    }

    [Fact]
    public void TryParseClamdStub_accepts_an_optional_ready_file()
    {
        Assert.True(HeadlessScanArguments.TryParseClamdStub(
            new[] { "--clamd-stub", "3310", @"C:\ready.txt" }, out var port, out var ready));
        Assert.Equal(3310, port);
        Assert.Equal(@"C:\ready.txt", ready);

        Assert.True(HeadlessScanArguments.TryParseClamdStub(new[] { "--clamd-stub", "3310" }, out port, out ready));
        Assert.Equal(3310, port);
        Assert.Null(ready);

        Assert.False(HeadlessScanArguments.TryParseClamdStub(new[] { "--clamd-stub", "0" }, out _, out _));
        Assert.False(HeadlessScanArguments.TryParseClamdStub(new[] { "--clamd-stub" }, out _, out _));
    }
}
