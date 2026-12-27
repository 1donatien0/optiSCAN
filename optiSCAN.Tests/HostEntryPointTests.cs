// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Point d'entrée de <c>optiSCAN.Host</c> : tous les chemins testés ici sortent avant la moindre
/// initialisation de service (argument refusé, arguments de relais incomplets, hôte réservé à
/// SYSTEM). Aucun de ces chemins ne touche à ProgramData, au verrou d'hôte ni au pipe.
/// </summary>
public sealed class HostEntryPointTests
{
    private static async Task<int> RunMain(params string[] args)
    {
        var program = Type.GetType("optiSCAN.Host.Program, optiSCAN.Host", throwOnError: true)!;
        var main = program.GetMethod("Main", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
        Assert.NotNull(main);
        return await (Task<int>)main!.Invoke(null, [args])!;
    }

    [Theory]
    [InlineData]
    [InlineData("--full-scan")]
    [InlineData("--unknown-argument")]
    public async Task Unsupported_arguments_are_refused_with_code_2(params string[] args)
    {
        Assert.Equal(2, await RunMain(args));
    }

    [Fact]
    public async Task Clamd_relay_without_control_file_exits_cleanly()
    {
        Assert.Equal(0, await RunMain("--clamd-relay"));
    }

    [Fact]
    public async Task Clamd_dial_without_parameters_exits_cleanly()
    {
        Assert.Equal(0, await RunMain("--clamd-dial"));
    }

    [Fact]
    public async Task Clamd_stub_stays_inert_unless_the_isolation_tests_enable_it()
    {
        // Sans OPTISCAN_CLAMD_STUB=1, le faux clamd ne démarre jamais.
        Assert.NotEqual("1", Environment.GetEnvironmentVariable("OPTISCAN_CLAMD_STUB"));
        Assert.Equal(0, await RunMain("--clamd-stub"));
    }

    [Fact]
    public async Task Service_host_is_refused_outside_the_system_account()
    {
        Assert.Equal(3, await RunMain("--service-host"));
    }
}
