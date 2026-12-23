// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// #108 : un processus local qui prend le nom du pipe pendant que l'hôte redémarre ne doit pas le
/// garder. Un nom de pipe ne porte aucune ACL avant sa création, et un espace de noms privé ne
/// s'applique pas aux pipes : la seule parade est que l'hôte reprenne le nom.
/// </summary>
[CollectionDefinition(nameof(ProtectionPipeReclaimTests), DisableParallelization = true)]
public sealed class ProtectionPipeReclaimCollection
{
}

// Les serveurs de remplacement sont de vrais processus PowerShell : lancés en parallèle
// des autres tests, ils les ralentissent et se lancent eux-mêmes trop lentement.
[Collection(nameof(ProtectionPipeReclaimTests))]
public sealed class ProtectionPipeReclaimTests
{
    [Fact]
    public async Task Host_takes_the_pipe_name_back_from_a_stand_in_server()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var pipeName = "optiSCAN_Reclaim_" + Guid.NewGuid().ToString("N");
        using var standIn = await StartStandInAsync(pipeName);
        var server = new ProtectionPipeServer(
            new ScanOrchestrator((ClamAvEngine?)null, (YaraEngine?)null),
            pipeName,
            reclaimForeignServer: true);
        try
        {
            server.Start();
            var until = DateTime.UtcNow.AddSeconds(15);
            while (server.ListeningNow < ProtectionPipeServer.ListeningInstances && DateTime.UtcNow < until)
                await Task.Delay(50);

            Assert.True(standIn.WaitForExit(5000), "le serveur de remplacement tient toujours le nom");
            Assert.Equal(1, server.ForeignServersEvicted);
            Assert.Equal(ProtectionPipeServer.ListeningInstances, server.ListeningNow);
        }
        finally
        {
            await server.StopAsync();
            server.Dispose();
            TryKill(standIn);
        }
    }

    [Fact]
    public async Task Without_reclaim_the_server_never_stops_another_process()
    {
        if (!OperatingSystem.IsWindows())
            return;

        // Interface, tests, nom de pipe non productif : la reprise est désactivée par défaut.
        var pipeName = "optiSCAN_Reclaim_" + Guid.NewGuid().ToString("N");
        using var standIn = await StartStandInAsync(pipeName);
        var server = new ProtectionPipeServer(new ScanOrchestrator((ClamAvEngine?)null, (YaraEngine?)null), pipeName);
        try
        {
            server.Start();
            await Task.Delay(1500);

            Assert.False(standIn.HasExited);
            Assert.Equal(0, server.ForeignServersEvicted);
            Assert.Equal(0, server.ListeningNow);
        }
        finally
        {
            await server.StopAsync();
            server.Dispose();
            TryKill(standIn);
        }
    }

    [Fact]
    public void A_free_name_is_reported_as_free_and_nothing_is_stopped()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var holder = ProtectionPipeAcl.TryReclaimName(
            "optiSCAN_Free_" + Guid.NewGuid().ToString("N"), _ => false, out var pid, out var image);

        Assert.Equal(ProtectionPipeAcl.NameHolder.None, holder);
        Assert.Equal(0, pid);
        Assert.Null(image);
    }

    [Fact]
    public async Task A_trusted_holder_is_never_stopped()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var pipeName = "optiSCAN_Reclaim_" + Guid.NewGuid().ToString("N");
        using var standIn = await StartStandInAsync(pipeName);
        try
        {
            var holder = ProtectionPipeAcl.TryReclaimName(pipeName, _ => true, out var pid, out _);

            Assert.Equal(ProtectionPipeAcl.NameHolder.Trusted, holder);
            Assert.Equal(standIn.Id, pid);
            Assert.False(standIn.WaitForExit(500));
        }
        finally
        {
            TryKill(standIn);
        }
    }

    /// <summary>Processus PowerShell qui crée le nom en premier, comme un processus local hostile.</summary>
    private static async Task<Process> StartStandInAsync(string pipeName)
    {
        var ready = Path.Combine(Path.GetTempPath(), "optiscan-standin-" + Guid.NewGuid().ToString("N"));
        var script =
            $"$s = New-Object System.IO.Pipes.NamedPipeServerStream('{pipeName}', 'InOut', 1); " +
            $"Set-Content -LiteralPath '{ready}' -Value ok; " +
            "while ($true) { try { $s.WaitForConnection(); $s.Disconnect() } catch { Start-Sleep -Milliseconds 50 } }";
        var process = Process.Start(new ProcessStartInfo("powershell.exe")
        {
            ArgumentList = { "-NoProfile", "-NonInteractive", "-Command", script },
            UseShellExecute = false,
            CreateNoWindow = true,
        })!;

        var until = DateTime.UtcNow.AddSeconds(60);
        while (!File.Exists(ready) && !process.HasExited && DateTime.UtcNow < until)
            await Task.Delay(50);
        var isReady = File.Exists(ready);
        try { File.Delete(ready); } catch (IOException) { }
        if (!isReady || process.HasExited)
        {
            TryKill(process);
            process.Dispose();
            Assert.Fail("le serveur de remplacement n'a pas pris le nom du pipe");
        }
        return process;
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }
    }
}
