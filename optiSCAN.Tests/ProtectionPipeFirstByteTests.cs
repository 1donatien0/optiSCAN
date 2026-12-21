// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Security.Principal;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ProtectionPipeFirstByteTests
{
    [Fact]
    public async Task Slow_message_after_the_first_byte_is_answered()
    {
        await WithServer(async (_, pipeName, _) =>
        {
            var output = await RunScript(pipeName, SlowScript);
            Assert.Contains("\"ok\":true", output, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Silent_connection_is_released_after_the_first_byte_delay()
    {
        await WithServer(async (server, pipeName, account) =>
        {
            var watch = Stopwatch.StartNew();
            var output = await RunScript(pipeName, SilentScript);
            watch.Stop();
            Assert.Contains("closed", output, StringComparison.Ordinal);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), "silence tenu " + watch.Elapsed);
            Assert.Equal(0, server.SilentNow(account));
            Assert.Equal(0, server.SlotsNow(account));
        });
    }

    [Fact]
    public async Task Stall_after_the_first_byte_ends_on_the_idle_timeout()
    {
        await WithServer(async (server, pipeName, account) =>
        {
            var watch = Stopwatch.StartNew();
            var output = await RunScript(pipeName, StallScript, timeoutMs: 12000);
            watch.Stop();
            Assert.Contains("closed", output, StringComparison.Ordinal);
            Assert.True(watch.Elapsed >= TimeSpan.FromSeconds(4), "coupure trop tot : " + watch.Elapsed);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(9), "coupure trop tard : " + watch.Elapsed);
            Assert.Equal(0, server.SilentNow(account));
            Assert.Equal(0, server.SlotsNow(account));
            Assert.Equal(0, server.PromotedNow);
        });
    }

    [Fact]
    public async Task First_byte_moves_the_connection_from_a_silent_slot_to_an_analysis_slot()
    {
        await WithServer(async (server, pipeName, account) =>
        {
            var directory = Path.Combine(Path.GetTempPath(), "optiscan-slot-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            var script = Path.Combine(directory, "hold.ps1");
            File.WriteAllText(script, HoldScript);
            var process = Start(script, pipeName);
            try
            {
                var line = await process.StandardOutput.ReadLineAsync();
                Assert.Equal("sent", line?.Trim());

                var seen = false;
                var until = DateTime.UtcNow.AddSeconds(8);
                while (DateTime.UtcNow < until)
                {
                    if (server.SlotsNow(account) == 1 && server.SilentNow(account) == 0 && server.PromotedNow == 1)
                    {
                        seen = true;
                        break;
                    }
                    await Task.Delay(20);
                }

                Assert.True(seen, $"places analyse={server.SlotsNow(account)} muettes={server.SilentNow(account)} promues={server.PromotedNow}");
            }
            finally
            {
                TryKill(process);
                try { Directory.Delete(directory, true); } catch (IOException) { }
            }

            var released = DateTime.UtcNow.AddSeconds(3);
            while (DateTime.UtcNow < released && (server.SlotsNow(account) != 0 || server.PromotedNow != 0))
                await Task.Delay(20);
            Assert.Equal(0, server.SlotsNow(account));
            Assert.Equal(0, server.SilentNow(account));
            Assert.Equal(0, server.PromotedNow);
        });
    }

    private static async Task WithServer(Func<ProtectionPipeServer, string, string, Task> body)
    {
        var pipeName = "optiSCAN_First_" + Guid.NewGuid().ToString("N");
        var server = new ProtectionPipeServer(
            new ScanOrchestrator((ClamAvEngine?)null, (YaraEngine?)null),
            pipeName);
        server.Start();
        try
        {
            var ready = DateTime.UtcNow.AddSeconds(5);
            while (server.ListeningNow < ProtectionPipeServer.ListeningInstances && DateTime.UtcNow < ready)
                await Task.Delay(20);
            Assert.True(server.ListeningNow >= ProtectionPipeServer.ListeningInstances);
            var account = WindowsIdentity.GetCurrent().User?.Value
                ?? throw new InvalidOperationException("SID du compte courant absent");
            await body(server, pipeName, account);
        }
        finally
        {
            await server.StopAsync();
            server.Dispose();
        }
    }

    private static async Task<string> RunScript(string pipeName, string scriptText, int timeoutMs = 8000)
    {
        var directory = Path.Combine(Path.GetTempPath(), "optiscan-first-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var script = Path.Combine(directory, "client.ps1");
        File.WriteAllText(script, scriptText);
        var process = Start(script, pipeName);
        try
        {
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            Assert.True(process.WaitForExit(timeoutMs), await error);
            return (await output) + (await error);
        }
        finally
        {
            TryKill(process);
            try { Directory.Delete(directory, true); } catch (IOException) { }
        }
    }

    private static Process Start(string script, string pipeName)
    {
        var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -ExecutionPolicy Bypass -File \"" + script + "\" \"" + pipeName + "\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            },
        };
        Assert.True(process.Start());
        return process;
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill();
        }
        catch (InvalidOperationException)
        {
        }
    }

    private const string SlowScript = """
        param($name)
        $json = '{"proto":1,"op":"ping"}'
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $name, ([System.IO.Pipes.PipeDirection]::InOut))
        $connect = $c.ConnectAsync()
        if (-not $connect.Wait(3000)) { throw 'délai de connexion' }
        $c.Write($bytes, 0, 1)
        $c.Flush()
        Start-Sleep -Milliseconds 500
        $c.Write($bytes, 1, $bytes.Length - 1)
        $c.Flush()
        $buf = New-Object byte[] 8192
        $read = $c.ReadAsync($buf, 0, $buf.Length)
        if (-not $read.Wait(3000)) { throw 'délai de lecture' }
        $n = $read.Result
        if ($n -gt 0) { Write-Output ([Text.Encoding]::UTF8.GetString($buf, 0, $n)) }
        $c.Dispose()
        """;

    private const string SilentScript = """
        param($name)
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $name, ([System.IO.Pipes.PipeDirection]::InOut))
        $connect = $c.ConnectAsync()
        if (-not $connect.Wait(3000)) { throw 'délai de connexion' }
        $buf = New-Object byte[] 16
        $read = $c.ReadAsync($buf, 0, $buf.Length)
        if (-not $read.Wait(3000)) { throw 'le serveur a garde la connexion muette' }
        Write-Output 'closed'
        $c.Dispose()
        """;

    private const string StallScript = """
        param($name)
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $name, ([System.IO.Pipes.PipeDirection]::InOut))
        $connect = $c.ConnectAsync()
        if (-not $connect.Wait(3000)) { throw 'délai de connexion' }
        $c.Write([byte[]](0x7B), 0, 1)
        $c.Flush()
        $buf = New-Object byte[] 16
        $read = $c.ReadAsync($buf, 0, $buf.Length)
        if (-not $read.Wait(8000)) { throw 'le serveur a garde le message inacheve' }
        Write-Output 'closed'
        $c.Dispose()
        """;

    private const string HoldScript = """
        param($name)
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $name, ([System.IO.Pipes.PipeDirection]::InOut))
        $connect = $c.ConnectAsync()
        if (-not $connect.Wait(3000)) { throw 'délai de connexion' }
        $c.Write([byte[]](0x7B), 0, 1)
        $c.Flush()
        Write-Output 'sent'
        Start-Sleep -Seconds 8
        $c.Dispose()
        """;
}
