// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using optiSCAN.Models;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ProtectionPipeLimitedErrorTests
{
    [Fact]
    public async Task Invalid_json_from_a_standard_account_gets_an_error_response()
    {
        await WithServer(async (server, pipeName, account) =>
        {
            var output = await RunClient(pipeName, "{\"op\": }");
            Assert.Contains("\"ok\":false", output, StringComparison.Ordinal);
            Assert.Contains("refus", output, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, server.PromotedNow);
            Assert.Equal(0, server.SlotsNow(account));
            Assert.Equal(0, server.SilentNow(account));
            Assert.Contains("Requête IPC", ReadTodayLog(), StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Dispatch_failure_on_the_limited_path_gets_an_error_and_releases_slots()
    {
        await WithServer(async (server, pipeName, account) =>
        {
            ProtectionPipeServer.ThrowOnNextDispatch = true;
            try
            {
                var output = await RunClient(pipeName, "{\"proto\":1,\"op\":\"ping\"}");
                Assert.Contains("\"ok\":false", output, StringComparison.Ordinal);
                Assert.Contains("refus", output, StringComparison.OrdinalIgnoreCase);
                Assert.Equal(0, server.PromotedNow);
                Assert.Equal(0, server.SlotsNow(account));
                Assert.Equal(0, server.SilentNow(account));
                Assert.Contains("Requête IPC", ReadTodayLog(), StringComparison.Ordinal);
            }
            finally
            {
                ProtectionPipeServer.ThrowOnNextDispatch = false;
            }

            var again = await RunClient(pipeName, "{\"proto\":1,\"op\":\"ping\"}");
            Assert.Contains("\"ok\":true", again, StringComparison.Ordinal);
            Assert.Equal(0, server.PromotedNow);
            Assert.Equal(0, server.SlotsNow(account));
        });
    }

    [Fact]
    public async Task Client_that_leaves_before_reading_does_not_break_the_next_request()
    {
        var pipeName = "optiSCAN_Leave_" + Guid.NewGuid().ToString("N");
        var server = new ProtectionPipeServer(
            new ScanOrchestrator((ClamAvEngine?)null, (YaraEngine?)null),
            pipeName);
        server.Start();
        try
        {
            await WaitListening(server);

            using (var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut))
            {
                await client.ConnectAsync(3000);
                var bytes = System.Text.Encoding.UTF8.GetBytes("{\"proto\":1,\"op\":\"ping\"}");
                await client.WriteAsync(bytes);
                await client.FlushAsync();
            }

            var limited = await RunClient(pipeName, "{\"proto\":1,\"op\":\"ping\"}", closeWithoutReading: true);
            Assert.Equal("closed", limited.Trim());

            using var next = new ProtectionPipeClient(pipeName, TimeSpan.FromSeconds(10));
            var response = await next.SendAsync(new ProtectionPipeRequest { Operation = ProtectionPipeOperations.Ping });
            Assert.True(response.Ok, response.Message);

            var again = await RunClient(pipeName, "{\"proto\":1,\"op\":\"ping\"}");
            Assert.Contains("\"ok\":true", again, StringComparison.Ordinal);
        }
        finally
        {
            await server.StopAsync();
            server.Dispose();
        }
    }

    private static async Task WithServer(Func<ProtectionPipeServer, string, string, Task> body)
    {
        var pipeName = "optiSCAN_Limited_" + Guid.NewGuid().ToString("N");
        var server = new ProtectionPipeServer(
            new ScanOrchestrator((ClamAvEngine?)null, (YaraEngine?)null),
            pipeName);
        server.Start();
        try
        {
            await WaitListening(server);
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

    private static async Task WaitListening(ProtectionPipeServer server)
    {
        var ready = DateTime.UtcNow.AddSeconds(5);
        while (server.ListeningNow < ProtectionPipeServer.ListeningInstances && DateTime.UtcNow < ready)
            await Task.Delay(20);
        Assert.True(server.ListeningNow >= ProtectionPipeServer.ListeningInstances);
    }

    private static async Task<string> RunClient(string pipeName, string json, bool closeWithoutReading = false)
    {
        var directory = Path.Combine(Path.GetTempPath(), "optiscan-limited-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var script = Path.Combine(directory, "client.ps1");
        var payload = Path.Combine(directory, "request.json");
        File.WriteAllText(script, closeWithoutReading ? CloseScript : ReadScript);
        File.WriteAllText(payload, json);
        try
        {
            var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = "-NoProfile -ExecutionPolicy Bypass -File \"" + script + "\" \"" + pipeName + "\" \"" + payload + "\"",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                },
            };
            Assert.True(process.Start());
            var output = await process.StandardOutput.ReadToEndAsync();
            var error = await process.StandardError.ReadToEndAsync();
            Assert.True(process.WaitForExit(8000), error);
            Assert.True(process.ExitCode == 0, output + error);
            return output;
        }
        finally
        {
            try { Directory.Delete(directory, true); } catch (IOException) { }
        }
    }

    private static string ReadTodayLog()
    {
        var path = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "optiSCAN", "Logs", $"optiscan-{DateTime.Now:yyyy-MM-dd}.log");
        return File.Exists(path) ? File.ReadAllText(path) : "";
    }

    private const string ReadScript = """
        param($name, $payload)
        $bytes = [IO.File]::ReadAllBytes($payload)
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $name, ([System.IO.Pipes.PipeDirection]::InOut))
        $connect = $c.ConnectAsync()
        if (-not $connect.Wait(3000)) { throw 'délai de connexion' }
        $c.Write($bytes, 0, $bytes.Length)
        $c.Flush()
        $buf = New-Object byte[] 8192
        $read = $c.ReadAsync($buf, 0, $buf.Length)
        if (-not $read.Wait(3000)) { throw 'délai de lecture' }
        $n = $read.Result
        if ($n -gt 0) { Write-Output ([Text.Encoding]::UTF8.GetString($buf, 0, $n)) }
        $c.Dispose()
        """;

    private const string CloseScript = """
        param($name, $payload)
        $bytes = [IO.File]::ReadAllBytes($payload)
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $name, ([System.IO.Pipes.PipeDirection]::InOut))
        $connect = $c.ConnectAsync()
        if (-not $connect.Wait(3000)) { throw 'délai de connexion' }
        $c.Write($bytes, 0, $bytes.Length)
        $c.Flush()
        $c.Dispose()
        Write-Output 'closed'
        """;
}
