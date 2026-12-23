// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>L'écoute ne s'arrête pas pendant un flot de connexions muettes.</summary>
public sealed class AmsiListenTests
{
    [Fact]
    public async Task A_flood_of_silent_connections_still_rate_limits_another_process()
    {
        var pipeName = "optiSCAN_Listen_" + Guid.NewGuid().ToString("N");
        var server = new ProtectionPipeServer(
            new ScanOrchestrator((ClamAvEngine?)null, (YaraEngine?)null),
            pipeName,
            enableScanBuffer: true);
        server.Start();
        var directory = Path.Combine(Path.GetTempPath(), "optiscan-listen-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var floodPath = Path.Combine(directory, "flood.ps1");
        var scanPath = Path.Combine(directory, "scan.ps1");
        File.WriteAllText(floodPath, FloodScript);
        File.WriteAllText(scanPath, ScanScript);
        Process? flood = null;
        Process? scan = null;
        var minListening = int.MaxValue;
        var stop = 0;
        try
        {
            var ready = DateTime.UtcNow.AddSeconds(5);
            while (server.ListeningNow < ProtectionPipeServer.ListeningInstances && DateTime.UtcNow < ready)
                await Task.Delay(20);
            Assert.True(server.ListeningNow >= ProtectionPipeServer.ListeningInstances);

            var sampling = Task.Run(async () =>
            {
                while (Volatile.Read(ref stop) == 0)
                {
                    var now = server.ListeningNow;
                    if (now < minListening)
                        minListening = now;
                    await Task.Delay(15);
                }
            });

            flood = StartScript(floodPath, pipeName);
            var sawReady = false;
            var until = DateTime.UtcNow.AddSeconds(15);
            while (DateTime.UtcNow < until)
            {
                var line = await flood.StandardOutput.ReadLineAsync();
                if (line == null)
                    break;
                if (line.Contains("ready", StringComparison.Ordinal))
                {
                    sawReady = true;
                    break;
                }
            }

            Assert.True(sawReady, "le flot n'a pas ouvert ses connexions muettes");
            // Laisser le serveur enregistrer la saturation. Sous charge, une tentative
            // peut encore voir une réponse vide : on réessaie tant que le flot tient.
            await Task.Delay(1000);
            string output = "";
            for (var attempt = 0; attempt < 3; attempt++)
            {
                scan = StartScript(scanPath, pipeName);
                output = await scan.StandardOutput.ReadToEndAsync() ?? "";
                Assert.True(scan.WaitForExit(8000));
                if (output.Contains("AMSI.RateLimit", StringComparison.Ordinal))
                    break;
                TryKill(scan);
            }

            Assert.Contains("AMSI.RateLimit", output, StringComparison.Ordinal);
            Assert.Contains("\"clean\":false", output, StringComparison.Ordinal);
            Assert.DoesNotContain("Trop de requêtes simultanées", output, StringComparison.Ordinal);
            var ms = ParseMs(output);
            Assert.True(ms < 3000, "réponse en " + ms + " ms");
            Assert.False(server.AcceptLoopStarved);

            Volatile.Write(ref stop, 1);
            await sampling;
            Assert.True(minListening >= 1, "instances en écoute descendues à " + minListening);
        }
        finally
        {
            Volatile.Write(ref stop, 1);
            TryKill(flood);
            TryKill(scan);
            await server.StopAsync();
            server.Dispose();
            try { Directory.Delete(directory, true); } catch (IOException) { }
        }
    }

    private static int ParseMs(string output)
    {
        var line = output.Split('\n').First(static l => l.TrimStart().StartsWith("ms=", StringComparison.Ordinal));
        return int.Parse(line.Trim().AsSpan(3), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static Process StartScript(string path, string pipeName)
    {
        var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -ExecutionPolicy Bypass -File \"" + path + "\" \"" + pipeName + "\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            },
        };
        Assert.True(process.Start());
        return process;
    }

    private static void TryKill(Process? process)
    {
        if (process == null)
            return;
        try
        {
            if (!process.HasExited)
                process.Kill();
        }
        catch (InvalidOperationException)
        {
        }
    }

    private const string FloodScript = """
        param($name)
        $clients = @()
        for ($i = 0; $i -lt 15; $i++) {
          $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $name, ([System.IO.Pipes.PipeDirection]::InOut))
          $clients += $c
        }
        # Ouvrir les connexions en parallèle : en série, les premiers délais d'une seconde
        # peuvent les faire expirer avant que le compte soit réellement saturé en CI.
        $connects = @($clients | ForEach-Object { $_.ConnectAsync() })
        if (-not [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$connects, 5000)) {
          throw 'le flot n’a pas connecté toutes ses instances à temps'
        }
        # Connect se termine à l'acceptation ; NoteAccountSaturated suit dans la boucle d'écoute.
        Start-Sleep -Milliseconds 500
        Write-Output 'ready'
        Start-Sleep -Seconds 20
        """;

    private const string ScanScript = """
        param($name)
        # Octets prêts avant Connect : le serveur n'accorde qu'une seconde pour le premier JSON.
        # Sous charge CI, préparer le JSON après Connect faisait parfois rater ce délai
        # (réponse vide, pas de AMSI.RateLimit).
        $json = '{"proto":1,"op":"scan_buffer","buffer_b64":"R2V0LURhdGU=","content_name":"amsi_content.ps1"}'
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $name, ([System.IO.Pipes.PipeDirection]::InOut))
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $connect = $c.ConnectAsync()
        if (-not $connect.Wait(3000)) { throw 'délai de connexion' }
        $c.Write($bytes, 0, $bytes.Length)
        $c.Flush()
        $buf = New-Object byte[] 8192
        $read = $c.ReadAsync($buf, 0, $buf.Length)
        if (-not $read.Wait(3000)) { throw 'délai de lecture' }
        $n = $read.Result
        $sw.Stop()
        Write-Output ('ms=' + $sw.ElapsedMilliseconds)
        Write-Output ('n=' + $n)
        if ($n -gt 0) { Write-Output ([Text.Encoding]::UTF8.GetString($buf, 0, $n)) }
        """;
}
