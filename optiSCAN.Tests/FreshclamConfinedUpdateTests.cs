// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Net.NetworkInformation;
using Microsoft.Win32.SafeHandles;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Mise à jour « SYSTEM » de freshclam, de bout en bout, sans réseau ni vrai freshclam :
/// le lancement confiné est remplacé par un processus factice dont la sortie et le code de
/// sortie sont choisis par le test. La confiance simulée est <see cref="ProcessTrust.System"/> ;
/// le garde de session élevée suit cette même valeur, donc le test se comporte pareil sur un
/// poste standard et sur le runner de CI (compte administrateur élevé).
/// </summary>
[Collection(nameof(FreshclamUpdaterTests))]
public sealed class FreshclamConfinedUpdateTests : IDisposable
{
    private readonly string _root;
    private readonly string _bin;
    private readonly string _live;
    private readonly List<Process> _spawned = [];

    public FreshclamConfinedUpdateTests()
    {
        _root = Path.Combine(Path.GetTempPath(), "optiscan_fcu_" + Guid.NewGuid().ToString("N"));
        _bin = Path.Combine(_root, "clamav", "x64");
        _live = Path.Combine(_root, "clamav", "database");
        Directory.CreateDirectory(_bin);
        Directory.CreateDirectory(_live);
        // Le fichier doit exister pour passer le contrôle « moteur absent » ; il n'est jamais lancé.
        File.WriteAllText(Path.Combine(_bin, "freshclam.exe"), "not an executable");
        // Un jeton élevé (runner de CI) redirigerait la base hors du dossier de test.
        FreshclamUpdater.DatabaseDirForTests = _live;
        FreshclamUpdater.TrustForTests = ProcessTrust.System;
        FreshclamUpdater.LoadIncomingForTests = _ => true;
    }

    public void Dispose()
    {
        FreshclamUpdater.TrustForTests = null;
        FreshclamUpdater.DatabaseDirForTests = null;
        FreshclamUpdater.StartFreshclamForTests = null;
        FreshclamUpdater.LoadIncomingForTests = null;
        foreach (var p in _spawned)
        {
            try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch { /* déjà arrêté */ }
            p.Dispose();
        }

        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private static void RequireNetworkInterface()
    {
        if (!NetworkInterface.GetIsNetworkAvailable())
            Assert.Skip("aucune interface réseau active : le test de mise à jour est sans objet");
    }

    /// <summary>Processus factice : sortie lue depuis un fichier, code de sortie fixé ou processus long.</summary>
    private ClamdIsolation.ContainedScanner FakeScanner(string output, int exitCode, bool hang = false)
    {
        var outFile = Path.Combine(_root, "out-" + Guid.NewGuid().ToString("N") + ".txt");
        var errFile = Path.Combine(_root, "err-" + Guid.NewGuid().ToString("N") + ".txt");
        File.WriteAllText(outFile, output);
        File.WriteAllText(errFile, string.Empty);

        var psi = hang
            ? new ProcessStartInfo("ping.exe", "-n 60 127.0.0.1")
            : new ProcessStartInfo("cmd.exe", $"/c exit {exitCode}");
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.RedirectStandardOutput = hang;
        var process = Process.Start(psi)!;
        _spawned.Add(process);

        return new ClamdIsolation.ContainedScanner(
            process.SafeHandle,
            process.Id,
            File.OpenHandle(outFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite),
            File.OpenHandle(errFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite),
            new SafeWaitHandle(IntPtr.Zero, ownsHandle: false));
    }

    private void FreshclamWrites(string output, int exitCode, params string[] databases)
    {
        FreshclamUpdater.StartFreshclamForTests = (_, _, incoming, _) =>
        {
            foreach (var name in databases)
                File.WriteAllText(Path.Combine(incoming, name), "database-" + name);
            return FakeScanner(output, exitCode);
        };
    }

    [Fact]
    public async Task Confined_update_publishes_the_database_and_cleans_stale_locks()
    {
        RequireNetworkInterface();
        // Verrou orphelin (vieux), verrou récent (conservé) et dossier tmp.* d'un arrêt brutal.
        var oldLock = Path.Combine(_live, "freshclam.pid");
        var freshLock = Path.Combine(_live, "mirrors.dat.lock");
        File.WriteAllText(oldLock, "1");
        File.SetLastWriteTimeUtc(oldLock, DateTime.UtcNow.AddHours(-2));
        File.WriteAllText(freshLock, "1");
        var partial = Path.Combine(_live, "tmp.12345");
        Directory.CreateDirectory(partial);
        File.WriteAllText(Path.Combine(partial, "daily.cvd"), "partiel");

        FreshclamWrites("daily.cld database is up-to-date (version: 27000)\r\nmain.cvd is up-to-date", 1, "daily.cvd");
        var updater = new FreshclamUpdater(_bin);
        var lines = new List<string>();
        UpdateResult? completed = null;
        updater.UpdateOutput += (_, line) => lines.Add(line);
        updater.UpdateCompleted += (_, r) => completed = r;

        var result = await updater.UpdateAsync();

        Assert.True(result.Success, result.Message);
        Assert.True(result.AlreadyUpToDate);
        Assert.Equal(1, result.ExitCode);
        Assert.NotNull(result.FinishedAt);
        Assert.Same(result, completed);
        Assert.False(updater.IsUpdating);
        Assert.NotNull(updater.LastUpdateTime);
        Assert.Contains(lines, l => l.Contains("up-to-date", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("database-daily.cvd", File.ReadAllText(Path.Combine(_live, "daily.cvd")));
        Assert.False(File.Exists(oldLock));
        Assert.True(File.Exists(freshLock));
        Assert.False(Directory.Exists(partial));
    }

    [Fact]
    public async Task Confined_update_reports_the_freshclam_error_and_publishes_nothing()
    {
        RequireNetworkInterface();
        File.WriteAllText(Path.Combine(_live, "daily.cvd"), "live-before");
        FreshclamWrites("ERROR: Can't connect", 2, "daily.cvd");
        var updater = new FreshclamUpdater(_bin);

        var result = await updater.UpdateAsync();

        Assert.False(result.Success);
        Assert.Equal(2, result.ExitCode);
        Assert.Equal("live-before", File.ReadAllText(Path.Combine(_live, "daily.cvd")));
        Assert.Null(updater.LastUpdateTime);
    }

    [Fact]
    public async Task Confined_update_with_new_signatures_is_not_reported_as_up_to_date()
    {
        RequireNetworkInterface();
        FreshclamWrites("daily.cld updated (version: 27001)", 0, "daily.cvd", "main.cvd");
        var updater = new FreshclamUpdater(_bin);

        var result = await updater.UpdateAsync();

        Assert.True(result.Success, result.Message);
        Assert.False(result.AlreadyUpToDate);
        Assert.Equal(0, result.ExitCode);
        Assert.True(File.Exists(Path.Combine(_live, "main.cvd")));
    }

    [Fact]
    public async Task Confined_update_refuses_to_publish_when_the_engine_cannot_load_incoming()
    {
        RequireNetworkInterface();
        File.WriteAllText(Path.Combine(_live, "daily.cvd"), "live-before");
        FreshclamUpdater.LoadIncomingForTests = _ => false;
        FreshclamWrites("daily.cld updated", 0, "daily.cvd");
        var updater = new FreshclamUpdater(_bin);

        var result = await updater.UpdateAsync();

        Assert.False(result.Success);
        Assert.Equal("live-before", File.ReadAllText(Path.Combine(_live, "daily.cvd")));
    }

    [Fact]
    public async Task Confined_update_without_clamscan_cannot_load_incoming_and_publishes_nothing()
    {
        RequireNetworkInterface();
        File.WriteAllText(Path.Combine(_live, "daily.cvd"), "live-before");
        // Sans remplacement du test de chargement, le vrai chargement cherche clamscan.exe, absent ici.
        FreshclamUpdater.LoadIncomingForTests = null;
        FreshclamWrites("daily.cld updated", 0, "daily.cvd");
        var updater = new FreshclamUpdater(_bin);

        var result = await updater.UpdateAsync();

        Assert.False(result.Success);
        Assert.Equal("live-before", File.ReadAllText(Path.Combine(_live, "daily.cvd")));
    }

    [Fact]
    public async Task Confined_update_stops_when_cancelled_while_freshclam_is_running()
    {
        RequireNetworkInterface();
        FreshclamUpdater.StartFreshclamForTests = (_, _, _, _) => FakeScanner("", 0, hang: true);
        var updater = new FreshclamUpdater(_bin);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(800));

        var result = await updater.UpdateAsync(cts.Token);

        Assert.False(result.Success);
        Assert.False(updater.IsUpdating);
    }

    [Fact]
    public async Task Confined_update_fails_cleanly_when_the_confined_launch_is_unavailable()
    {
        RequireNetworkInterface();
        FreshclamUpdater.StartFreshclamForTests = (_, _, _, _) => null;
        var updater = new FreshclamUpdater(_bin);
        var lines = new List<string>();
        updater.UpdateOutput += (_, line) => lines.Add(line);

        var result = await updater.UpdateAsync();

        Assert.False(result.Success);
        Assert.NotEmpty(lines);
    }

    [Fact]
    public async Task Elevated_administrator_is_refused_whatever_the_machine_session()
    {
        FreshclamUpdater.TrustForTests = ProcessTrust.ElevatedAdministrator;
        var updater = new FreshclamUpdater(_bin);

        var result = await updater.UpdateAsync();

        Assert.False(result.Success);
        Assert.False(updater.IsUpdating);
    }
}
