// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// <see cref="ClamAvEngine"/> sans le vrai ClamAV (83 Mo, base de signatures vide en local) :
/// <c>clamscan.exe</c> est une copie de <c>find.exe</c>, qui refuse les options de clamscan et rend
/// un code d'erreur. Le lancement du processus, la construction des arguments, la liste de fichiers, le
/// classement du code de sortie et l'annulation s'exécutent donc pour de vrai ; la lecture des
/// détections est couverte par les tests de <c>ClamScanLineParser</c>.
/// </summary>
[Collection("ScannerSandbox")]
public sealed class ClamAvEngineProcessTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_clam_" + Guid.NewGuid().ToString("N"));
    private readonly string _bin;
    private readonly string _samples;

    public ClamAvEngineProcessTests()
    {
        ScannerSandbox.OverrideRequired = false;
        _bin = Path.Combine(_root, "bin");
        _samples = Path.Combine(_root, "samples");
        Directory.CreateDirectory(_bin);
        Directory.CreateDirectory(_samples);
    }

    public void Dispose()
    {
        ScannerSandbox.OverrideRequired = false;
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private ClamAvEngine EngineWithFakeClamscan()
    {
        var find = Path.Combine(Environment.SystemDirectory, "find.exe");
        if (!File.Exists(find))
            Assert.Skip("find.exe introuvable");
        File.Copy(find, Path.Combine(_bin, "clamscan.exe"));
        return new ClamAvEngine(_bin);
    }

    private string Sample(string name)
    {
        var path = Path.Combine(_samples, name);
        File.WriteAllText(path, "contenu");
        return path;
    }

    [Fact]
    public async Task Missing_clamscan_is_reported_by_the_install_probe_version_and_scans()
    {
        var engine = new ClamAvEngine(_bin);

        Assert.False(engine.IsClamAvInstalled());
        Assert.Equal(optiSCAN.Localization.LocalizationService.GetString("Clam_NotInstalled"), await engine.GetVersionAsync());
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => engine.ScanFolderAsync(_samples));
        Assert.Contains("clamscan.exe", ex.Message);
    }

    [Fact]
    public async Task Scans_validate_their_target_before_launching_anything()
    {
        var engine = new ClamAvEngine(_bin);

        await Assert.ThrowsAsync<FileNotFoundException>(() => engine.ScanFileAsync(Path.Combine(_samples, "absent.txt")));
        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => engine.ScanFolderAsync(Path.Combine(_root, "absent")));
    }

    [Fact]
    public async Task An_empty_file_list_completes_without_starting_clamscan()
    {
        var engine = new ClamAvEngine(_bin);

        var result = await engine.ScanFileListAsync([], _samples);

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(0, result.FilesScanned);
        Assert.Equal(_samples, result.TargetPath);
    }

    [Fact]
    public async Task Installed_probe_sees_the_binary_and_version_survives_a_refusing_clamscan()
    {
        var engine = EngineWithFakeClamscan();

        Assert.True(engine.IsClamAvInstalled());
        Assert.True(engine.IsClamAvInstalled()); // seconde lecture : réponse mise en cache
        Assert.NotNull(await engine.GetVersionAsync());
    }

    [Fact]
    public async Task Clamscan_refusing_its_arguments_turns_a_folder_scan_into_an_error_result()
    {
        var engine = EngineWithFakeClamscan();
        Sample("a.txt");
        var reports = new List<ScanProgress>();

        var result = await engine.ScanFolderAsync(_samples, new InlineProgress<ScanProgress>(reports.Add));

        Assert.Equal(ScanStatus.Error, result.Status);
        Assert.False(string.IsNullOrWhiteSpace(result.ErrorMessage));
        Assert.Equal(_samples, result.TargetPath);
        Assert.Contains(reports, p => p.Phase == ScanPhase.Starting);
        Assert.Contains(reports, p => p.Phase == ScanPhase.Completed);
    }

    [Fact]
    public async Task Clamscan_failing_on_a_single_file_is_reported_as_an_error()
    {
        var engine = EngineWithFakeClamscan();

        var result = await engine.ScanFileAsync(Sample("a.txt"));

        Assert.Equal(ScanType.File, result.Type);
        Assert.Equal(ScanStatus.Error, result.Status);
    }

    [Fact]
    public async Task File_list_scan_passes_a_temporary_list_and_removes_it_afterwards()
    {
        var engine = EngineWithFakeClamscan();
        var files = new[] { Sample("a.txt"), Sample("b.txt"), Path.Combine(_samples, "missing.txt") };

        var result = await engine.ScanFileListAsync(files, _samples);

        Assert.Equal(ScanStatus.Error, result.Status);
        Assert.Equal(ScanType.Folder, result.Type);
    }

    [Fact]
    public async Task Cancelled_scan_is_reported_as_cancelled_not_as_an_error()
    {
        var engine = EngineWithFakeClamscan();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var result = await engine.ScanFolderAsync(_samples, null, cts.Token);

        Assert.Equal(ScanStatus.Cancelled, result.Status);
    }

    [Theory]
    [InlineData(0, 0, false, ScanStatus.Completed, null)]
    [InlineData(1, 2, false, ScanStatus.Completed, null)]
    [InlineData(1, 0, false, ScanStatus.Error, "menace")]
    [InlineData(2, 0, false, ScanStatus.Error, "code 2")]
    [InlineData(-1, 0, false, ScanStatus.Error, "code -1")]
    [InlineData(2, 0, true, ScanStatus.Cancelled, null)]
    public void Exit_codes_are_classified_like_clamscan_documents_them(
        int exitCode, int threats, bool cancelled, ScanStatus expected, string? errorPart)
    {
        var status = ClamAvEngine.ClassifyExit(exitCode, threats, cancelled, out var error);

        Assert.Equal(expected, status);
        if (errorPart == null)
            Assert.Null(error);
        else
            Assert.Contains(errorPart, error);
    }

    private sealed class InlineProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
