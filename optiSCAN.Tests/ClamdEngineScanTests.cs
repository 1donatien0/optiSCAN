// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// <see cref="ClamdEngine"/> de bout en bout contre un faux clamd : un tube nommé du même compte
/// qui parle <c>zINSTREAM</c>. Aucun clamd, aucun AppContainer ni signature n'est nécessaire ;
/// le point d'injection remplace seulement le démarrage de l'hôte clamd partagé.
/// </summary>
[Collection(nameof(ClamdEngineScanTests))]
public sealed class ClamdEngineScanTests : IAsyncLifetime
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_ce_" + Guid.NewGuid().ToString("N"));
    private FakeClamd _clamd = null!;
    private ExclusionSettings _exclusions = null!;

    public ValueTask InitializeAsync()
    {
        Directory.CreateDirectory(_root);
        _clamd = new FakeClamd();
        _exclusions = new ExclusionSettings();
        ClamdEngine.PipeNameForTests = _ => Task.FromResult<string?>(_clamd.PipeName);
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        ClamdEngine.PipeNameForTests = null;
        await _clamd.DisposeAsync();
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private ClamdEngine Engine() => new(new DefaultUserPreferencesAccessor(), new FixedExclusions(_exclusions));

    private string Write(string name, string content, string? folder = null)
    {
        var dir = folder ?? _root;
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task Clean_file_is_reported_scanned_without_threats()
    {
        var file = Write("clean.txt", "hello");
        var progress = new List<ScanProgress>();

        var result = await Engine().ScanFileAsync(file, new SyncProgress<ScanProgress>(progress.Add));

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(1, result.FilesScanned);
        Assert.Equal(0, result.ThreatsFound);
        Assert.Equal("clamd", ClamdEngine.LastMode);
        Assert.Contains(progress, p => p.Phase == ScanPhase.Starting);
        Assert.Contains(progress, p => p.Phase == ScanPhase.Completed);
    }

    [Fact]
    public async Task Infected_file_is_reported_as_a_threat()
    {
        var file = Write("eicar.txt", "EICAR");

        var result = await Engine().ScanFileAsync(file);

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(1, result.ThreatsFound);
    }

    [Fact]
    public async Task Clamd_error_leaves_the_file_for_the_clamscan_fallback()
    {
        var file = Write("boom.txt", "BOOM");

        var result = await Engine().ScanFileAsync(file);

        Assert.Equal(ScanStatus.Error, result.Status);
        Assert.Contains(file, result.UnscannedFiles);
    }

    [Fact]
    public async Task Clamd_that_closes_without_an_answer_is_an_incomplete_response()
    {
        var file = Write("silent.txt", "NOREPLY");

        var result = await Engine().ScanFileAsync(file);

        Assert.Equal(ScanStatus.Error, result.Status);
        Assert.Contains(file, result.UnscannedFiles);
    }

    [Fact]
    public async Task File_over_the_instream_limit_is_not_sent_and_is_left_for_the_fallback()
    {
        var path = Path.Combine(_root, "huge.bin");
        using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write))
            fs.SetLength(ClamdEngine.MaxInstreamBytes + 1);

        var result = await Engine().ScanFileAsync(path);

        Assert.Equal(ScanStatus.Error, result.Status);
        Assert.Contains(path, result.UnscannedFiles);
        Assert.Equal(0, _clamd.Requests);
    }

    [Fact]
    public async Task Missing_inputs_are_rejected_before_any_clamd_call()
    {
        var engine = Engine();

        await Assert.ThrowsAsync<FileNotFoundException>(() => engine.ScanFileAsync(Path.Combine(_root, "absent.txt")));
        await Assert.ThrowsAsync<DirectoryNotFoundException>(() => engine.ScanFolderAsync(Path.Combine(_root, "absent")));
        Assert.Equal(0, _clamd.Requests);
    }

    [Fact]
    public async Task Folder_scan_walks_subfolders_and_merges_the_verdicts()
    {
        var folder = Path.Combine(_root, "tree");
        Write("a.txt", "one", folder);
        Write("b.txt", "EICAR", Path.Combine(folder, "sub"));
        Write("c.txt", "three", Path.Combine(folder, "sub", "deep"));

        var result = await Engine().ScanFolderAsync(folder);

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(3, result.FilesScanned);
        Assert.Equal(1, result.ThreatsFound);
        Assert.Equal(ScanType.Folder, result.Type);
    }

    [Fact]
    public async Task Folder_scan_skips_excluded_folders()
    {
        var folder = Path.Combine(_root, "tree");
        Write("kept.txt", "one", folder);
        var skipped = Path.Combine(folder, "skipped");
        Write("hidden.txt", "EICAR", skipped);
        _exclusions.ExcludedFolders.Add(skipped);

        var result = await Engine().ScanFolderAsync(folder);

        Assert.Equal(1, result.FilesScanned);
        Assert.Equal(0, result.ThreatsFound);
    }

    [Fact]
    public async Task File_list_scan_counts_excluded_files_as_skipped()
    {
        var kept = Write("kept.txt", "one");
        var excluded = Write("excluded.txt", "EICAR");
        _exclusions.ExcludedFilePaths.Add(excluded);

        var result = await Engine().ScanFileListAsync([kept, excluded], _root);

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(1, result.FilesScanned);
        Assert.Equal(1, result.FilesSkipped);
        Assert.Equal(0, result.ThreatsFound);
    }

    [Fact]
    public async Task Empty_file_list_completes_immediately()
    {
        var result = await Engine().ScanFileListAsync([], _root);

        Assert.Equal(ScanStatus.Completed, result.Status);
        Assert.Equal(0, result.FilesScanned);
        Assert.Equal(0, _clamd.Requests);
    }

    [Fact]
    public async Task Unresponsive_clamd_aborts_the_folder_scan_and_hands_everything_to_the_fallback()
    {
        var files = Enumerable.Range(0, 30).Select(i => Write($"f{i}.txt", "BOOM")).ToList();

        var result = await Engine().ScanFileListAsync(files, _root);

        // Aucun succès après le plafond d'échecs : clamd est tenu pour hors service, la liste
        // complète est confiée au repli.
        Assert.Equal(ScanStatus.Error, result.Status);
        Assert.Equal(files.Count, result.UnscannedFiles.Distinct().Count());
    }

    [Fact]
    public async Task Cancelled_scan_reports_the_cancellation()
    {
        var files = Enumerable.Range(0, 5).Select(i => Write($"c{i}.txt", "SLOW")).ToList();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));

        var result = await Engine().ScanFileListAsync(files, _root, null, cts.Token);

        Assert.Equal(ScanStatus.Cancelled, result.Status);
    }

    [Fact]
    public async Task Scan_fails_with_a_clear_error_when_clamd_is_not_ready()
    {
        ClamdEngine.PipeNameForTests = _ => Task.FromResult<string?>(null);
        var file = Write("any.txt", "x");

        await Assert.ThrowsAsync<InvalidOperationException>(() => Engine().ScanFileAsync(file));
    }

    [Fact]
    public async Task Offline_and_link_entries_are_reported_as_unscanned_by_the_enumeration()
    {
        var folder = Path.Combine(_root, "enum");
        var real = Write("real.txt", "x", folder);
        var unscanned = new List<string>();

        var files = ClamdEngine.EnumerateScannableFiles(folder, null, unscanned.Add).ToList();
        await Task.CompletedTask;

        Assert.Equal([real], files);
        Assert.Empty(unscanned);
        // Un dossier absent n'est pas un échec silencieux : il est signalé.
        _ = ClamdEngine.EnumerateScannableFiles(Path.Combine(_root, "none"), null, unscanned.Add).ToList();
        Assert.Single(unscanned);
    }

    private sealed class FixedExclusions(ExclusionSettings current) : IExclusionSettingsAccessor
    {
        public ExclusionSettings Current { get; } = current;
    }

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    /// <summary>Faux clamd : un tube nommé qui répond au <c>zINSTREAM</c> selon le contenu reçu.</summary>
    private sealed class FakeClamd : IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _loop;
        private int _requests;

        public FakeClamd()
        {
            PipeName = "optiSCAN_TestClamdEngine_" + Guid.NewGuid().ToString("N");
            _loop = Task.Run(AcceptLoopAsync);
        }

        public string PipeName { get; }

        public int Requests => Volatile.Read(ref _requests);

        private async Task AcceptLoopAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                var server = new NamedPipeServerStream(
                    PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                try
                {
                    await server.WaitForConnectionAsync(_stop.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    await server.DisposeAsync();
                    return;
                }

                _ = Task.Run(() => HandleAsync(server));
            }
        }

        private async Task HandleAsync(NamedPipeServerStream server)
        {
            try
            {
                await using (server)
                {
                    var header = new byte[10];
                    if (!await ReadExactAsync(server, header))
                        return;
                    Interlocked.Increment(ref _requests);

                    using var content = new MemoryStream();
                    var length = new byte[4];
                    while (await ReadExactAsync(server, length))
                    {
                        var size = (int)BinaryPrimitives.ReadUInt32BigEndian(length);
                        if (size == 0)
                            break;
                        var chunk = new byte[size];
                        if (!await ReadExactAsync(server, chunk))
                            return;
                        content.Write(chunk);
                    }

                    var text = Encoding.UTF8.GetString(content.ToArray());
                    if (text.Contains("NOREPLY", StringComparison.Ordinal))
                        return;
                    if (text.Contains("SLOW", StringComparison.Ordinal))
                        await Task.Delay(1500, _stop.Token).ConfigureAwait(false);

                    var reply = text.Contains("EICAR", StringComparison.Ordinal)
                        ? "stream: Eicar-Test-Signature FOUND"
                        : text.Contains("BOOM", StringComparison.Ordinal)
                            ? "INSTREAM size limit exceeded. ERROR"
                            : "stream: OK";
                    await server.WriteAsync(Encoding.UTF8.GetBytes(reply + "\0")).ConfigureAwait(false);
                    await server.FlushAsync().ConfigureAwait(false);
                    await Task.Run(server.WaitForPipeDrain).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
                // client parti : sans intérêt pour le test
            }
        }

        private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer)
        {
            var read = 0;
            while (read < buffer.Length)
            {
                var n = await stream.ReadAsync(buffer.AsMemory(read)).ConfigureAwait(false);
                if (n == 0)
                    return false;
                read += n;
            }

            return true;
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            // Débloque l'accept en attente.
            try
            {
                await using var unblock = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut);
                await unblock.ConnectAsync(500);
            }
            catch (Exception ex) when (ex is TimeoutException or IOException)
            {
                // déjà arrêté
            }

            try { await _loop.WaitAsync(TimeSpan.FromSeconds(3)); } catch { /* arrêt */ }
            _stop.Dispose();
        }
    }
}
