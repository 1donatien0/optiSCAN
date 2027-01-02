// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Cas limites de <see cref="QuarantineManager"/> : migration de l'ancien format de fichier, blobs
/// altérés ou absents, manifeste illisible, dossier déplacé, refus sous SYSTEM, entrées d'un autre
/// processus et chemins de périphérique. Chaque test travaille dans son propre dossier temporaire.
/// </summary>
public sealed class QuarantineManagerIntegrityTests : IDisposable
{
    private const byte LegacyXor = 0x5A;
    private const int HeaderSize = 33;

    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_qi_" + Guid.NewGuid().ToString("N"));
    private readonly List<QuarantineManager> _managers = [];

    public QuarantineManagerIntegrityTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        foreach (var m in _managers)
            m.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private QuarantineManager Manager(string dir)
    {
        var manager = new QuarantineManager(dir);
        _managers.Add(manager);
        return manager;
    }

    private (string Path, byte[] Payload) Sample(string name, int length = 64)
    {
        var path = Path.Combine(_root, name);
        var payload = new byte[length];
        new Random(42).NextBytes(payload);
        File.WriteAllBytes(path, payload);
        return (path, payload);
    }

    private static ThreatInfo Threat(string path) => new() { FilePath = path, VirusName = "Test.Quarantine" };

    private QuarantineEntry Quarantined(QuarantineManager manager, string name, out byte[] payload, int length = 64)
    {
        var sample = Sample(name, length);
        payload = sample.Payload;
        Assert.True(manager.Quarantine(Threat(sample.Path)));
        return Assert.Single(manager.GetEntries(), e => string.Equals(e.OriginalPath, sample.Path, StringComparison.OrdinalIgnoreCase));
    }

    private static async Task<bool> WaitFor(Func<bool> condition, int milliseconds = 10_000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(milliseconds);
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
                return true;
            await Task.Delay(50);
        }
        return condition();
    }

    // ── Ancien format de fichier ────────────────────────────────────────────────────

    [Fact]
    public async Task Legacy_xor_blob_is_migrated_to_the_authenticated_format_at_startup()
    {
        var dir = Path.Combine(_root, "q");
        byte[] payload;
        string blobPath;
        string id;
        using (var first = new QuarantineManager(dir))
        {
            var entry = Quarantined(first, "legacy.bin", out payload);
            blobPath = entry.QuarantinePath;
            id = entry.Id;
        }
        File.WriteAllBytes(blobPath, payload.Select(b => (byte)(b ^ LegacyXor)).ToArray());

        var second = Manager(dir);

        Assert.True(await WaitFor(() => new FileInfo(blobPath).Length == payload.Length + HeaderSize),
            "le fichier de quarantaine n'a pas été migré");
        Assert.True(second.Restore(id));
        Assert.Equal(payload, File.ReadAllBytes(Path.Combine(_root, "legacy.bin")));
    }

    [Fact]
    public async Task Legacy_blob_whose_content_does_not_match_the_signed_hash_is_left_alone_and_unreadable()
    {
        var dir = Path.Combine(_root, "q");
        string blobPath;
        string id;
        using (var first = new QuarantineManager(dir))
        {
            var entry = Quarantined(first, "forged.bin", out var payload);
            blobPath = entry.QuarantinePath;
            id = entry.Id;
            File.WriteAllBytes(blobPath, payload.Select(b => (byte)((b ^ LegacyXor) + 1)).ToArray());
        }
        var forged = File.ReadAllBytes(blobPath);

        var second = Manager(dir);
        await Task.Delay(1500);

        Assert.Equal(forged, File.ReadAllBytes(blobPath));
        Assert.False(second.Restore(id));
        Assert.NotNull(second.FindEntry(id));
    }

    // ── Blobs altérés ou absents ────────────────────────────────────────────────────

    [Fact]
    public void Blob_with_a_flipped_ciphertext_byte_is_refused()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var entry = Quarantined(manager, "flip.bin", out _);
        var raw = File.ReadAllBytes(entry.QuarantinePath);
        raw[^1] ^= 0xFF;
        File.WriteAllBytes(entry.QuarantinePath, raw);

        Assert.Null(manager.TryReadVerifiedPlaintext(entry));
        Assert.False(manager.Restore(entry.Id));
    }

    [Fact]
    public void Blob_with_an_unknown_format_version_is_refused()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var entry = Quarantined(manager, "version.bin", out _);
        var raw = File.ReadAllBytes(entry.QuarantinePath);
        raw[4] = 0x7F;
        File.WriteAllBytes(entry.QuarantinePath, raw);

        Assert.Null(manager.TryReadVerifiedPlaintext(entry));
    }

    [Fact]
    public void Entry_whose_hash_no_longer_matches_the_content_is_refused()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var entry = Quarantined(manager, "hash.bin", out var payload);
        Assert.Equal(payload, manager.TryReadVerifiedPlaintext(entry));
        entry.Sha256 = new string('0', 64);

        Assert.Null(manager.TryReadVerifiedPlaintext(entry));
    }

    [Fact]
    public void Missing_blob_yields_nothing_to_restore()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var entry = Quarantined(manager, "gone.bin", out _);
        File.Delete(entry.QuarantinePath);

        Assert.False(manager.Restore(entry.Id));
    }

    // ── Refus à la mise en quarantaine ──────────────────────────────────────────────

    [Fact]
    public void Content_that_changed_since_the_scan_or_a_malformed_hash_is_refused()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var sample = Sample("scanned.bin");

        Assert.False(manager.Quarantine(Threat(sample.Path), Guid.Empty, "not-hex"));
        Assert.False(manager.Quarantine(Threat(sample.Path), Guid.Empty, new string('A', 64)));
        Assert.True(File.Exists(sample.Path));
        Assert.Empty(manager.GetEntries());
    }

    [Fact]
    public void Quarantine_records_the_session_and_accepts_the_matching_scan_hash()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var sample = Sample("hashed.bin");
        var sessionId = Guid.NewGuid();
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(sample.Payload));

        Assert.True(manager.Quarantine(Threat(sample.Path), sessionId, hash));

        Assert.Equal(sessionId, Assert.Single(manager.GetEntries()).SourceSessionId);
    }

    [Fact]
    public void Quarantine_run_as_system_accepts_a_location_ordinary_users_can_write()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var sample = Sample("system.bin");

        Assert.True(manager.Quarantine(Threat(sample.Path), Guid.Empty, null, ProcessTrust.System));
        Assert.False(File.Exists(sample.Path));
    }

    [Fact]
    public void Read_failures_leave_the_original_in_place_and_wipe_the_buffer()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var incomplete = Sample("incomplete.bin");
        var thrown = Sample("thrown.bin");

        manager.ForceIncompleteRead = true;
        Assert.False(manager.Quarantine(Threat(incomplete.Path)));
        manager.ForceIncompleteRead = false;

        manager.ThrowAfterRead = true;
        Assert.False(manager.Quarantine(Threat(thrown.Path)));
        manager.ThrowAfterRead = false;

        Assert.True(File.Exists(incomplete.Path));
        Assert.True(File.Exists(thrown.Path));
        Assert.All(manager.ExposedPlaintext!, b => Assert.Equal(0, b));
        Assert.Empty(manager.GetEntries());
    }

    // ── Manifeste et dossier ────────────────────────────────────────────────────────

    [Fact]
    public void Unreadable_manifest_leaves_the_quarantine_open_but_empty()
    {
        var dir = Path.Combine(_root, "q");
        using (var first = new QuarantineManager(dir))
            Quarantined(first, "before.bin", out _);
        File.WriteAllText(Path.Combine(dir, "manifest.json"), "{ ceci n'est pas un manifeste");

        var second = Manager(dir);

        Assert.True(second.IsAvailable);
        Assert.Empty(second.GetEntries());
        Quarantined(second, "after.bin", out _);
    }

    [Fact]
    public void Entries_follow_a_quarantine_folder_that_was_moved()
    {
        var oldDir = Path.Combine(_root, "old");
        var newDir = Path.Combine(_root, "new");
        string id;
        byte[] payload;
        using (var first = new QuarantineManager(oldDir))
        {
            var entry = Quarantined(first, "moved.bin", out payload);
            id = entry.Id;
        }
        Directory.Move(oldDir, newDir);

        var second = Manager(newDir);

        var rebased = second.FindEntry(id);
        Assert.NotNull(rebased);
        Assert.StartsWith(newDir, rebased!.QuarantinePath, StringComparison.OrdinalIgnoreCase);
        Assert.True(second.Restore(id));
        Assert.Equal(payload, File.ReadAllBytes(Path.Combine(_root, "moved.bin")));
    }

    [Fact]
    public void External_restore_completion_removes_the_entry_and_its_blob_once()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var entry = Quarantined(manager, "external.bin", out _);
        var blob = entry.QuarantinePath;

        Assert.True(manager.CompleteExternalRestore(entry));
        Assert.False(File.Exists(blob));
        Assert.Null(manager.FindEntry(entry.Id));
        Assert.False(manager.CompleteExternalRestore(entry));
    }

    [Fact]
    public void Restoring_into_a_protected_system_folder_is_refused_and_keeps_the_entry()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        var entry = Quarantined(manager, "sensitive.bin", out _);

        Assert.False(manager.RestoreTo(entry.Id, Environment.GetFolderPath(Environment.SpecialFolder.Windows)));
        Assert.False(manager.RestoreTo("unknown", _root));
        Assert.NotNull(manager.FindEntry(entry.Id));
    }

    [Fact]
    public void Purge_removes_only_entries_older_than_the_cutoff()
    {
        var manager = Manager(Path.Combine(_root, "q"));
        Quarantined(manager, "a.bin", out _);
        Quarantined(manager, "b.bin", out _);

        Assert.Equal(0, manager.PurgeOlderThan(DateTime.Now.AddDays(-1)));
        Assert.Equal(2, manager.PurgeOlderThan(DateTime.Now.AddMinutes(1)));
        Assert.Empty(manager.GetEntries());
        Assert.False(manager.DeletePermanently("unknown"));
    }

    // ── Chemins sensibles ───────────────────────────────────────────────────────────

    [Theory]
    [InlineData(@"\\.\COM1", true)]
    [InlineData(@"\\?\GLOBALROOT\Device\x", true)]
    [InlineData(@"\\?\Volume{00000000-0000-0000-0000-000000000000}\x", true)]
    [InlineData(@"\??\C:\x", true)]
    public void Device_paths_are_always_sensitive(string path, bool expected) =>
        Assert.Equal(expected, QuarantineManager.IsSensitivePath(path));

    [Fact]
    public void Win32_device_prefixes_are_stripped_only_for_drive_and_unc_paths()
    {
        Assert.True(QuarantineManager.TryStripWin32DevicePrefix(@"\\?\C:\a\b.exe", out var drive));
        Assert.Equal(@"C:\a\b.exe", drive);
        Assert.True(QuarantineManager.TryStripWin32DevicePrefix(@"\\?\UNC\host\share\x", out var unc));
        Assert.Equal(@"\\host\share\x", unc);
        Assert.True(QuarantineManager.TryStripWin32DevicePrefix(@"C:\plain\x", out var plain));
        Assert.Equal(@"C:\plain\x", plain);
        Assert.False(QuarantineManager.TryStripWin32DevicePrefix(@"\\?\Volume{x}\y", out _));
    }

    [Fact]
    public void Short_names_cannot_hide_a_protected_folder()
    {
        if (!Directory.Exists(@"C:\PROGRA~1"))
            Assert.Skip("noms courts 8.3 désactivés sur ce volume");

        Assert.True(QuarantineManager.IsSensitivePath(@"C:\PROGRA~1\vendor\app.exe"));
        Assert.True(QuarantineManager.IsSensitivePath(@"\\?\C:\Windows\System32\x.dll"));
        Assert.False(QuarantineManager.IsSensitivePath(Path.Combine(_root, "ordinary.exe")));
    }
}
