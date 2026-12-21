// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class QuarantineManagerTests
{
    [Fact]
    public void Quarantine_then_Restore_roundtrip_preserves_content()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_q_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "quarantine");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);

        try
        {
            var payload = new byte[] { 1, 2, 3, 4, 5, 0x5A };
            File.WriteAllBytes(sample, payload);

            var qm = new QuarantineManager(qDir);
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest",
                FileSize = payload.Length,
                DetectedAt = DateTime.UtcNow,
            };

            Assert.True(qm.Quarantine(threat));
            Assert.False(File.Exists(sample));

            var entries = qm.GetEntries();
            Assert.Single(entries);
            var id = entries[0].Id;

            Assert.True(qm.Restore(id));
            Assert.True(File.Exists(sample));
            Assert.Equal(payload, File.ReadAllBytes(sample));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Quarantine_is_unavailable_when_new_master_key_cannot_be_persisted()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_qkey_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "quarantine");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllBytes(sample, new byte[] { 1, 2, 3 });
            using var qm = new QuarantineManager(
                qDir, preferences: null, persistNewKey: (_, _) => throw new IOException("écriture de clé simulée"));

            Assert.False(qm.IsAvailable);
            Assert.False(File.Exists(Path.Combine(qDir, ".key")));
            Assert.False(qm.Quarantine(new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest",
                FileSize = 3,
                DetectedAt = DateTime.UtcNow,
            }));
            Assert.True(File.Exists(sample));
            Assert.Empty(Directory.GetFiles(qDir, "*.quar"));
            Assert.Empty(qm.GetEntries());
            Assert.Equal(0, qm.PurgeAll());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Existing_quarantine_stays_readable_when_a_later_key_write_would_fail()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_qkeep_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "quarantine");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        try
        {
            var payload = new byte[] { 9, 8, 7 };
            File.WriteAllBytes(sample, payload);
            var qm = new QuarantineManager(qDir);
            Assert.True(qm.Quarantine(new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest",
                FileSize = payload.Length,
                DetectedAt = DateTime.UtcNow,
            }));
            qm.Dispose();

            var reloaded = new QuarantineManager(
                qDir,
                preferences: null,
                persistNewKey: (_, _) => throw new IOException("écriture de clé simulée"));
            var entries = reloaded.GetEntries();
            Assert.Single(entries);
            Assert.True(reloaded.Restore(entries[0].Id));
            Assert.Equal(payload, File.ReadAllBytes(sample));
            reloaded.Dispose();
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void GetEntriesPaged_empty_returns_empty()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_qp_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "q");
        try
        {
            var qm = new QuarantineManager(qDir);
            Assert.Empty(qm.GetEntriesPaged(0, 10));
            Assert.Empty(qm.GetEntriesPaged(0, 0));
            Assert.Empty(qm.GetEntriesPaged(5, 10));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void GetEntriesPaged_returns_window()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_qw_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "q");
        Directory.CreateDirectory(root);
        try
        {
            var qm = new QuarantineManager(qDir);
            for (int i = 0; i < 3; i++)
            {
                var f = Path.Combine(root, $"f{i}.txt");
                File.WriteAllText(f, $"x{i}");
                Assert.True(qm.Quarantine(new ThreatInfo
                {
                    FilePath = f,
                    VirusName = "T",
                    FileSize = new FileInfo(f).Length,
                    DetectedAt = DateTime.UtcNow,
                }));
            }

            Assert.Equal(3, qm.Count);
            var page = qm.GetEntriesPaged(1, 1);
            Assert.Single(page);
            Assert.Contains("f1.txt", page[0].OriginalPath, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    /// <summary>
    /// Mise à jour v1 → v2 : le HMAC du manifeste est calculé sur la sérialisation des
    /// entrées. Une entrée sans session d'origine doit se sérialiser exactement comme en
    /// version 1 (pas de clé SourceSessionId), sinon la quarantaine v1 est rejetée.
    /// </summary>
    [Fact]
    public void QuarantineEntry_without_session_serializes_like_v1_for_manifest_hmac()
    {
        var entry = new QuarantineEntry
        {
            Id = "abc",
            OriginalPath = @"C:\temp\x.exe",
            QuarantinePath = @"C:\q\abc.qbin",
            VirusName = "Eicar",
            QuarantinedAt = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc),
            OriginalSize = 68,
            Sha256 = "00",
        };

        var legacyJson = System.Text.Json.JsonSerializer.Serialize(new List<QuarantineEntry> { entry });
        Assert.DoesNotContain("SourceSessionId", legacyJson);

        entry.SourceSessionId = Guid.NewGuid();
        var v2Json = System.Text.Json.JsonSerializer.Serialize(new List<QuarantineEntry> { entry });
        Assert.Contains("SourceSessionId", v2Json);

        var roundTrip = System.Text.Json.JsonSerializer.Deserialize<List<QuarantineEntry>>(v2Json)!;
        Assert.Equal(entry.SourceSessionId, roundTrip[0].SourceSessionId);
    }

    [Fact]
    public void DeletePermanently_keeps_the_entry_when_the_manifest_cannot_be_saved()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_del_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "quarantine");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        string? hash = null;
        try
        {
            var payload = new byte[] { 4, 5, 6, 7, 8 };
            File.WriteAllBytes(sample, payload);
            Assert.True(ThreatRemediationService.TryCreateSafetyCopy(payload));

            var qm = new QuarantineManager(qDir);
            Assert.True(qm.Quarantine(Threat(sample, payload.Length)));
            var entry = Assert.Single(qm.GetEntries());
            hash = entry.Sha256;
            var quarantinePath = entry.QuarantinePath;

            using (new FileStream(Path.Combine(qDir, "manifest.json"), FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Assert.False(qm.DeletePermanently(entry.Id));
                Assert.Single(qm.GetEntries());
                Assert.True(File.Exists(quarantinePath));
                Assert.Equal(payload, ThreatRemediationService.TryReadSafetyCopy(hash));
                Assert.Equal(0, qm.PurgeAll());
                Assert.Single(qm.GetEntries());
            }

            qm.Dispose();
            var reloaded = new QuarantineManager(qDir);
            var again = Assert.Single(reloaded.GetEntries());
            Assert.Equal(entry.Id, again.Id);
            Assert.True(File.Exists(again.QuarantinePath));
            Assert.True(reloaded.Restore(again.Id));
            Assert.Equal(payload, File.ReadAllBytes(sample));
            reloaded.Dispose();
        }
        finally
        {
            if (hash != null)
                ThreatRemediationService.DeleteSafetyCopies(hash);
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void DeletePermanently_removes_the_entry_after_the_manifest_is_saved()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_delok_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "quarantine");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        string? hash = null;
        try
        {
            var payload = new byte[] { 9, 9, 9, 1 };
            File.WriteAllBytes(sample, payload);
            Assert.True(ThreatRemediationService.TryCreateSafetyCopy(payload));

            var qm = new QuarantineManager(qDir);
            Assert.True(qm.Quarantine(Threat(sample, payload.Length)));
            var entry = Assert.Single(qm.GetEntries());
            hash = entry.Sha256;

            Assert.True(qm.DeletePermanently(entry.Id));
            Assert.Empty(qm.GetEntries());
            Assert.False(File.Exists(entry.QuarantinePath));
            Assert.Null(ThreatRemediationService.TryReadSafetyCopy(hash));
            qm.Dispose();

            var reloaded = new QuarantineManager(qDir);
            Assert.Empty(reloaded.GetEntries());
            reloaded.Dispose();
        }
        finally
        {
            if (hash != null)
                ThreatRemediationService.DeleteSafetyCopies(hash);
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void DeletePermanently_drops_the_entry_even_if_the_encrypted_file_stays()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_delorphan_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "quarantine");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        try
        {
            var payload = new byte[] { 2, 4, 6, 8 };
            File.WriteAllBytes(sample, payload);
            var qm = new QuarantineManager(qDir);
            Assert.True(qm.Quarantine(Threat(sample, payload.Length)));
            var entry = Assert.Single(qm.GetEntries());

            using (new FileStream(entry.QuarantinePath, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Assert.True(qm.DeletePermanently(entry.Id));
                Assert.Empty(qm.GetEntries());
                Assert.True(File.Exists(entry.QuarantinePath));
            }

            qm.Dispose();
            var reloaded = new QuarantineManager(qDir);
            Assert.Empty(reloaded.GetEntries());
            reloaded.Dispose();
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void CompleteExternalRestore_keeps_the_entry_when_the_manifest_cannot_be_saved()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_ext_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "quarantine");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        try
        {
            var payload = new byte[] { 3, 1, 4, 1 };
            File.WriteAllBytes(sample, payload);
            var qm = new QuarantineManager(qDir);
            Assert.True(qm.Quarantine(Threat(sample, payload.Length)));
            var entry = Assert.Single(qm.GetEntries());

            using (new FileStream(Path.Combine(qDir, "manifest.json"), FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Assert.False(qm.CompleteExternalRestore(entry));
                Assert.Single(qm.GetEntries());
                Assert.True(File.Exists(entry.QuarantinePath));
            }

            Assert.True(qm.CompleteExternalRestore(entry));
            Assert.Empty(qm.GetEntries());
            Assert.False(File.Exists(entry.QuarantinePath));
            qm.Dispose();
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Plaintext_is_wiped_when_the_manifest_cannot_be_saved()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_wipe_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "quarantine");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllBytes(sample, [0x11, 0x22, 0x33, 0x44]);
            var first = Path.Combine(root, "first.bin");
            File.WriteAllBytes(first, [1, 1, 1, 1]);
            var qm = new QuarantineManager(qDir);
            Assert.True(qm.Quarantine(Threat(first)));
            using var locked = new FileStream(Path.Combine(qDir, "manifest.json"), FileMode.Open, FileAccess.Read, FileShare.None);
            var threat = Threat(sample);
            Assert.False(qm.Quarantine(threat));
            Assert.NotNull(QuarantineManager.ExposedPlaintext);
            Assert.All(QuarantineManager.ExposedPlaintext!, b => Assert.Equal(0, b));
            Assert.True(File.Exists(sample));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Plaintext_is_wiped_when_an_exception_follows_the_read()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_wipeex_" + Guid.NewGuid().ToString("N"));
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        QuarantineManager.ThrowAfterRead = true;
        try
        {
            File.WriteAllBytes(sample, [0xAB, 0xCD, 0xEF, 0x01]);
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            Assert.False(qm.Quarantine(Threat(sample)));
            Assert.NotNull(QuarantineManager.ExposedPlaintext);
            Assert.All(QuarantineManager.ExposedPlaintext!, b => Assert.Equal(0, b));
            Assert.True(File.Exists(sample));
        }
        finally
        {
            QuarantineManager.ThrowAfterRead = false;
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Plaintext_is_wiped_after_a_successful_quarantine()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_wipeok_" + Guid.NewGuid().ToString("N"));
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);
        try
        {
            File.WriteAllBytes(sample, [9, 8, 7, 6]);
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            Assert.True(qm.Quarantine(Threat(sample)));
            Assert.NotNull(QuarantineManager.ExposedPlaintext);
            Assert.All(QuarantineManager.ExposedPlaintext!, b => Assert.Equal(0, b));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    private static ThreatInfo Threat(string path) => new()
    {
        FilePath = path,
        VirusName = "UnitTest.Wipe",
        FileSize = 4,
        DetectedAt = DateTime.UtcNow,
    };

    private static ThreatInfo Threat(string path, int size) => new()
    {
        FilePath = path,
        VirusName = "UnitTest",
        FileSize = size,
        DetectedAt = DateTime.UtcNow,
    };
}
