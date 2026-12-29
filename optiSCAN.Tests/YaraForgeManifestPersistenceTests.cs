// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Persistance du dernier manifeste YARA accepté. La vérification de signature et le paquet épinglé
/// ne sont pas simulés : un manifeste non signé doit toujours être refusé, d'où le repli attendu.
/// </summary>
public sealed class YaraForgeManifestPersistenceTests : IDisposable
{
    private readonly string _rules = Path.Combine(Path.GetTempPath(), "optiscan_yfm_" + Guid.NewGuid().ToString("N"), "rules");

    public void Dispose()
    {
        try { Directory.Delete(Path.GetDirectoryName(_rules)!, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private static T Call<T>(YaraForgeUpdater updater, string method, params object?[] args)
    {
        var m = typeof(YaraForgeUpdater).GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.NotNull(m);
        return (T)m!.Invoke(updater, args)!;
    }

    [Fact]
    public void Accepted_manifest_is_persisted_with_its_signature_and_sequence()
    {
        var updater = new YaraForgeUpdater(_rules);

        Assert.Equal(0L, Call<long>(updater, "ReadAcceptedSequence"));
        Call<object>(updater, "PersistAcceptedManifest", new byte[] { 1, 2, 3 }, new byte[] { 4, 5 }, 7L);

        Assert.Equal(7L, Call<long>(updater, "ReadAcceptedSequence"));
        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(Path.Combine(_rules, ".optiscan-yara-manifest.json")));
        Assert.Equal(new byte[] { 4, 5 }, File.ReadAllBytes(Path.Combine(_rules, ".optiscan-yara-manifest.sig")));
    }

    [Fact]
    public void Stored_manifest_without_a_valid_signature_is_never_accepted()
    {
        var updater = new YaraForgeUpdater(_rules);
        Directory.CreateDirectory(_rules);

        var args = new object?[] { 0L, null };
        var missing = Call<bool>(updater, "TryReadStoredManifest", args);
        Assert.False(missing);

        File.WriteAllBytes(Path.Combine(_rules, ".optiscan-yara-manifest.json"), "{}"u8.ToArray());
        File.WriteAllBytes(Path.Combine(_rules, ".optiscan-yara-manifest.sig"), new byte[64]);
        args = [0L, null];
        var forged = Call<bool>(updater, "TryReadStoredManifest", args);

        Assert.False(forged);
        Assert.Null(args[1]);
    }

    [Fact]
    public void Corrupt_sequence_file_reads_as_zero()
    {
        var updater = new YaraForgeUpdater(_rules);
        Directory.CreateDirectory(_rules);
        File.WriteAllText(Path.Combine(_rules, ".optiscan-yara-manifest-seq"), "pas un nombre");

        Assert.Equal(0L, Call<long>(updater, "ReadAcceptedSequence"));
    }

    [Fact]
    public void Persisted_version_and_date_are_restored_by_a_new_instance()
    {
        Directory.CreateDirectory(_rules);
        File.WriteAllText(Path.Combine(_rules, ".optiscan-yara-meta.txt"), "20260101\n2026-01-01T10:00:00.0000000Z");

        var updater = new YaraForgeUpdater(_rules);

        Assert.Equal("20260101", updater.LastVersion);
        Assert.NotNull(updater.LastUpdateTime);
        Assert.Equal("20260101", updater.GetRulesPackVersionDisplay());
    }
}
