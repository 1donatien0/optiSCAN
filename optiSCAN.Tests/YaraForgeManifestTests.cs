// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Les manifestes sont signés par une clé de test créée pour chaque test et passée explicitement
/// à TryAccept : la clé privée de publication n'est jamais nécessaire (ni en local, ni en CI), et
/// aucun état global n'est modifié, d'où des tests parallélisables.
/// </summary>
public sealed class YaraForgeManifestTests : IDisposable
{
    private const string NewerTag = "20261101";
    private const long NewerSize = 1800000;
    private const string NewerSha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private readonly ECDsa _signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly string[] _testKeys;

    public YaraForgeManifestTests()
    {
        _testKeys = [Convert.ToBase64String(_signer.ExportSubjectPublicKeyInfo())];
    }

    public void Dispose() => _signer.Dispose();

    /// <summary>TryAccept avec la seule clé de test du fixture.</summary>
    private bool TryAccept(
        byte[]? manifest,
        byte[]? signature,
        long minimumSequence,
        bool sequenceMustIncrease,
        string? installedTag,
        DateTime utcNow,
        out YaraForgeApprovedPackage? package) =>
        YaraForgeManifest.TryAccept(
            manifest, signature, minimumSequence, sequenceMustIncrease, installedTag, utcNow, _testKeys, out package);

    [Fact]
    public void Signed_manifest_approves_the_package_it_names()
    {
        var (manifest, signature) = Sign(ManifestJson(sequence: 2, expires: "2027-12-31", tag: NewerTag));
        Assert.True(TryAccept(
            manifest, signature, minimumSequence: 1, sequenceMustIncrease: true, installedTag: "20261026",
            utcNow: new DateTime(2026, 12, 19, 0, 0, 0, DateTimeKind.Utc), out var package));
        Assert.NotNull(package);
        Assert.Equal(NewerTag, package!.Tag);
        Assert.Equal(NewerSize, package.Size);
        Assert.Equal(Convert.FromHexString(NewerSha), package.Sha256);

        var asset = JsonNode.Parse($$"""{"name":"yara-forge-rules-core.zip","size":{{NewerSize}},"digest":"sha256:{{NewerSha}}"}""");
        Assert.True(YaraForgePackageIntegrity.TryGetApprovedDigest(
            package, NewerTag, "yara-forge-rules-core.zip", asset, out var size, out var hash));
        Assert.Equal(NewerSize, size);
        Assert.Equal(package.Sha256, hash);
        Assert.True(YaraForgePackageIntegrity.IsAllowedDownloadUrl(
            "https://github.com/YARAHQ/yara-forge/releases/download/20261101/yara-forge-rules-core.zip",
            NewerTag,
            "yara-forge-rules-core.zip",
            package.Tag));
    }

    [Fact]
    public void Manifest_is_refused_when_the_signature_is_missing_wrong_or_from_another_key()
    {
        var manifest = Encoding.UTF8.GetBytes(ManifestJson(sequence: 2, expires: "2027-12-31", tag: NewerTag));
        var (_, signature) = SignBytes(manifest);
        Assert.False(Accept(manifest, null));
        Assert.False(Accept(manifest, []));

        var wrong = (byte[])signature.Clone();
        wrong[0] ^= 0xFF;
        Assert.False(Accept(manifest, wrong));

        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var otherSignature = other.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        Assert.False(Accept(manifest, otherSignature));
    }

    [Fact]
    public void Manifest_is_refused_when_expired_replayed_older_unknown_or_mismatched()
    {
        var now = new DateTime(2026, 12, 19, 0, 0, 0, DateTimeKind.Utc);
        var (expired, expiredSig) = Sign(ManifestJson(sequence: 3, expires: "2026-01-01", tag: NewerTag));
        Assert.False(TryAccept(expired, expiredSig, 1, true, "20261026", now, out _));

        var (replay, replaySig) = Sign(ManifestJson(sequence: 2, expires: "2027-12-31", tag: NewerTag));
        Assert.False(TryAccept(replay, replaySig, 2, true, "20261026", now, out _));
        Assert.False(TryAccept(replay, replaySig, 3, true, "20261026", now, out _));

        var (older, olderSig) = Sign(ManifestJson(sequence: 4, expires: "2027-12-31", tag: "20261001"));
        Assert.False(TryAccept(older, olderSig, 1, true, null, now, out _));

        var (unknown, unknownSig) = Sign(ManifestJson(sequence: 4, expires: "2027-12-31", tag: NewerTag)[..^1] + ",\"extra\":1}");
        Assert.False(TryAccept(unknown, unknownSig, 1, true, null, now, out _));

        var (ok, okSig) = Sign(ManifestJson(sequence: 4, expires: "2027-12-31", tag: NewerTag));
        Assert.True(TryAccept(ok, okSig, 1, true, null, now, out var package));
        var wrongSize = JsonNode.Parse("""{"name":"yara-forge-rules-core.zip","size":1,"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}""");
        var wrongHash = JsonNode.Parse("""{"name":"yara-forge-rules-core.zip","size":1800000,"digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}""");
        Assert.False(YaraForgePackageIntegrity.TryGetApprovedDigest(package!, NewerTag, "yara-forge-rules-core.zip", wrongSize, out _, out _));
        Assert.False(YaraForgePackageIntegrity.TryGetApprovedDigest(package!, NewerTag, "yara-forge-rules-core.zip", wrongHash, out _, out _));
    }

    [Fact]
    public void Shipped_public_key_is_a_P256_key_and_rejects_a_signature_from_another_key()
    {
        var trusted = YaraForgeManifest.TrustedPublicKeys();
        Assert.Contains(YaraForgeManifest.PublicKeySpki, trusted);
        Assert.Equal(string.IsNullOrEmpty(YaraForgeManifest.NextPublicKeySpki) ? 1 : 2, trusted.Count);

        using var shipped = ECDsa.Create();
        shipped.ImportSubjectPublicKeyInfo(Convert.FromBase64String(YaraForgeManifest.PublicKeySpki), out _);
        Assert.Equal(256, shipped.KeySize);
        Assert.Equal(
            Convert.FromBase64String(YaraForgeManifest.PublicKeySpki),
            shipped.ExportSubjectPublicKeyInfo());

        // Surcharge de production (clés du binaire) : la signature de la clé de test est refusée.
        var (manifest, signature) = Sign(ManifestJson(sequence: 2, expires: "2027-12-31", tag: NewerTag));
        Assert.False(YaraForgeManifest.TryAccept(
            manifest, signature, 0, true, null, new DateTime(2026, 12, 19, 0, 0, 0, DateTimeKind.Utc), out _));
    }

    [Fact]
    public void During_a_key_rotation_either_key_is_accepted()
    {
        using var next = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string[] keys = [_testKeys[0], Convert.ToBase64String(next.ExportSubjectPublicKeyInfo())];
        var manifest = Encoding.UTF8.GetBytes(ManifestJson(sequence: 2, expires: "2027-12-31", tag: NewerTag));
        var now = new DateTime(2026, 12, 19, 0, 0, 0, DateTimeKind.Utc);

        var bySigner = _signer.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var byNext = next.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        Assert.True(YaraForgeManifest.TryAccept(manifest, bySigner, 0, true, null, now, keys, out _));
        Assert.True(YaraForgeManifest.TryAccept(manifest, byNext, 0, true, null, now, keys, out _));

        // Clé vide ou illisible dans la liste : ignorée, jamais acceptée.
        Assert.False(YaraForgeManifest.TryAccept(manifest, byNext, 0, true, null, now, ["", "pas-du-base64"], out _));
    }

    [Fact]
    public void A_DER_encoded_signature_is_refused()
    {
        var manifest = Encoding.UTF8.GetBytes(ManifestJson(sequence: 2, expires: "2027-12-31", tag: NewerTag));
        var der = _signer.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        Assert.False(Accept(manifest, der));
    }

    [Fact]
    public void Without_a_manifest_only_the_pinned_package_is_accepted()
    {
        Assert.False(YaraForgeManifest.TryAccept(null, null, 0, true, null, DateTime.UtcNow, out _));
        var pinned = YaraForgeManifest.PinnedPackage();
        Assert.Equal(YaraForgePackageIntegrity.TrustedTag, pinned.Tag);
        Assert.Equal(YaraForgePackageIntegrity.TrustedAssetSize, pinned.Size);
        Assert.Equal(Convert.FromHexString(YaraForgePackageIntegrity.TrustedSha256Hex), pinned.Sha256);

        var asset = JsonNode.Parse(
            $$"""{"name":"yara-forge-rules-core.zip","size":{{YaraForgePackageIntegrity.TrustedAssetSize}},"digest":"sha256:{{YaraForgePackageIntegrity.TrustedSha256Hex}}"}""");
        Assert.True(YaraForgePackageIntegrity.TryGetTrustedExpectedDigest(
            YaraForgePackageIntegrity.TrustedTag, YaraForgePackageIntegrity.TrustedAssetName, asset, out _, out _));
        Assert.False(YaraForgePackageIntegrity.TryGetTrustedExpectedDigest(
            NewerTag, YaraForgePackageIntegrity.TrustedAssetName, asset, out _, out _));
        Assert.False(YaraForgeManifest.IsAllowedManifestUrl("https://example.com/yara-manifest.json"));
        Assert.True(YaraForgeManifest.IsAllowedManifestUrl(YaraForgeManifest.ManifestUrl));
    }

    private bool Accept(byte[] manifest, byte[]? signature) =>
        TryAccept(manifest, signature, 0, true, null, new DateTime(2026, 12, 19, 0, 0, 0, DateTimeKind.Utc), out _);

    private (byte[] Manifest, byte[] Signature) Sign(string json) =>
        SignBytes(Encoding.UTF8.GetBytes(json));

    private (byte[] Manifest, byte[] Signature) SignBytes(byte[] manifest)
    {
        var signature = _signer.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return (manifest, signature);
    }

    private static string ManifestJson(long sequence, string expires, string tag) =>
        $$"""{"format":1,"sequence":{{sequence}},"expires":"{{expires}}","tag":"{{tag}}","asset":"yara-forge-rules-core.zip","size":{{NewerSize}},"sha256":"{{NewerSha}}"}""";
}
