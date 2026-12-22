// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace optiSCAN.Services;

/// <summary>Paquet YARA-Forge approuvé, soit par le binaire, soit par un manifeste signé.</summary>
internal sealed class YaraForgeApprovedPackage
{
    public required string Tag { get; init; }
    public required string Asset { get; init; }
    public required long Size { get; init; }
    public required byte[] Sha256 { get; init; }
    public long Sequence { get; init; }
}

/// <summary>
/// Manifeste signé qui peut approuver un paquet YARA-Forge plus récent que celui épinglé
/// dans le binaire. La clé privée correspondante n'est pas dans le dépôt.
/// </summary>
internal static class YaraForgeManifest
{
    internal const int FormatVersion = 1;
    internal const string ManifestUrl =
        "https://github.com/1donatien0/optiSCAN/releases/download/yara-manifest/yara-manifest.json";
    internal const string SignatureUrl =
        "https://github.com/1donatien0/optiSCAN/releases/download/yara-manifest/yara-manifest.sig";

    /// <summary>Clé publique ECDSA P-256, format SubjectPublicKeyInfo.</summary>
    internal const string PublicKeySpki =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUeaaj6nMi3PluVuazmbr3G4E6Dwnr6EXs5hN2ntop0nryYx9hEKYc185O96m6pz/h7QwY6IpDBD5SWg0AzvEjQ==";

    /// <summary>Seconde clé acceptée pendant une rotation. Vide tant qu'aucune rotation n'est ouverte.</summary>
    internal const string NextPublicKeySpki = "";

    /// <summary>
    /// Clés acceptées par le binaire : la clé courante, plus la suivante pendant une rotation.
    /// Les tests passent leurs propres clés à la surcharge de <c>TryAccept</c> qui les reçoit :
    /// aucune clé de remplacement globale ni modifiable n'existe, dans aucun binaire.
    /// </summary>
    internal static IReadOnlyList<string> TrustedPublicKeys() =>
        string.IsNullOrEmpty(NextPublicKeySpki) ? [PublicKeySpki] : [PublicKeySpki, NextPublicKeySpki];

    private static readonly HashSet<string> AllowedFields = new(StringComparer.Ordinal)
    {
        "format", "sequence", "expires", "tag", "asset", "size", "sha256",
    };

    internal static YaraForgeApprovedPackage PinnedPackage() => new()
    {
        Tag = YaraForgePackageIntegrity.TrustedTag,
        Asset = YaraForgePackageIntegrity.TrustedAssetName,
        Size = YaraForgePackageIntegrity.TrustedAssetSize,
        Sha256 = Convert.FromHexString(YaraForgePackageIntegrity.TrustedSha256Hex),
        Sequence = 0,
    };

    internal static bool IsAllowedManifestUrl(string? url) =>
        IsPinnedHttps(url, ManifestUrl) || IsPinnedHttps(url, SignatureUrl);

    /// <summary>
    /// Vérifie la signature et le contenu. <paramref name="minimumSequence"/> est exclusif
    /// pour un manifeste nouvellement téléchargé, et inclusif quand on relit celui déjà accepté.
    /// </summary>
    internal static bool TryAccept(
        byte[]? manifestBytes,
        byte[]? signature,
        long minimumSequence,
        bool sequenceMustIncrease,
        string? installedTag,
        DateTime utcNow,
        out YaraForgeApprovedPackage? package) =>
        TryAccept(manifestBytes, signature, minimumSequence, sequenceMustIncrease, installedTag, utcNow,
            TrustedPublicKeys(), out package);

    /// <summary>Même contrôle, avec les clés publiques acceptées fournies par l'appelant.</summary>
    internal static bool TryAccept(
        byte[]? manifestBytes,
        byte[]? signature,
        long minimumSequence,
        bool sequenceMustIncrease,
        string? installedTag,
        DateTime utcNow,
        IReadOnlyList<string> trustedPublicKeys,
        out YaraForgeApprovedPackage? package)
    {
        package = null;
        if (manifestBytes is not { Length: > 0 } || signature is not { Length: > 0 })
            return false;
        if (!SignatureMatches(manifestBytes, signature, trustedPublicKeys))
            return false;
        if (!TryRead(manifestBytes, out var parsed) || parsed == null)
            return false;
        if (parsed.ExpiresUtc.Date < utcNow.Date)
            return false;
        if (sequenceMustIncrease ? parsed.Sequence <= minimumSequence : parsed.Sequence < minimumSequence)
            return false;
        if (string.CompareOrdinal(parsed.Tag, YaraForgePackageIntegrity.TrustedTag) < 0)
            return false;
        if (!string.IsNullOrWhiteSpace(installedTag)
            && string.CompareOrdinal(parsed.Tag, installedTag) < 0)
            return false;

        package = new YaraForgeApprovedPackage
        {
            Tag = parsed.Tag,
            Asset = parsed.Asset,
            Size = parsed.Size,
            Sha256 = parsed.Sha256,
            Sequence = parsed.Sequence,
        };
        return true;
    }

    private static bool SignatureMatches(byte[] manifestBytes, byte[] signature, IReadOnlyList<string> trustedPublicKeys)
    {
        foreach (var key in trustedPublicKeys)
        {
            if (!string.IsNullOrEmpty(key) && Verify(key, manifestBytes, signature))
                return true;
        }
        return false;
    }

    private static bool Verify(string spki, byte[] manifestBytes, byte[] signature)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(spki), out _);
            return ecdsa.VerifyData(
                manifestBytes,
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            return false;
        }
    }

    private static bool TryRead(byte[] manifestBytes, out ParsedManifest? parsed)
    {
        parsed = null;
        try
        {
            using var doc = JsonDocument.Parse(manifestBytes);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return false;

            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in doc.RootElement.EnumerateObject())
            {
                if (!AllowedFields.Contains(property.Name) || !seen.Add(property.Name))
                    return false;
            }

            if (seen.Count != AllowedFields.Count)
                return false;

            if (!doc.RootElement.GetProperty("format").TryGetInt32(out var format) || format != FormatVersion)
                return false;
            if (!doc.RootElement.GetProperty("sequence").TryGetInt64(out var sequence) || sequence <= 0)
                return false;
            if (doc.RootElement.GetProperty("expires").ValueKind != JsonValueKind.String)
                return false;
            var expiresText = doc.RootElement.GetProperty("expires").GetString();
            if (!DateTime.TryParseExact(expiresText, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var expires))
                return false;
            if (doc.RootElement.GetProperty("tag").ValueKind != JsonValueKind.String)
                return false;
            var tag = doc.RootElement.GetProperty("tag").GetString();
            if (tag is not { Length: 8 } || !tag.All(char.IsAsciiDigit))
                return false;
            if (doc.RootElement.GetProperty("asset").ValueKind != JsonValueKind.String)
                return false;
            var asset = doc.RootElement.GetProperty("asset").GetString();
            if (asset is null || !string.Equals(asset, YaraForgePackageIntegrity.TrustedAssetName, StringComparison.Ordinal))
                return false;
            if (!doc.RootElement.GetProperty("size").TryGetInt64(out var size)
                || size <= 0
                || size > YaraForgePackageIntegrity.MaxPackageBytes)
                return false;
            if (doc.RootElement.GetProperty("sha256").ValueKind != JsonValueKind.String)
                return false;
            var sha = doc.RootElement.GetProperty("sha256").GetString();
            if (sha is not { Length: 64 })
                return false;
            byte[] hash;
            try { hash = Convert.FromHexString(sha); }
            catch (FormatException) { return false; }

            parsed = new ParsedManifest(sequence, expires, tag, asset, size, hash);
            return true;
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            return false;
        }
    }

    private static bool IsPinnedHttps(string? url, string expected) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps
        && uri.IsDefaultPort
        && string.IsNullOrEmpty(uri.UserInfo)
        && string.IsNullOrEmpty(uri.Query)
        && string.IsNullOrEmpty(uri.Fragment)
        && string.Equals(uri.AbsoluteUri, expected, StringComparison.Ordinal);

    private sealed record ParsedManifest(
        long Sequence,
        DateTime ExpiresUtc,
        string Tag,
        string Asset,
        long Size,
        byte[] Sha256);
}
