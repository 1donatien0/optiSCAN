// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.RegularExpressions;

namespace optiSCAN.Tests;

/// <summary>
/// L'épinglage ClamAV / YARA de <c>scripts/runtime-versions.json</c> reste cohérent
/// avec le script qui télécharge et vérifie les archives.
/// </summary>
public sealed class RuntimeVersionsPinTests
{
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "optiSCAN.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    [Fact]
    public void ClamAV_pin_names_the_archive_and_the_Talos_key()
    {
        var root = RepoRoot();
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "scripts", "runtime-versions.json")));
        var pin = doc.RootElement;
        var version = pin.GetProperty("clamavVersion").GetString();
        Assert.False(string.IsNullOrWhiteSpace(version));

        var x64 = pin.GetProperty("clamavWinX64Url").GetString()!;
        var x86 = pin.GetProperty("clamavWinX86Url").GetString()!;
        Assert.EndsWith($"clamav-{version}.win.x64.zip", x64, StringComparison.Ordinal);
        Assert.EndsWith($"clamav-{version}.win.win32.zip", x86, StringComparison.Ordinal);
        Assert.StartsWith("https://www.clamav.net/downloads/production/", x64, StringComparison.Ordinal);
        Assert.StartsWith("https://www.clamav.net/downloads/production/", x86, StringComparison.Ordinal);
        AssertSha256(pin.GetProperty("clamavWinX64Sha256").GetString());
        AssertSha256(pin.GetProperty("clamavWinX86Sha256").GetString());

        Assert.Equal("5BADCA2665EF59DCF8A23D8B707F0DB480836771", pin.GetProperty("clamavSigningKeyFingerprint").GetString());
        var keyRel = pin.GetProperty("clamavSigningKeyFile").GetString()!;
        Assert.True(File.Exists(Path.Combine(root, keyRel.Replace('/', Path.DirectorySeparatorChar))));

        var verifiedOn = DateOnly.Parse(pin.GetProperty("verifiedOn").GetString()!);
        Assert.True(verifiedOn <= DateOnly.FromDateTime(DateTime.Now));

        var notices = File.ReadAllText(Path.Combine(root, "installer", "licenses", "THIRD-PARTY-NOTICES.md"));
        Assert.Contains($"| {version} |", notices, StringComparison.Ordinal);
        Assert.Contains($"tree/clamav-{version}", notices, StringComparison.Ordinal);

        var fetch = File.ReadAllText(Path.Combine(root, "scripts", "fetch-runtime-deps.ps1"));
        Assert.Contains("Assert-PinnedSha256", fetch, StringComparison.Ordinal);
        Assert.Contains("Assert-TalosSignature", fetch, StringComparison.Ordinal);
        Assert.Contains("clamavSigningKeyFingerprint", fetch, StringComparison.Ordinal);

        var ci = File.ReadAllText(Path.Combine(root, ".github", "workflows", "ci.yml"));
        Assert.Contains("fetch-runtime-deps.ps1 -RequireSignature", ci, StringComparison.Ordinal);
    }

    [Fact]
    public void Yara_pin_names_its_archive()
    {
        var root = RepoRoot();
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "scripts", "runtime-versions.json")));
        var pin = doc.RootElement;
        var version = pin.GetProperty("yaraVersion").GetString();
        Assert.Equal("4.6.0", version);
        Assert.Equal(version, pin.GetProperty("yaraLatestSourceVersion").GetString());
        var url = pin.GetProperty("yaraWin64Url").GetString()!;
        Assert.StartsWith("https://github.com/VirusTotal/yara/releases/download/v4.6.0/", url, StringComparison.Ordinal);
        Assert.EndsWith("yara-4.6.0-2443-win64.zip", url, StringComparison.Ordinal);
        AssertSha256(pin.GetProperty("yaraWin64Sha256").GetString());
        Assert.Equal("5E7124F173ED442458429AC0F79A4DB2C024CC183C595737D477A7575D81E6DC", pin.GetProperty("yaraWin64Sha256").GetString());
    }

    private static void AssertSha256(string? hash)
    {
        Assert.NotNull(hash);
        Assert.Matches(new Regex("^[0-9A-F]{64}$", RegexOptions.CultureInvariant), hash);
    }
}
