// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class YaraRulesCacheSupportTests : IDisposable
{
    private const string CompilerA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string CompilerB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    private readonly string _rulesDir;

    public YaraRulesCacheSupportTests()
    {
        _rulesDir = Path.Combine(Path.GetTempPath(), "optiscan_yara_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_rulesDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_rulesDir, recursive: true); } catch { }
    }

    [Fact]
    public void IsCompiledUpToDate_false_when_stamp_missing()
    {
        var yar = Path.Combine(_rulesDir, "a.yar");
        File.WriteAllText(yar, "rule test { condition: false }");
        var yarc = Path.Combine(_rulesDir, "_compiled.yarc");
        File.WriteAllBytes(yarc, [1, 2, 3]);
        var stamp = Path.Combine(_rulesDir, "_compiled.stamp");
        Assert.False(YaraRulesCacheSupport.IsCompiledUpToDate(_rulesDir, yarc, stamp, CompilerA));
    }

    [Fact]
    public void IsCompiledUpToDate_true_when_stamp_matches_rules()
    {
        var yar = Path.Combine(_rulesDir, "a.yar");
        File.WriteAllText(yar, "rule test { condition: false }");
        var files = Directory.GetFiles(_rulesDir, "*.yar");
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        var stampPath = Path.Combine(_rulesDir, "_compiled.stamp");
        YaraRulesCacheSupport.WriteCompiledStamp(stampPath, files, CompilerA);
        var yarc = Path.Combine(_rulesDir, "_compiled.yarc");
        File.WriteAllBytes(yarc, [1]);

        Assert.True(YaraRulesCacheSupport.IsCompiledUpToDate(_rulesDir, yarc, stampPath, CompilerA));
    }

    [Fact]
    public void IsCompiledUpToDate_false_after_rule_file_changes()
    {
        var yar = Path.Combine(_rulesDir, "a.yar");
        File.WriteAllText(yar, "rule test { condition: false }");
        var files = Directory.GetFiles(_rulesDir, "*.yar");
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        var stampPath = Path.Combine(_rulesDir, "_compiled.stamp");
        YaraRulesCacheSupport.WriteCompiledStamp(stampPath, files, CompilerA);
        var yarc = Path.Combine(_rulesDir, "_compiled.yarc");
        File.WriteAllBytes(yarc, [1]);

        File.AppendAllText(yar, "\n// modified");

        Assert.False(YaraRulesCacheSupport.IsCompiledUpToDate(_rulesDir, yarc, stampPath, CompilerA));
    }

    [Fact]
    public void ComputeRulesDirectoryFingerprint_is_stable_for_same_files()
    {
        var yar = Path.Combine(_rulesDir, "b.yar");
        File.WriteAllText(yar, "rule x { condition: false }");
        var files = Directory.GetFiles(_rulesDir, "*.yar");
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        var a = YaraRulesCacheSupport.ComputeRulesDirectoryFingerprint(files);
        var b = YaraRulesCacheSupport.ComputeRulesDirectoryFingerprint(files);
        Assert.Equal(a, b);
        Assert.NotEqual("EMPTY", a);
    }

    [Fact]
    public void Compiled_cache_from_another_compiler_fingerprint_is_rejected()
    {
        var yar = Path.Combine(_rulesDir, "a.yar");
        File.WriteAllText(yar, "rule test { condition: false }");
        var files = Directory.GetFiles(_rulesDir, "*.yar");
        Array.Sort(files, StringComparer.OrdinalIgnoreCase);
        var stampPath = Path.Combine(_rulesDir, "_compiled.stamp");
        YaraRulesCacheSupport.WriteCompiledStamp(stampPath, files, CompilerB);
        var yarc = Path.Combine(_rulesDir, "_compiled.yarc");
        File.WriteAllBytes(yarc, [1]);

        Assert.False(YaraRulesCacheSupport.IsCompiledUpToDate(_rulesDir, yarc, stampPath, CompilerA));
        Assert.True(YaraRulesCacheSupport.IsCompiledUpToDate(_rulesDir, yarc, stampPath, CompilerB));
    }

    [Fact]
    public void Compiler_fingerprint_is_the_sha256_of_the_file()
    {
        var compiler = Path.Combine(_rulesDir, "yarac64.exe");
        File.WriteAllBytes(compiler, [1, 2, 3, 4]);
        var again = Path.Combine(_rulesDir, "yarac-same.exe");
        File.WriteAllBytes(again, [1, 2, 3, 4]);
        var other = Path.Combine(_rulesDir, "yarac-other.exe");
        File.WriteAllBytes(other, [1, 2, 3, 5]);

        var hash = YaraRulesCacheSupport.CompilerFingerprint(compiler);
        Assert.Equal(64, hash.Length);
        Assert.Equal(hash, YaraRulesCacheSupport.CompilerFingerprint(again));
        Assert.NotEqual(hash, YaraRulesCacheSupport.CompilerFingerprint(other));
        Assert.Equal(string.Empty, YaraRulesCacheSupport.CompilerFingerprint(Path.Combine(_rulesDir, "absent.exe")));
    }

    [Fact]
    public void Legacy_stamp_without_compiler_version_is_rejected()
    {
        var yar = Path.Combine(_rulesDir, "a.yar");
        File.WriteAllText(yar, "rule test { condition: false }");
        var yarc = Path.Combine(_rulesDir, "_compiled.yarc");
        File.WriteAllBytes(yarc, [1]);
        File.WriteAllText(Path.Combine(_rulesDir, "_compiled.stamp"), "AABBCC");

        Assert.False(YaraRulesCacheSupport.IsCompiledUpToDate(_rulesDir, yarc, Path.Combine(_rulesDir, "_compiled.stamp"), CompilerA));
    }
}
