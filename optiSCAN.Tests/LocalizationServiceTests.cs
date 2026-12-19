// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Services;

namespace optiSCAN.Tests;

[CollectionDefinition(nameof(UserPreferencesStorageTests), DisableParallelization = true)]
public sealed class LocalizationServiceTestsCollection;

[Collection(nameof(UserPreferencesStorageTests))]
public sealed class LocalizationServiceTests : IDisposable
{
    private readonly string _dir;
    private readonly string _dat;
    private readonly string _legacy;

    public LocalizationServiceTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), "optiscan_loc_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_dir);
        _dat = Path.Combine(_dir, "preferences.dat");
        _legacy = Path.Combine(_dir, "preferences.json");
        LocalizationService.ApplyCulture("fr-FR");
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
        LocalizationService.ApplyCulture("fr-FR");
    }

    [Fact]
    public void English_culture_returns_english_nav_labels()
    {
        LocalizationService.ApplyCulture("en-US");
        Assert.Equal("Home", LocalizationService.GetString("Nav_Home"));
        Assert.Equal("Antivirus", LocalizationService.GetString("Nav_Antivirus"));
        Assert.True(LocalizationService.IsEnglish);
    }

    [Fact]
    public void French_culture_returns_french_nav_labels()
    {
        LocalizationService.ApplyCulture("fr-FR");
        Assert.Equal("Accueil", LocalizationService.GetString("Nav_Home"));
        Assert.False(LocalizationService.IsEnglish);
    }

    [Fact]
    public void NormalizeCulture_maps_short_names()
    {
        LocalizationService.ApplyCulture("en");
        Assert.True(LocalizationService.IsEnglish);
        LocalizationService.ApplyCulture("fr");
        Assert.False(LocalizationService.IsEnglish);
    }

    [Fact]
    public void GetString_returns_empty_for_a_blank_key_and_the_key_when_unknown()
    {
        Assert.Equal(string.Empty, LocalizationService.GetString(""));
        Assert.Equal("Missing_Key_For_Coverage", LocalizationService.GetString("Missing_Key_For_Coverage"));
    }

    [Fact]
    public void Format_returns_the_template_when_arguments_do_not_match()
    {
        LocalizationService.ApplyCulture("fr-FR");
        var formatted = LocalizationService.Format("Nav_Home", "unused");
        Assert.Equal("Accueil", formatted);

        var broken = LocalizationService.Format("ScanSummary_Running");
        Assert.Equal(LocalizationService.GetString("ScanSummary_Running"), broken);
    }

    [Theory]
    [InlineData(ScanType.File, "ScanType_File")]
    [InlineData(ScanType.Folder, "ScanType_Folder")]
    [InlineData(ScanType.FullScan, "ScanType_Full")]
    [InlineData(ScanType.QuickScan, "ScanType_Quick")]
    [InlineData(ScanType.RemovableDrive, "ScanType_Removable")]
    [InlineData(ScanType.RealTime, "ScanType_RealTime")]
    public void ScanTypeDisplay_uses_the_localized_label(ScanType type, string key)
    {
        LocalizationService.ApplyCulture("fr-FR");
        Assert.Equal(LocalizationService.GetString(key), LocalizationService.ScanTypeDisplay(type));
    }

    [Fact]
    public void ScanTypeDisplay_falls_back_for_an_unknown_value()
    {
        LocalizationService.ApplyCulture("en-US");
        Assert.Equal(
            LocalizationService.GetString("ScanType_Default"),
            LocalizationService.ScanTypeDisplay((ScanType)999));
    }

    [Fact]
    public void ScanSummaryDisplay_covers_each_status()
    {
        LocalizationService.ApplyCulture("fr-FR");
        var duration = TimeSpan.FromSeconds(12);

        Assert.Contains("3", LocalizationService.ScanSummaryDisplay(ScanStatus.Running, 3, 0, duration, null));
        Assert.Contains("8", LocalizationService.ScanSummaryDisplay(ScanStatus.Completed, 8, 0, duration, null));
        Assert.Contains("2", LocalizationService.ScanSummaryDisplay(ScanStatus.Completed, 8, 2, duration, null));
        Assert.Contains("4", LocalizationService.ScanSummaryDisplay(ScanStatus.Cancelled, 4, 0, duration, null));
        Assert.Contains("disk", LocalizationService.ScanSummaryDisplay(ScanStatus.Error, 4, 0, duration, "disk"));
        Assert.Contains("2", LocalizationService.ScanSummaryDisplay(ScanStatus.Error, 4, 2, duration, "disk"));
        Assert.Equal(
            LocalizationService.GetString("ScanSummary_Unknown"),
            LocalizationService.ScanSummaryDisplay((ScanStatus)999, 1, 0, duration, null));
    }

    [Fact]
    public void RecentTargetLabel_uses_scan_kind_or_the_display_name()
    {
        LocalizationService.ApplyCulture("fr-FR");
        Assert.Equal(LocalizationService.GetString("Recent_QuickScan"), LocalizationService.RecentTargetLabel(ScanType.QuickScan, "x"));
        Assert.Equal(LocalizationService.GetString("Recent_FullScan"), LocalizationService.RecentTargetLabel(ScanType.FullScan, "x"));
        Assert.Contains("Docs", LocalizationService.RecentTargetLabel(ScanType.Folder, "Docs"));
        Assert.Contains("a.exe", LocalizationService.RecentTargetLabel(ScanType.File, "a.exe"));
        Assert.Equal("usb", LocalizationService.RecentTargetLabel(ScanType.RemovableDrive, "usb"));
    }

    [Theory]
    [InlineData(512, "Size_B")]
    [InlineData(2048, "Size_KB")]
    [InlineData(2 * 1024 * 1024, "Size_MB")]
    [InlineData(3L * 1024 * 1024 * 1024, "Size_GB")]
    public void ByteSizeFormat_picks_the_unit(long bytes, string key)
    {
        LocalizationService.ApplyCulture("fr-FR");
        var text = ByteSizeFormat.Format(bytes);
        Assert.False(string.IsNullOrWhiteSpace(text));
        if (key == "Size_B")
            Assert.Contains("o", text);
        else if (key == "Size_KB")
            Assert.Contains("Ko", text);
        else if (key == "Size_MB")
            Assert.Contains("Mo", text);
        else
            Assert.Contains("Go", text);
    }

    [Fact]
    public void Resx_FR_and_EN_have_same_keys()
    {
        // Charge les deux fichiers resx et vérifie la parité des clés.
        var assembly = typeof(LocalizationService).Assembly;

        var frKeys  = GetResxKeys(assembly, "optiSCAN.Resources.UiStrings",    "fr-FR");
        var enKeys  = GetResxKeys(assembly, "optiSCAN.Resources.UiStrings",    "en-US");

        var missingInEn = frKeys.Except(enKeys).OrderBy(k => k).ToList();
        var missingInFr = enKeys.Except(frKeys).OrderBy(k => k).ToList();

        Assert.True(missingInEn.Count == 0,
            $"Clés présentes en FR mais absentes en EN ({missingInEn.Count}) :\n{string.Join("\n", missingInEn)}");
        Assert.True(missingInFr.Count == 0,
            $"Clés présentes en EN mais absentes en FR ({missingInFr.Count}) :\n{string.Join("\n", missingInFr)}");
    }

    private static HashSet<string> GetResxKeys(System.Reflection.Assembly asm, string baseName, string culture)
    {
        var rm = new System.Resources.ResourceManager(baseName, asm);
        var ci = System.Globalization.CultureInfo.GetCultureInfo(culture);
        using var rs = rm.GetResourceSet(ci, createIfNotExists: true, tryParents: false);
        if (rs == null) return new HashSet<string>();

        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in rs)
            keys.Add((string)entry.Key);
        return keys;
    }
}
