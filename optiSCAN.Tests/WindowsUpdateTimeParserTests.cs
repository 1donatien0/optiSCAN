// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;

namespace optiSCAN.Tests;

[Collection("Localization")]
public sealed class WindowsUpdateTimeParserTests
{
    [Fact]
    public void TryParseWmiUtc14_parses_registry_style_timestamp()
    {
        var ok = optiSCAN.Services.WindowsUpdateTimeParser.TryParseWmiUtc14(
            "20250315143000.000000+000",
            out var utc);

        Assert.True(ok);
        Assert.Equal(2025, utc.Year);
        Assert.Equal(3, utc.Month);
        Assert.Equal(15, utc.Day);
        Assert.Equal(DateTimeKind.Utc, utc.Kind);
    }

    [Theory]
    [InlineData("fr-FR")]
    [InlineData("en-US")]
    public void TryParseHotfixInstalledOn_reads_month_first_whatever_the_culture(string cultureName)
    {
        // Date de référence fixe : le contrôle « pas dans le futur » ne dépend pas du jour du test.
        var now = new DateTime(2027, 1, 15, 12, 0, 0, DateTimeKind.Local);
        WithCulture(cultureName, () =>
        {
            Assert.True(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn("1/12/2026", now, out var january));
            Assert.Equal(new DateTime(2026, 1, 12), january);
            Assert.Equal(DateTimeKind.Local, january.Kind);

            Assert.True(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn("3/11/2026", now, out var march));
            Assert.Equal(new DateTime(2026, 3, 11), march);

            Assert.True(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn("12/25/2026", now, out var december));
            Assert.Equal(new DateTime(2026, 12, 25), december);
        });
    }

    [Theory]
    [InlineData("fr-FR")]
    [InlineData("en-US")]
    public void TryParseHotfixInstalledOn_skips_values_that_are_not_month_first(string cultureName)
    {
        WithCulture(cultureName, () =>
        {
            Assert.False(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn(null, out _));
            Assert.False(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn("", out _));
            Assert.False(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn("   ", out _));
            Assert.False(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn("23-10-2013", out _));
            Assert.False(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn("not-a-date", out _));
        });
    }

    [Fact]
    public void TryParseHotfixInstalledOn_reads_compact_and_filetime_forms()
    {
        var now = new DateTime(2026, 12, 19, 12, 0, 0, DateTimeKind.Local);

        Assert.True(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn("20261210", now, out var compact));
        Assert.Equal(new DateTime(2026, 12, 10), compact);

        var fileTime = new DateTime(2026, 12, 9, 15, 30, 0, DateTimeKind.Utc).ToFileTimeUtc();
        Assert.True(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn(fileTime.ToString("x16"), now, out var fromFileTime));
        Assert.Equal(new DateTime(2026, 12, 9, 15, 30, 0, DateTimeKind.Utc), fromFileTime.ToUniversalTime());
    }

    [Theory]
    [InlineData("12/25/2030")]   // dans le futur : horloge faussée ou valeur corrompue
    [InlineData("1/1/1601")]     // avant Windows Update
    [InlineData("25/12/2026")]   // jour d'abord : ambigu, refusé
    [InlineData("0000000000000000")]
    [InlineData("pas une date")]
    public void TryParseHotfixInstalledOn_rejects_implausible_values(string raw)
    {
        var now = new DateTime(2026, 12, 19, 12, 0, 0, DateTimeKind.Local);

        Assert.False(optiSCAN.Services.WindowsUpdateTimeParser.TryParseHotfixInstalledOn(raw, now, out _));
    }

    [Theory]
    [InlineData(500, 40, 0, 40)]
    [InlineData(40, 40, 0, 40)]
    [InlineData(12, 40, 0, 12)]
    [InlineData(1, 40, 0, 1)]
    public void RecentHistoryWindow_starts_at_the_newest_entry(int total, int max, int expectedStart, int expectedCount)
    {
        // L'historique WUA est trié du plus récent au plus ancien : lire depuis la fin donnerait
        // les mises à jour les plus anciennes.
        var (start, count) = optiSCAN.Services.WindowsUpdateTimeParser.RecentHistoryWindow(total, max);

        Assert.Equal(expectedStart, start);
        Assert.Equal(expectedCount, count);
        Assert.True(start + count <= total);
    }

    [Theory]
    [InlineData(0, 40)]
    [InlineData(-1, 40)]
    [InlineData(10, 0)]
    public void RecentHistoryWindow_is_empty_without_history(int total, int max)
    {
        var (_, count) = optiSCAN.Services.WindowsUpdateTimeParser.RecentHistoryWindow(total, max);

        Assert.Equal(0, count);
    }

    private static void WithCulture(string cultureName, Action action)
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(cultureName);
            action();
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }
}
