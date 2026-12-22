// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class TerminalColumnWidthTests
{
    [Theory]
    [InlineData("Git", 3)]
    [InlineData("\u5FAE\u4FE1", 4)]             // CJK
    [InlineData("\uFF21\uFF22", 4)]             // formes pleine largeur
    [InlineData("\uD55C\uAE00", 4)]             // Hangul
    [InlineData("\U0001F600", 2)]               // emoji
    [InlineData("\U0001FAE0", 2)]               // emoji récent (Unicode 14)
    [InlineData("Cafe\u0301", 4)]               // é décomposé : la marque combinante ne compte pas
    [InlineData("a\u200Db", 2)]                 // ZWJ
    [InlineData("\u2764\uFE0F", 1)]             // cœur + sélecteur de variante
    [InlineData("\u3248", 1)]                   // largeur ambiguë : une colonne
    public void Width_follows_east_asian_width_and_zero_width_marks(string text, int expected) =>
        Assert.Equal(expected, TerminalColumnWidth.Of(text));

    [Fact]
    public void Lone_surrogate_counts_as_one_column()
    {
        // Construit à l'exécution : une moitié de paire isolée ne survit pas au passage par InlineData.
        var text = new string(new[] { (char)0xD800, 'x' });
        Assert.Equal(2, TerminalColumnWidth.Of(text));
    }

    [Fact]
    public void Slice_keeps_combining_marks_with_their_base_letter()
    {
        //        colonnes : 0123456789
        var line = "Cafe\u0301    Foo.Bar";

        Assert.Equal("Cafe\u0301", TerminalColumnWidth.Slice(line, 0, 8));
        Assert.Equal("Foo.Bar", TerminalColumnWidth.Slice(line, 8, int.MaxValue));
    }

    [Fact]
    public void Slice_maps_columns_after_wide_characters()
    {
        var line = "\u5FAE\u4FE1    Tencent.WeChat";

        Assert.Equal(8, TerminalColumnWidth.ColumnAt(line, line.IndexOf('T')));
        Assert.Equal("Tencent.WeChat", TerminalColumnWidth.Slice(line, 8, int.MaxValue));
        Assert.Equal(string.Empty, TerminalColumnWidth.Slice(line, 40, int.MaxValue));
    }
}
