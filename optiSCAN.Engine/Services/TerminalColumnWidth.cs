// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Globalization;
using System.Text;

namespace optiSCAN.Services
{
    /// <summary>
    /// Largeur d'affichage d'un texte en colonnes de console, pour lire les tableaux que winget
    /// aligne à l'écran. Un caractère pleine largeur (CJK, Hangul, formes pleine largeur, emoji)
    /// occupe deux colonnes ; une marque combinante, un sélecteur de variante ou un caractère de
    /// mise en forme (ZWJ, espace sans chasse) n'en occupe aucune ; tout le reste en occupe une.
    /// Les plages larges sont celles de la propriété East_Asian_Width = W ou F d'Unicode 15.1,
    /// regroupées ; un caractère absent de la table vaut une colonne.
    /// </summary>
    internal static class TerminalColumnWidth
    {
        // Plages [début, fin] triées, sans chevauchement : recherche dichotomique.
        private static readonly int[] WideRanges =
        {
            0x1100, 0x115F, 0x231A, 0x231B, 0x2329, 0x232A, 0x23E9, 0x23EC, 0x23F0, 0x23F0,
            0x23F3, 0x23F3, 0x25FD, 0x25FE, 0x2614, 0x2615, 0x2648, 0x2653, 0x267F, 0x267F,
            0x2693, 0x2693, 0x26A1, 0x26A1, 0x26AA, 0x26AB, 0x26BD, 0x26BE, 0x26C4, 0x26C5,
            0x26CE, 0x26CE, 0x26D4, 0x26D4, 0x26EA, 0x26EA, 0x26F2, 0x26F3, 0x26F5, 0x26F5,
            0x26FA, 0x26FA, 0x26FD, 0x26FD, 0x2705, 0x2705, 0x270A, 0x270B, 0x2728, 0x2728,
            0x274C, 0x274C, 0x274E, 0x274E, 0x2753, 0x2755, 0x2757, 0x2757, 0x2795, 0x2797,
            0x27B0, 0x27B0, 0x27BF, 0x27BF, 0x2B1B, 0x2B1C, 0x2B50, 0x2B50, 0x2B55, 0x2B55,
            0x2E80, 0x303E, 0x3041, 0x3247, 0x3250, 0x33FF, 0x3400, 0x4DBF, 0x4E00, 0x9FFF,
            0xA000, 0xA4CF,
            0xA960, 0xA97F, 0xAC00, 0xD7A3, 0xF900, 0xFAFF, 0xFE10, 0xFE19, 0xFE30, 0xFE6F,
            0xFF00, 0xFF60, 0xFFE0, 0xFFE6, 0x16FE0, 0x16FE4, 0x16FF0, 0x16FF1, 0x17000, 0x18CD5,
            0x18D00, 0x18D08, 0x1AFF0, 0x1B2FB, 0x1F004, 0x1F004, 0x1F0CF, 0x1F0CF, 0x1F18E, 0x1F18E,
            0x1F191, 0x1F19A, 0x1F200, 0x1F202, 0x1F210, 0x1F23B, 0x1F240, 0x1F248, 0x1F250, 0x1F251,
            0x1F260, 0x1F265, 0x1F300, 0x1F320, 0x1F32D, 0x1F335, 0x1F337, 0x1F37C, 0x1F37E, 0x1F393,
            0x1F3A0, 0x1F3CA, 0x1F3CF, 0x1F3D3, 0x1F3E0, 0x1F3F0, 0x1F3F4, 0x1F3F4, 0x1F3F8, 0x1F43E,
            0x1F440, 0x1F440, 0x1F442, 0x1F4FC, 0x1F4FF, 0x1F53D, 0x1F54B, 0x1F54E, 0x1F550, 0x1F567,
            0x1F57A, 0x1F57A, 0x1F595, 0x1F596, 0x1F5A4, 0x1F5A4, 0x1F5FB, 0x1F64F, 0x1F680, 0x1F6C5,
            0x1F6CC, 0x1F6CC, 0x1F6D0, 0x1F6D2, 0x1F6D5, 0x1F6D7, 0x1F6DC, 0x1F6DF, 0x1F6EB, 0x1F6EC,
            0x1F6F4, 0x1F6FC, 0x1F7E0, 0x1F7EB, 0x1F7F0, 0x1F7F0, 0x1F90C, 0x1F93A, 0x1F93C, 0x1F945,
            0x1F947, 0x1F9FF, 0x1FA70, 0x1FA7C, 0x1FA80, 0x1FA88, 0x1FA90, 0x1FABD, 0x1FABF, 0x1FAC5,
            0x1FACE, 0x1FADB, 0x1FAE0, 0x1FAE8, 0x1FAF0, 0x1FAF8, 0x20000, 0x2FFFD, 0x30000, 0x3FFFD,
        };

        /// <summary>Colonnes occupées par <paramref name="rune"/> : 0, 1 ou 2.</summary>
        internal static int Of(Rune rune)
        {
            var value = rune.Value;
            if (value < 0x20)
                return 0; // contrôles C0 : winget n'en écrit pas dans ses cellules
            if (value < 0x300)
                return 1; // ASCII et latin courant : chemin rapide

            switch (Rune.GetUnicodeCategory(rune))
            {
                case UnicodeCategory.NonSpacingMark:
                case UnicodeCategory.EnclosingMark:
                case UnicodeCategory.Format: // ZWJ, ZWNJ, marques de direction, espace sans chasse
                    return 0;
            }
            if (value is >= 0x1160 and <= 0x11FF)
                return 0; // voyelles et finales Hangul conjointes : elles se combinent à la syllabe

            return IsWide(value) ? 2 : 1;
        }

        internal static bool IsWide(int codePoint)
        {
            int lo = 0, hi = WideRanges.Length / 2 - 1;
            while (lo <= hi)
            {
                var mid = (lo + hi) >>> 1;
                if (codePoint < WideRanges[mid * 2])
                    hi = mid - 1;
                else if (codePoint > WideRanges[mid * 2 + 1])
                    lo = mid + 1;
                else
                    return true;
            }
            return false;
        }

        /// <summary>Largeur totale de <paramref name="text"/>, en colonnes.</summary>
        internal static int Of(string text) => ColumnAt(text, text.Length);

        /// <summary>Colonne (0-indexée) où commence le caractère d'index <paramref name="charIndex"/>.</summary>
        internal static int ColumnAt(string text, int charIndex)
        {
            var column = 0;
            var i = 0;
            var end = Math.Min(charIndex, text.Length);
            while (i < end)
            {
                column += Of(ReadRune(text, i, out var consumed));
                i += consumed;
            }
            return column;
        }

        /// <summary>
        /// Index du premier caractère qui commence à la colonne <paramref name="column"/> ou après.
        /// Les caractères de largeur nulle qui suivent un caractère restent attachés à lui.
        /// </summary>
        internal static int CharIndexAt(string text, int column)
        {
            var width = 0;
            var i = 0;
            while (i < text.Length)
            {
                var rune = ReadRune(text, i, out var consumed);
                var w = Of(rune);
                if (width >= column && w > 0)
                    break;
                width += w;
                i += consumed;
            }
            return i;
        }

        /// <summary>Texte compris entre deux colonnes d'affichage, sans les espaces de bord.</summary>
        internal static string Slice(string line, int startColumn, int endColumn)
        {
            var startChar = CharIndexAt(line, startColumn);
            if (startChar >= line.Length)
                return string.Empty;
            var endChar = endColumn == int.MaxValue ? line.Length : CharIndexAt(line, endColumn);
            return endChar <= startChar ? string.Empty : line[startChar..endChar].Trim();
        }

        // Une moitié de paire de substitution isolée compte comme U+FFFD (une colonne).
        private static Rune ReadRune(string text, int index, out int consumed)
        {
            if (Rune.DecodeFromUtf16(text.AsSpan(index), out var rune, out consumed) != OperationStatus.Done)
            {
                consumed = Math.Max(consumed, 1);
                return Rune.ReplacementChar;
            }
            return rune;
        }
    }
}
