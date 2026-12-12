// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;

namespace optiSCAN.Services
{
    /// <summary>Parse les horodatages Windows Update (format WMI UTC 14 chiffres, date InstalledOn des correctifs).</summary>
    internal static class WindowsUpdateTimeParser
    {
        // Win32_QuickFixEngineering.InstalledOn est toujours rendu en M/d/yyyy, quelle que soit la
        // région de l'utilisateur. Pas de format jour/mois : il réintroduirait l'ambiguïté.
        private static readonly string[] HotfixDateFormats = { "M/d/yyyy", "MM/dd/yyyy" };

        public static bool TryParseWmiUtc14(string? wmiUtc, out DateTime utc)
        {
            utc = default;
            if (string.IsNullOrWhiteSpace(wmiUtc) || wmiUtc.Length < 14)
                return false;

            return DateTime.TryParseExact(
                wmiUtc.Substring(0, 14),
                "yyyyMMddHHmmss",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out utc);
        }

        /// <summary>
        /// Parse la date locale <c>InstalledOn</c> d'un correctif WMI en respectant le format
        /// américain quelle que soit la culture courante. Les autres formes renvoyées par Windows
        /// (jour d'abord, FILETIME hexadécimal, chaîne vide) sont ignorées.
        /// </summary>
        public static bool TryParseHotfixInstalledOn(string? raw, out DateTime local)
        {
            local = default;
            if (string.IsNullOrWhiteSpace(raw))
                return false;

            return DateTime.TryParseExact(
                raw,
                HotfixDateFormats,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal,
                out local);
        }

        public static DateTime? MaxUtc(DateTime? a, DateTime? b)
        {
            if (!a.HasValue) return b;
            if (!b.HasValue) return a;
            return a.Value >= b.Value ? a : b;
        }
    }
}
