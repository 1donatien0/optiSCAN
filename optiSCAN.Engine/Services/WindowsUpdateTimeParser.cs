// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;

namespace optiSCAN.Services
{
    /// <summary>Parse les horodatages Windows Update (format WMI UTC 14 chiffres, date InstalledOn des correctifs).</summary>
    internal static class WindowsUpdateTimeParser
    {
        // Formes textuelles de Win32_QuickFixEngineering.InstalledOn, indépendantes de la région.
        private static readonly string[] HotfixDateFormats = { "M/d/yyyy", "MM/dd/yyyy", "yyyyMMdd" };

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
        /// Parse <c>Win32_QuickFixEngineering.InstalledOn</c>. Windows rend cette valeur sous trois
        /// formes : <c>M/d/yyyy</c> (format américain, quelle que soit la région), <c>yyyyMMdd</c>
        /// sur certaines installations, ou un FILETIME en hexadécimal (16 chiffres, UTC). Les
        /// deux premières sont des dates locales, le FILETIME est converti en heure locale.
        /// Aucun format jour/mois n'est accepté : il réintroduirait l'ambiguïté (1/12 = 12 janvier).
        /// Une date postérieure à <paramref name="nowLocal"/> d'un jour ou plus (horloge faussée,
        /// valeur corrompue) est refusée : elle ferait passer la machine pour « à jour » indéfiniment.
        /// </summary>
        public static bool TryParseHotfixInstalledOn(string? raw, out DateTime local) =>
            TryParseHotfixInstalledOn(raw, DateTime.Now, out local);

        internal static bool TryParseHotfixInstalledOn(string? raw, DateTime nowLocal, out DateTime local)
        {
            local = default;
            if (string.IsNullOrWhiteSpace(raw))
                return false;
            var value = raw.Trim();

            if (!TryParseHotfixValue(value, out local))
                return false;

            if (local.Year < 1990 || local > nowLocal.AddDays(1))
            {
                local = default;
                return false;
            }
            return true;
        }

        private static bool TryParseHotfixValue(string value, out DateTime local)
        {
            if (DateTime.TryParseExact(value, HotfixDateFormats, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeLocal, out local))
                return true;

            if (value.Length == 16
                && long.TryParse(value, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var fileTime)
                && fileTime > 0)
            {
                try
                {
                    local = DateTime.FromFileTimeUtc(fileTime).ToLocalTime();
                    return true;
                }
                catch (ArgumentOutOfRangeException)
                {
                    // FILETIME hors de la plage de DateTime : valeur ignorée.
                }
            }

            local = default;
            return false;
        }

        /// <summary>
        /// Fenêtre à passer à <c>IUpdateSearcher.QueryHistory(startIndex, count)</c> pour lire les
        /// <paramref name="maxEntries"/> entrées les plus récentes. L'historique WUA est trié du plus
        /// récent au plus ancien et son index commence à 0 : la fenêtre part donc toujours de 0.
        /// </summary>
        public static (int StartIndex, int Count) RecentHistoryWindow(int totalCount, int maxEntries)
        {
            if (totalCount <= 0 || maxEntries <= 0)
                return (0, 0);
            return (0, Math.Min(totalCount, maxEntries));
        }

        public static DateTime? MaxUtc(DateTime? a, DateTime? b)
        {
            if (!a.HasValue) return b;
            if (!b.HasValue) return a;
            return a.Value >= b.Value ? a : b;
        }
    }
}
