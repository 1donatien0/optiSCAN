// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace optiSCAN.Services
{
    /// <summary>
    /// Empreinte et validité du cache <c>_compiled.yarc</c> / <c>_compiled.stamp</c>.
    /// </summary>
    internal static class YaraRulesCacheSupport
    {
        /// <summary>
        /// <c>true</c> si le binaire compilé correspond aux .yar actuels et à l'empreinte
        /// <paramref name="compilerFingerprint"/> de <c>yarac</c>. Un autre binaire, même
        /// de même numéro de version, invalide le cache.
        /// </summary>
        public static bool IsCompiledUpToDate(
            string rulesDirectory, string compiledRulesPath, string compiledStampPath, string compilerFingerprint)
        {
            if (string.IsNullOrWhiteSpace(compilerFingerprint)) return false;
            if (!File.Exists(compiledRulesPath)) return false;
            if (!File.Exists(compiledStampPath)) return false;
            try
            {
                var files = Directory.GetFiles(rulesDirectory, "*.yar");
                if (files.Length == 0) return false;
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                var currentStamp = FormatStamp(compilerFingerprint, ComputeRulesDirectoryFingerprint(files));
                var savedStamp = File.ReadAllText(compiledStampPath, Encoding.UTF8).Replace("\r\n", "\n").Trim();
                return string.Equals(currentStamp, savedStamp, StringComparison.Ordinal);
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return false;
            }
        }

        /// <summary>Stamp : empreinte SHA-256 de <c>yarac</c>, puis empreinte des .yar.</summary>
        public static string FormatStamp(string compilerFingerprint, string rulesFingerprint) =>
            "compiler " + compilerFingerprint.Trim() + "\n" + rulesFingerprint;

        /// <summary>SHA-256 du fichier <c>yarac</c>. Vide s'il est illisible. Aucun processus n'est lancé.</summary>
        public static string CompilerFingerprint(string compilerPath)
        {
            try
            {
                if (!File.Exists(compilerPath))
                    return string.Empty;
                using var stream = new FileStream(
                    compilerPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                return Convert.ToHexString(SHA256.HashData(stream));
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return string.Empty;
            }
        }

        /// <summary>Empreinte du dossier de règles (chemin + taille + LastWriteTimeUtc).</summary>
        public static string ComputeRulesDirectoryFingerprint(string[] sortedAbsolutePaths)
        {
            using var ms = new MemoryStream();
            foreach (var p in sortedAbsolutePaths)
            {
                if (!File.Exists(p))
                    continue;
                var fi = new FileInfo(p);
                var line = $"{p}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}\n";
                var b = Encoding.UTF8.GetBytes(line);
                ms.Write(b, 0, b.Length);
            }

            return ms.Length == 0
                ? "EMPTY"
                : Convert.ToHexString(SHA256.HashData(ms.ToArray()));
        }

        public static void WriteCompiledStamp(string compiledStampPath, string[] sortedYarFiles, string compilerFingerprint)
        {
            var stamp = FormatStamp(compilerFingerprint, ComputeRulesDirectoryFingerprint(sortedYarFiles));
            File.WriteAllText(compiledStampPath, stamp + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
    }
}
