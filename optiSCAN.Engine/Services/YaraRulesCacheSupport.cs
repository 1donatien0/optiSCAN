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
        /// <c>true</c> si le binaire compilé correspond aux .yar actuels et au compilateur
        /// <paramref name="compilerVersion"/>. Un cache produit par une autre version
        /// (par exemple 4.5.5 relu par 4.6.0) est refusé : le format compilé peut changer.
        /// </summary>
        public static bool IsCompiledUpToDate(
            string rulesDirectory, string compiledRulesPath, string compiledStampPath, string compilerVersion)
        {
            if (string.IsNullOrWhiteSpace(compilerVersion)) return false;
            if (!File.Exists(compiledRulesPath)) return false;
            if (!File.Exists(compiledStampPath)) return false;
            try
            {
                var files = Directory.GetFiles(rulesDirectory, "*.yar");
                if (files.Length == 0) return false;
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                var currentStamp = FormatStamp(compilerVersion, ComputeRulesDirectoryFingerprint(files));
                var savedStamp = File.ReadAllText(compiledStampPath, Encoding.UTF8).Replace("\r\n", "\n").Trim();
                return string.Equals(currentStamp, savedStamp, StringComparison.Ordinal);
            }
            catch (Exception ignored) when (!ignored.IsFatal())
            {
                return false;
            }
        }

        /// <summary>Stamp : version du compilateur, puis empreinte des .yar.</summary>
        public static string FormatStamp(string compilerVersion, string rulesFingerprint) =>
            "compiler " + compilerVersion.Trim() + "\n" + rulesFingerprint;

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

        public static void WriteCompiledStamp(string compiledStampPath, string[] sortedYarFiles, string compilerVersion)
        {
            var stamp = FormatStamp(compilerVersion, ComputeRulesDirectoryFingerprint(sortedYarFiles));
            File.WriteAllText(compiledStampPath, stamp + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
    }
}
