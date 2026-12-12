// SPDX-License-Identifier: GPL-3.0-or-later
using Microsoft.Win32;
using System.IO;

namespace optiSCAN.Services;

/// <summary>
/// Gère l'entrée de lancement automatique de Windows. La commande écrite doit
/// utiliser le chemin de l'exécutable (Environment.ProcessPath) : Assembly.Location
/// pointe sur optiSCAN.dll pour une application .NET lancée via son apphost, et
/// renvoie une chaîne vide pour une publication single-file.
/// </summary>
internal static class AutoStartRegistration
{
    private const string RegistryKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string AppName = "optiSCAN";

    /// <summary>
    /// Commande à écrire dans Run, entre guillemets, ou null si le chemin de
    /// l'exécutable est indisponible (cas où rien ne doit être écrit).
    /// </summary>
    internal static string? BuildCommandLine(string? executablePath) =>
        string.IsNullOrWhiteSpace(executablePath) ? null : $"\"{executablePath}\"";

    /// <summary>
    /// Indique si la valeur déjà enregistrée pointe vers l'exécutable courant.
    /// Une valeur absente ou différente est considérée comme périmée, mais seules
    /// les entrées clairement cassées (voir <see cref="IsBrokenRegistration"/>)
    /// sont réparées (voir <see cref="ShouldRepairRegistration"/>).
    /// </summary>
    internal static bool IsUpToDate(string? registeredValue, string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(registeredValue)) return false;
        var expected = BuildCommandLine(executablePath);
        if (expected is null) return true;
        return string.Equals(registeredValue, expected, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Lit l'entrée Run et indique si une entrée existe (pour l'état de la case Options).
    /// Ne répare que les entrées clairement cassées (pointant vers une DLL ou vers un
    /// fichier qui n'existe plus) : une valeur valide mais différente du chemin courant
    /// (build de dev, copie portable) est laissée seule.
    /// </summary>
    internal static bool IsRegisteredAndRepair()
    {
        var executablePath = Environment.ProcessPath;
        var expected = BuildCommandLine(executablePath);
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistryKeyPath, writable: expected is not null);
            if (key?.GetValue(AppName) is not string value) return false;
            if (expected is not null && ShouldRepairRegistration(value, executablePath))
            {
                key.SetValue(AppName, expected);
                AppLogger.Info("AutoStartRegistration", "Entrée Run obsolète réparée");
            }
            return true;
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("AutoStartRegistration", "IsRegisteredAndRepair", ex);
            return false;
        }
    }

    /// <summary>
    /// Indique si l'entrée enregistrée doit être réécrite avec le chemin courant :
    /// uniquement si elle est périmée (différente de l'exécutable courant) et clairement
    /// cassée (pointant vers une DLL ou vers un fichier qui n'existe plus).
    /// </summary>
    internal static bool ShouldRepairRegistration(string? registeredValue, string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(registeredValue)) return false;
        if (IsUpToDate(registeredValue, executablePath)) return false;
        return IsBrokenRegistration(registeredValue);
    }

    /// <summary>
    /// Indique si la valeur enregistrée est clairement cassée : le chemin pointe
    /// vers une DLL ou vers un fichier qui n'existe plus.
    /// </summary>
    internal static bool IsBrokenRegistration(string? registeredValue)
    {
        var path = ExtractRegisteredPath(registeredValue);
        if (path is null) return false;
        if (path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) return true;
        return !File.Exists(Environment.ExpandEnvironmentVariables(path));
    }

    private static string? ExtractRegisteredPath(string? registeredValue)
    {
        if (string.IsNullOrWhiteSpace(registeredValue)) return null;
        var trimmed = registeredValue.Trim();
        if (trimmed[0] == '"')
        {
            // Une entrée peut être suivie d'arguments ("chemin" --option) : ne garder
            // que le contenu entre guillemets pour ne pas considérer l'entrée comme cassée.
            var closingQuote = trimmed.IndexOf('"', 1);
            if (closingQuote > 1) return trimmed.Substring(1, closingQuote - 1);
            return trimmed;
        }
        // Même idée sans guillemets (chemin --option) : ne garder que le chemin
        // jusqu'à l'extension .exe/.dll terminant l'entrée ou suivie d'un espace.
        for (var i = 0; i + 4 <= trimmed.Length; i++)
        {
            if (string.Compare(trimmed, i, ".exe", 0, 4, StringComparison.OrdinalIgnoreCase) != 0
                && string.Compare(trimmed, i, ".dll", 0, 4, StringComparison.OrdinalIgnoreCase) != 0)
                continue;
            var afterExtension = i + 4;
            if (afterExtension == trimmed.Length || char.IsWhiteSpace(trimmed[afterExtension]))
                return trimmed.Substring(0, afterExtension);
        }
        return trimmed;
    }

    /// <summary>Active ou désactive l'entrée Run.</summary>
    internal static void Set(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistryKeyPath, writable: true);
            if (key is null) return;
            if (enable)
            {
                var command = BuildCommandLine(Environment.ProcessPath);
                if (command is not null)
                    key.SetValue(AppName, command);
            }
            else
                key.DeleteValue(AppName, throwOnMissingValue: false);
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("AutoStartRegistration", "Set", ex);
        }
    }
}
