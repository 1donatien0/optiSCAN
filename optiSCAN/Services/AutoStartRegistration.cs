// SPDX-License-Identifier: GPL-3.0-or-later
using Microsoft.Win32;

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
    /// Une valeur absente, obsolète (ancien chemin) ou pointant sur le DLL est
    /// considérée comme périmée et doit être réécrite.
    /// </summary>
    internal static bool IsUpToDate(string? registeredValue, string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(registeredValue)) return false;
        var expected = BuildCommandLine(executablePath);
        if (expected is null) return true;
        return string.Equals(registeredValue, expected, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Lit l'entrée Run, corrige une valeur périmée sans action de l'utilisateur,
    /// et indique si une entrée existe (pour l'état de la case Options).
    /// </summary>
    internal static bool IsRegisteredAndRepair()
    {
        var executablePath = Environment.ProcessPath;
        var expected = BuildCommandLine(executablePath);
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistryKeyPath, writable: expected is not null);
            if (key?.GetValue(AppName) is not string value) return false;
            if (expected is not null && !IsUpToDate(value, executablePath))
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
