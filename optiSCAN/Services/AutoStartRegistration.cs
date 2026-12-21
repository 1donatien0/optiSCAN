// SPDX-License-Identifier: GPL-3.0-or-later
using Microsoft.Win32;
using System.IO;

namespace optiSCAN.Services;

/// <summary>
/// Lancement automatique d'optiSCAN à l'ouverture de session. Deux mécanismes existent :
/// la valeur <c>optiSCAN</c> de la clé Run du compte (écrite par les Options) et le raccourci
/// <c>optiSCAN.lnk</c> du dossier Démarrage (tâche « Lancer au démarrage » de l'installeur).
/// La case des Options reflète les deux, et la désactiver retire les deux : sinon optiSCAN
/// continuerait à démarrer alors que la case est décochée.
/// La commande écrite utilise le chemin de l'exécutable (Environment.ProcessPath) :
/// Assembly.Location pointe sur optiSCAN.dll pour une application lancée par son apphost.
/// </summary>
internal static class AutoStartRegistration
{
    private const string RegistryKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string AppName = "optiSCAN";
    private const string AppExecutableName = "optiSCAN.exe";
    private const string StartupShortcutName = "optiSCAN.lnk";

    /// <summary>Commande Run pour <paramref name="executablePath"/>, entre guillemets ; null si le chemin manque.</summary>
    internal static string? BuildCommandLine(string? executablePath) =>
        string.IsNullOrWhiteSpace(executablePath) ? null : $"\"{executablePath}\"";

    /// <summary>
    /// Commande à écrire pour le processus courant, ou null si ce processus n'est pas
    /// optiSCAN.exe (lancement par <c>dotnet optiSCAN.dll</c>, hôte de test) : enregistrer
    /// dotnet.exe sans argument démarrerait un hôte .NET vide à chaque session.
    /// </summary>
    internal static string? CurrentCommandLine() => CommandLineFor(Environment.ProcessPath);

    internal static string? CommandLineFor(string? processPath) =>
        IsAppExecutable(processPath) ? BuildCommandLine(processPath) : null;

    internal static bool IsAppExecutable(string? path) =>
        !string.IsNullOrWhiteSpace(path)
        && string.Equals(Path.GetFileName(path), AppExecutableName, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Vrai si la valeur enregistrée lance exactement <paramref name="executablePath"/>.
    /// Sans chemin courant connu, rien ne permet de juger : la valeur est tenue pour à jour.
    /// </summary>
    internal static bool IsUpToDate(string? registeredValue, string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(registeredValue)) return false;
        var expected = BuildCommandLine(executablePath);
        if (expected is null) return true;
        return string.Equals(registeredValue.Trim(), expected, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Réécrire l'entrée seulement si elle est à la fois différente de l'exécutable courant et
    /// clairement cassée (DLL, fichier absent). Une entrée valide vers un autre chemin (copie
    /// portable, build de développement) est un choix de l'utilisateur : elle reste.
    /// </summary>
    internal static bool ShouldRepairRegistration(string? registeredValue, string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(registeredValue)) return false;
        if (IsUpToDate(registeredValue, executablePath)) return false;
        return IsBrokenRegistration(registeredValue);
    }

    /// <summary>Vrai si l'entrée pointe vers une DLL ou vers un fichier qui n'existe plus.</summary>
    internal static bool IsBrokenRegistration(string? registeredValue)
    {
        var path = ExtractRegisteredPath(registeredValue);
        if (path is null) return false;
        if (path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) return true;
        return !File.Exists(Environment.ExpandEnvironmentVariables(path));
    }

    /// <summary>Chemin lancé par une valeur Run, sans ses éventuels arguments.</summary>
    internal static string? ExtractRegisteredPath(string? registeredValue)
    {
        if (string.IsNullOrWhiteSpace(registeredValue)) return null;
        var trimmed = registeredValue.Trim();
        if (trimmed[0] == '"')
        {
            var closingQuote = trimmed.IndexOf('"', 1);
            return closingQuote > 1 ? trimmed[1..closingQuote] : trimmed.Trim('"');
        }
        // Sans guillemets : le chemin s'arrête à la première extension .exe/.dll suivie de la fin
        // de la valeur ou d'un espace (« C:\Program Files\optiSCAN\optiSCAN.exe --minimized »).
        foreach (var extension in new[] { ".exe", ".dll" })
        {
            var from = 0;
            while ((from = trimmed.IndexOf(extension, from, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                var end = from + extension.Length;
                if (end == trimmed.Length || char.IsWhiteSpace(trimmed[end]))
                    return trimmed[..end];
                from = end;
            }
        }
        return trimmed;
    }

    /// <summary>Raccourci posé par l'installeur dans le dossier Démarrage du compte.</summary>
    internal static string? StartupShortcutPath()
    {
        var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        return string.IsNullOrEmpty(startup) ? null : Path.Combine(startup, StartupShortcutName);
    }

    /// <summary>Lecture seule : vrai si l'une des deux entrées de démarrage existe.</summary>
    internal static bool IsRegistered()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistryKeyPath, writable: false);
            if (key?.GetValue(AppName) is string value && !string.IsNullOrWhiteSpace(value))
                return true;
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("AutoStartRegistration", "Lecture de la clé Run", ex);
        }

        var shortcut = StartupShortcutPath();
        return shortcut is not null && File.Exists(shortcut);
    }

    /// <summary>
    /// Au démarrage de l'interface : réécrit l'entrée Run si elle est cassée (voir
    /// <see cref="ShouldRepairRegistration"/>). Rien n'est écrit depuis une instance élevée, dont
    /// HKCU peut être celui d'un autre compte administrateur, ni depuis un hôte qui n'est pas
    /// optiSCAN.exe. Retourne vrai si l'entrée a été réparée.
    /// </summary>
    internal static bool RepairIfBroken()
    {
        var expected = CurrentCommandLine();
        if (expected is null || ElevationHelper.IsRunningElevated())
            return false;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistryKeyPath, writable: true);
            if (key?.GetValue(AppName) is not string value
                || !ShouldRepairRegistration(value, Environment.ProcessPath))
                return false;
            key.SetValue(AppName, expected);
            AppLogger.Info("AutoStartRegistration", "Entrée Run cassée réparée");
            return true;
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("AutoStartRegistration", "Réparation de l'entrée Run", ex);
            return false;
        }
    }

    /// <summary>
    /// Active ou désactive le lancement automatique. Activer écrit la clé Run (créée si absente) ;
    /// désactiver retire la valeur Run et le raccourci Démarrage de l'installeur.
    /// Retourne faux si l'état demandé n'a pas pu être appliqué : la case doit alors revenir.
    /// </summary>
    internal static bool Set(bool enable)
    {
        try
        {
            if (enable)
            {
                var command = CurrentCommandLine();
                if (command is null)
                {
                    AppLogger.Warn("AutoStartRegistration", "Activation refusée : le processus n'est pas " + AppExecutableName);
                    return false;
                }
                using var key = Registry.CurrentUser.CreateSubKey(RegistryKeyPath, writable: true);
                key.SetValue(AppName, command);
                return true;
            }

            using (var key = Registry.CurrentUser.OpenSubKey(RegistryKeyPath, writable: true))
                key?.DeleteValue(AppName, throwOnMissingValue: false);

            var shortcut = StartupShortcutPath();
            if (shortcut is not null && File.Exists(shortcut))
                File.Delete(shortcut);
            return !IsRegistered();
        }
        catch (Exception ex) when (!ex.IsFatal())
        {
            AppLogger.Warn("AutoStartRegistration", enable ? "Activation" : "Désactivation", ex);
            return false;
        }
    }
}
