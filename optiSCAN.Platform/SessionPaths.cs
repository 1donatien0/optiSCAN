// SPDX-License-Identifier: GPL-3.0-or-later

namespace optiSCAN.Platform;

/// <summary>
/// Où chaque identité lit ses fichiers. SYSTEM et l'utilisateur gardent leurs dossiers actuels.
/// Seul l'administrateur élevé quitte le profil et %TEMP% pour la racine protégée.
/// </summary>
public static class SessionPaths
{
    public static string ContainerDirectory(ProcessTrust trust, string programData, string elevatedRoot, string localOptiScan) =>
        trust switch
        {
            ProcessTrust.System => programData,
            ProcessTrust.ElevatedAdministrator => elevatedRoot,
            _ => localOptiScan,
        };

    public static string ClamdRuntimeDirectory(ProcessTrust trust, string programData, string elevatedRoot, string localOptiScan) =>
        Path.Combine(ContainerDirectory(trust, programData, elevatedRoot, localOptiScan), "clamd");

    /// <summary>
    /// <paramref name="userDatabase"/> est le dossier déjà choisi pour un utilisateur
    /// (dossier préféré inscriptible, sinon le profil). Il n'est jamais repris pour un jeton élevé.
    /// </summary>
    public static string ClamAvDatabaseDirectory(ProcessTrust trust, string programData, string elevatedRoot, string userDatabase) =>
        trust switch
        {
            ProcessTrust.System => Path.Combine(programData, "clamav", "database"),
            ProcessTrust.ElevatedAdministrator => Path.Combine(elevatedRoot, "clamav", "database"),
            _ => userDatabase,
        };

    /// <summary>Les règles de SYSTEM restent dans le profil, comme aujourd'hui.</summary>
    public static string YaraRulesDirectory(ProcessTrust trust, string elevatedRoot, string localRules) =>
        trust == ProcessTrust.ElevatedAdministrator
            ? Path.Combine(elevatedRoot, "rules")
            : localRules;

    public static string ScannerWorkDirectory(ProcessTrust trust, string programData, string elevatedRoot, string userTempWork) =>
        trust switch
        {
            ProcessTrust.System => Path.Combine(programData, "scanner-work"),
            ProcessTrust.ElevatedAdministrator => Path.Combine(elevatedRoot, "scanner-work"),
            _ => userTempWork,
        };

    public static string ScanStagingDirectory(ProcessTrust trust, string programData, string elevatedRoot, string userTempStaging) =>
        trust switch
        {
            ProcessTrust.System => Path.Combine(programData, "scan-staging"),
            ProcessTrust.ElevatedAdministrator => Path.Combine(elevatedRoot, "scan-staging"),
            _ => userTempStaging,
        };
}
