// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Platform;

namespace optiSCAN.Services;

/// <summary>
/// Instance d'optiSCAN élevée par UAC dans la session d'un utilisateur (jeton administrateur
/// complet, pas SYSTEM).
/// <para>
/// Une telle instance ne doit pas lancer d'outil dont la configuration, le binaire ou le
/// dossier de travail se trouvent dans le profil de l'utilisateur : un programme non élevé du
/// même compte pourrait y glisser une directive (<c>OnUpdateExecute</c> de freshclam.conf),
/// un faux <c>winget.exe</c> dans le PATH ou une jonction, et obtenir ainsi les droits
/// administrateur sans invite UAC.
/// </para>
/// </summary>
public static class ElevatedSessionGuard
{
    /// <summary>Vrai dans une instance élevée d'un compte utilisateur (hors SYSTEM).</summary>
    public static bool IsElevatedUserSession =>
        ProcessTrustLevel.Current == ProcessTrust.ElevatedAdministrator;
}
