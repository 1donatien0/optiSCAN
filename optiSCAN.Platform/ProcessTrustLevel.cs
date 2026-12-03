// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace optiSCAN.Platform;

/// <summary>Confiance du jeton du processus. Calculée une fois, puis relue.</summary>
public enum ProcessTrust
{
    /// <summary>Compte ordinaire, ou administrateur dont le jeton filtré n'est pas élevé.</summary>
    User = 0,

    /// <summary>Administrateur avec le jeton UAC complet. Pas SYSTEM.</summary>
    ElevatedAdministrator = 1,

    /// <summary>Compte LOCAL SYSTEM.</summary>
    System = 2,
}

/// <summary>
/// Niveau de confiance du processus. <see cref="Current"/> interroge le vrai jeton une seule fois.
/// <see cref="Classify"/> reproduit la décision sans UAC, pour les tests.
/// </summary>
public static class ProcessTrustLevel
{
    private static readonly Lazy<ProcessTrust> Cached = new(ReadToken);

    /// <summary>Niveau du processus, figé au premier appel.</summary>
    public static ProcessTrust Current => Cached.Value;

    /// <summary>
    /// SYSTEM l'emporte. Sinon, l'administrateur élevé exige à la fois un jeton élevé et le groupe
    /// Administrateurs actif. Les six autres combinaisons sont un utilisateur.
    /// </summary>
    internal static ProcessTrust Classify(bool isSystem, bool elevated, bool admin)
    {
        if (isSystem)
            return ProcessTrust.System;
        if (elevated && admin)
            return ProcessTrust.ElevatedAdministrator;
        return ProcessTrust.User;
    }

    private static ProcessTrust ReadToken()
    {
        if (!OperatingSystem.IsWindows())
            return ProcessTrust.User;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var admin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            return Classify(identity.IsSystem, IsTokenElevated(identity.AccessToken), admin);
        }
        catch (Exception ignored) when (!ignored.IsFatal())
        {
            return ProcessTrust.User;
        }
    }

    /// <summary>TOKEN_ELEVATION.TokenIsElevated. Distinct du groupe Administrateurs.</summary>
    private static bool IsTokenElevated(SafeAccessTokenHandle token)
    {
        if (!GetTokenInformation(token, TokenElevation, out var elevated, sizeof(int), out _))
            return false;
        return elevated != 0;
    }

    private const int TokenElevation = 20;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        int tokenInformationClass,
        out int tokenInformation,
        int tokenInformationLength,
        out int returnLength);
}
