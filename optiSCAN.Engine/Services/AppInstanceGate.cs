// SPDX-License-Identifier: GPL-3.0-or-later
using System.Threading;

namespace optiSCAN.Services;

/// <summary>Mutex d'instance de l'interface, limité à la session Windows courante.</summary>
internal static class AppInstanceGate
{
    internal const string MutexName = "Local\\optiSCAN_UniqueInstance";

    /// <summary>
    /// Vrai si une instance tient déjà le mutex. Un mutex créé par une instance élevée
    /// ne peut pas être ouvert par un processus à droits limités : l'accès refusé
    /// prouve qu'une instance tourne.
    /// </summary>
    internal static bool IsInstanceRunning() => IsInstanceRunning(() =>
        Mutex.TryOpenExisting(MutexName, out var existing) ? existing : null);

    /// <summary>Surcharge testable : <paramref name="open"/> tente d'ouvrir le mutex d'instance.</summary>
    internal static bool IsInstanceRunning(Func<IDisposable?> open)
    {
        try
        {
            using var existing = open();
            return existing is not null;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
    }
}
