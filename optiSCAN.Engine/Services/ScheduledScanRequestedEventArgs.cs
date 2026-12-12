// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;

namespace optiSCAN.Services;

/// <summary>
/// Demande de scan planifié adressée à l'interface ouverte. Le gestionnaire renseigne
/// <see cref="Started"/> avec le résultat de la décision (scan lancé ou ignoré/reporté).
/// </summary>
public sealed class ScheduledScanRequestedEventArgs : EventArgs
{
    public ScheduledScanRequestedEventArgs(ScanType scanType) => ScanType = scanType;

    /// <summary>Mode demandé par l'instance secondaire (« Exécuter maintenant » ou tâche planifiée).</summary>
    public ScanType ScanType { get; }

    /// <summary>Vrai si le scan a réellement démarré dans cette instance.</summary>
    public bool Started { get; set; }
}
