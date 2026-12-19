// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;

namespace optiSCAN.Services;

/// <summary>
/// Bus de messages UI (export, navigation contextuelle, rafraîchissement des vues).
/// <see cref="ServiceContainer"/> l'implémente ; les vues peuvent dépendre de cette interface
/// plutôt que du conteneur complet.
/// </summary>
public interface IUiEventBus
{
    event EventHandler? RequestSignatureUpdate;
    void TriggerSignatureUpdate();

    event EventHandler? FocusAntivirusSignaturesRequested;
    void RequestFocusAntivirusSignaturesTab();

    event EventHandler? ScanHistoryViewsRefreshRequested;
    void RequestScanHistoryViewsRefresh();

    event EventHandler? ExportScanHistoryHtmlRequested;
    void RequestExportScanHistoryHtml();

    event EventHandler<ScanSession>? ExportScanSessionPdfRequested;
    void RequestExportScanSessionPdf(ScanSession session);

    event EventHandler<ScanSession>? ReviewHistorySessionRequested;
    void RequestReviewHistorySession(ScanSession session);

    event EventHandler? OpenQuarantineTabRequested;
    void RequestOpenQuarantineTab();

    event EventHandler? ProtectionStateRefreshRequested;
    void RequestProtectionStateRefresh();

    event EventHandler? QuickScanRequested;
    void RequestQuickScan();

    event EventHandler<ScheduledScanRequestedEventArgs>? ScheduledScanRequested;

    /// <summary>Demande un scan planifié à l'interface ouverte et rend ce qu'il est devenu.</summary>
    ScheduledScanOutcome RequestScheduledScan(ScanType scanType);
}
