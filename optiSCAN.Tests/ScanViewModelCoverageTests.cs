// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN;
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Services;
using optiSCAN.ViewModels;

namespace optiSCAN.Tests;

/// <summary>
/// Lecture de l'état du ViewModel de scan. Aucun scan, aucune purge de quarantaine,
/// aucune invite UAC.
/// </summary>
[Collection("OptiscanPrefs")]
public sealed class ScanViewModelCoverageTests : IDisposable
{
    private readonly int _previousScanCount;
    private readonly bool _previousToasts;

    public ScanViewModelCoverageTests()
    {
        LocalizationService.ApplyCulture("fr-FR");
        _previousScanCount = UserPreferences.Current.TotalScansCount;
        _previousToasts = ServiceContainer.Default.Notifications.IsEnabled;
        ServiceContainer.Default.Notifications.IsEnabled = false;
    }

    public void Dispose()
    {
        ServiceContainer.Default.Notifications.IsEnabled = _previousToasts;
        UserPreferences.Current.TotalScansCount = _previousScanCount;
        UserPreferences.Current.Save();
        LocalizationService.ApplyCulture("fr-FR");
    }

    [Fact]
    public async Task Scan_view_model_loads_status_without_starting_a_scan()
    {
        StaTest.Ensure();
        var vm = new ScanViewModel(ServiceContainer.Default);
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(90);
            while (vm.IsInitializing && DateTime.UtcNow < deadline)
                await Task.Delay(50);

            Assert.False(vm.IsInitializing);
            Assert.False(vm.IsScanning);
            Assert.True(vm.CanScan);
            Assert.False(vm.CanStop);
            Assert.Equal(Guid.Empty, vm.ActiveScanSessionId);
            Assert.False(string.IsNullOrWhiteSpace(vm.StatusMessage));
            Assert.False(string.IsNullOrWhiteSpace(vm.ClamAvVersion));
            Assert.False(string.IsNullOrWhiteSpace(vm.YaraStatus));
            Assert.False(string.IsNullOrWhiteSpace(vm.ProtectionBadgeText));
            _ = vm.ProtectionBadgeDetail;
            _ = vm.QuarantinePagingStatus;
            _ = vm.QuarantineHasMore;
            _ = vm.QuarantineTotalCount;
            _ = vm.SummaryDisplay;
            _ = vm.UpdateLog;
            _ = vm.DbVersion;
            _ = vm.LastUpdateDisplay;
            _ = vm.RulesPackVersion;
            _ = vm.RulesLastUpdateDisplay;
            _ = vm.InitializationError;
            _ = vm.LastResult;
            _ = vm.FilesScanned;
            _ = vm.ThreatsFound;
            _ = vm.ProgressValue;
            _ = vm.IsIndeterminate;
            _ = vm.CurrentScanItem;
            _ = vm.ScanProgressDetail;
            _ = vm.HasServiceQuarantine;
            _ = vm.ServiceQuarantineSummary;
            _ = vm.HasPendingScheduledScan;
            vm.InitializationError = string.Empty;
            vm.LastResult = null;
            if (vm.LoadMoreQuarantineCommand.CanExecute(null))
                vm.LoadMoreQuarantineCommand.Execute(null);

            vm.RefreshProtectionStatus();
            vm.RefreshHistory();
            vm.RefreshRecentTargets();
            vm.RefreshQuarantineList();
            vm.RefreshServiceQuarantineSummary();

            vm.IsScanning = true;
            Assert.True(vm.CanStop);
            vm.IsScanning = false;
            vm.IsUpdating = false;
            vm.IsIndeterminate = false;
            vm.FilesScanned = 2;
            vm.ThreatsFound = 0;
            vm.ProgressValue = 10;
            vm.CurrentScanItem = "a.exe";
            vm.ScanProgressDetail = "2 / 4";
            vm.StatusMessage = LocalizationService.GetString("Scan_Ready");

            Assert.False(vm.StopScanCommand.CanExecute(null));
            Assert.True(vm.UpdateDbCommand.CanExecute(null));
            Assert.False(vm.QuarantineAllCommand.CanExecute(null));
            _ = vm.LoadMoreQuarantineCommand.CanExecute(null);
            _ = vm.PurgeQuarantineCommand.CanExecute(null);

            var session = new ScanSession
            {
                SessionId = Guid.NewGuid(),
                StartedAt = DateTime.Now,
                ScanTypeValue = ScanType.File,
                TargetPath = @"C:\review.exe",
                Threats = { ThreatInfo.FromClamAv(@"C:\review.exe", "Win.Review", 8) },
            };
            vm.LoadThreatsFromHistorySession(session);
            vm.AppendLiveThreat(ThreatInfo.FromClamAv(@"C:\live.exe", "Win.Live", 4));
            vm.AppendLiveThreat(ThreatInfo.FromClamAv(@"C:\live.exe", "Win.Live", 4));
            vm.NotifyThreatQuarantinedDuringScan(@"C:\live.exe");
            vm.RemoveDetectedThreat(@"C:\live.exe");
            vm.RemoveDetectedThreat(null);
            vm.AppendLiveThreat(new ThreatInfo { FilePath = " " });
        }
        finally
        {
            vm.Dispose();
            vm.Dispose();
        }
    }

    [Fact]
    public void Service_container_exposes_read_only_status_and_ui_requests()
    {
        var container = ServiceContainer.Default;
        Assert.True(ServiceContainer.IsCreated);
        Assert.NotNull(ServiceContainer.UiEvents);
        Assert.NotNull(ServiceContainer.Views);
        Assert.NotNull(container.ClamAv);
        Assert.False(string.IsNullOrWhiteSpace(container.ClamActiveEngine));
        Assert.NotNull(container.GetDefenderCoexistenceStatus());
        Assert.Null(container.FindKnownThreat(""));
        Assert.Null(container.FindKnownThreat(@"C:\unknown-optiscan.exe"));

        var refreshes = 0;
        EventHandler handler = (_, _) => refreshes++;
        EventHandler<optiSCAN.Models.ScanSession> sessionHandler = (_, _) => refreshes++;
        EventHandler signatureHandler = (_, _) => refreshes++;
        container.ProtectionStateRefreshRequested += handler;
        container.QuickScanRequested += handler;
        container.RequestSignatureUpdate += signatureHandler;
        container.ScanHistoryViewsRefreshRequested += handler;
        container.ExportScanHistoryHtmlRequested += handler;
        container.ExportScanSessionPdfRequested += sessionHandler;
        container.ReviewHistorySessionRequested += sessionHandler;
        container.OpenQuarantineTabRequested += handler;
        container.FocusAntivirusSignaturesRequested += handler;
        EventHandler<optiSCAN.Services.ScheduledScanRequestedEventArgs> scheduledHandler = (_, _) => refreshes++;
        container.ScheduledScanRequested += scheduledHandler;
        container.RequestProtectionStateRefresh();
        container.RequestQuickScan();
        container.RequestScanHistoryViewsRefresh();
        container.RequestExportScanHistoryHtml();
        container.RequestOpenQuarantineTab();
        container.RequestFocusAntivirusSignaturesTab();
        container.TriggerSignatureUpdate();
        var session = new optiSCAN.Models.ScanSession { SessionId = Guid.NewGuid(), TargetPath = @"C:\review.exe" };
        container.RequestExportScanSessionPdf(session);
        container.RequestReviewHistorySession(session);
        container.ProtectionStateRefreshRequested -= handler;
        container.QuickScanRequested -= handler;
        container.RequestSignatureUpdate -= signatureHandler;
        container.ScanHistoryViewsRefreshRequested -= handler;
        container.ExportScanHistoryHtmlRequested -= handler;
        container.ExportScanSessionPdfRequested -= sessionHandler;
        container.ReviewHistorySessionRequested -= sessionHandler;
        container.OpenQuarantineTabRequested -= handler;
        container.FocusAntivirusSignaturesRequested -= handler;
        container.ScheduledScanRequested -= scheduledHandler;
        _ = ((optiSCAN.Services.IViewServices)container).ScheduledScan;
        _ = ((optiSCAN.Services.IProtectionServiceHostDependencies)container).UserPreferencesAccessor;

        var previousAutoQuarantine = container.ExclusionSettingsAccessor.Current.AutoQuarantineEnabled;
        try
        {
            container.ApplyAutoQuarantine(!previousAutoQuarantine);
            Assert.Equal(!previousAutoQuarantine, container.ExclusionSettingsAccessor.Current.AutoQuarantineEnabled);
        }
        finally
        {
            container.ApplyAutoQuarantine(previousAutoQuarantine);
        }
        Assert.True(refreshes >= 2);
        _ = container.RequestScheduledScan(ScanType.QuickScan);
        _ = ThemeManager.IsWindowsAppsDarkTheme();
        _ = ThemeManager.HighContrast;
        _ = ThemeManager.IsAlternateThemeEnabled;
    }
}
