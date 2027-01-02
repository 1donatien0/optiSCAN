// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Localization;
using optiSCAN.Models;
using optiSCAN.Services;
using optiSCAN.ViewModels;

namespace optiSCAN.Tests;

/// <summary>
/// Filtres, recherche et sélection de l'historique. Les journaux restent dans un dossier temporaire.
/// </summary>
[Collection("Localization")]
public sealed class HistoryViewModelCoverageTests : IDisposable
{
    private readonly string _root;
    private readonly ScanLogManager _logger;
    private readonly ActivityLogService _activity;
    private readonly QuarantineManager _quarantine;
    private readonly HistoryViewModel _vm;

    public HistoryViewModelCoverageTests()
    {
        LocalizationService.ApplyCulture("fr-FR");
        _root = Path.Combine(Path.GetTempPath(), "optiscan_histvm_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
        _logger = new ScanLogManager(_root);
        _activity = new ActivityLogService(_logger, _root);
        _logger.BindActivityLog(_activity);
        _quarantine = new QuarantineManager(Path.Combine(_root, "q"));
        _quarantine.BindActivityLog(_activity);
        _vm = new HistoryViewModel(_activity, _quarantine, _logger);
    }

    public void Dispose()
    {
        LocalizationService.ApplyCulture("fr-FR");
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void Filters_search_and_selection_follow_the_activity_feed()
    {
        var threatSession = Guid.NewGuid();
        var cleanSession = Guid.NewGuid();
        var sample = Path.Combine(_root, "bad.exe");
        File.WriteAllBytes(sample, [1, 2, 3, 4]);

        _logger.SaveScanResult(new ScanResult
        {
            SessionId = threatSession,
            StartedAt = new DateTime(2026, 3, 1, 10, 0, 0),
            FinishedAt = new DateTime(2026, 3, 1, 10, 1, 0),
            Type = ScanType.QuickScan,
            TargetPath = @"C:\scan-threat",
            Status = ScanStatus.Completed,
            FilesScanned = 4,
            Threats = { ThreatInfo.FromClamAv(sample, "Win.Test", 4) },
        });
        _logger.SaveScanResult(new ScanResult
        {
            SessionId = cleanSession,
            StartedAt = new DateTime(2026, 3, 1, 11, 0, 0),
            FinishedAt = new DateTime(2026, 3, 1, 11, 1, 0),
            Type = ScanType.File,
            TargetPath = @"C:\scan-clean",
            Status = ScanStatus.Completed,
            FilesScanned = 1,
        });
        _logger.SaveCleanSession(new CleanSession
        {
            StartedAt = new DateTime(2026, 3, 1, 12, 0, 0),
            FinishedAt = new DateTime(2026, 3, 1, 12, 2, 0),
            TargetsSummary = "TempCoverage",
            BytesFreed = 4096,
        });
        Assert.True(_quarantine.Quarantine(new ThreatInfo
        {
            FilePath = sample,
            VirusName = "Win.Test",
            FileSize = 4,
            DetectedAt = new DateTime(2026, 3, 1, 10, 0, 30),
        }, threatSession));

        var changes = 0;
        _vm.PropertyChanged += (_, _) => changes++;
        _vm.Refresh();
        _vm.RefreshCommand.Execute(null);

        Assert.False(_vm.IsEmpty);
        Assert.True(_vm.CountAll >= 3);
        Assert.True(_vm.CountCleanScans >= 1);
        Assert.True(_vm.CountCleans >= 1);
        Assert.True(_vm.CountQuarantine >= 1);
        Assert.Contains("(", _vm.ChipAllLabel);
        Assert.False(string.IsNullOrWhiteSpace(_vm.EmptyTitle));
        Assert.NotNull(_vm.SelectedEntry);
        Assert.True(changes > 0);

        _vm.SelectedFilter = HistoryFilter.Threats;
        Assert.Equal(HistoryFilter.Threats, _vm.SelectedFilter);
        _vm.SelectedFilter = HistoryFilter.CleanScans;
        Assert.All(_vm.FilteredEntries, entry => Assert.Equal(ActivityKind.Scan, entry.Kind));
        _vm.SelectedFilter = HistoryFilter.Cleans;
        Assert.All(_vm.FilteredEntries, entry => Assert.Equal(ActivityKind.Clean, entry.Kind));
        _vm.SelectedFilter = HistoryFilter.Quarantine;
        Assert.All(_vm.FilteredEntries, entry => Assert.Equal(ActivityKind.Quarantine, entry.Kind));
        Assert.True(_vm.ShowQuarantineReadOnly);
        Assert.True(_vm.HasQuarantineSourceScan);
        Assert.Equal(threatSession, _vm.SelectedQuarantineSourceScan?.SessionId);

        _vm.SelectedFilter = HistoryFilter.All;
        _vm.SearchText = "TempCoverage";
        Assert.Contains(_vm.FilteredEntries, entry => entry.Kind == ActivityKind.Clean);
        _vm.SearchText = "aucun-resultat-xyz";
        Assert.True(_vm.IsEmpty);
        Assert.Null(_vm.SelectedEntry);
        Assert.False(string.IsNullOrWhiteSpace(_vm.EmptySubtitle));

        _vm.SearchText = string.Empty;
        Assert.True(_vm.TrySelectScanSession(cleanSession));
        Assert.Equal(cleanSession, _vm.SelectedEntry?.ScanSession?.SessionId);
        Assert.True(_vm.CanExportPdf);
        Assert.False(_vm.TrySelectScanSession(Guid.Empty));
        Assert.Null(_vm.FindScanSession(Guid.Empty));
        Assert.Equal(cleanSession, _vm.FindScanSession(cleanSession)?.SessionId);

        Assert.True(_vm.IsFileStillQuarantined(sample));
        Assert.False(_vm.IsThreatFileAccessible(sample));
        Assert.False(_vm.IsThreatFileAccessible(""));
        Assert.False(_vm.IsThreatFileAccessible(@"Q:\optiscan-missing\file.exe"));
        var live = Path.Combine(_root, "live.exe");
        File.WriteAllText(live, "ok");
        Assert.True(_vm.IsThreatFileAccessible(live));
        Assert.Null(_vm.FindLiveQuarantine(""));

        var rows = _vm.BuildThreatRows(
        [
            ThreatInfo.FromClamAv(sample, "Win.Test", 4),
            ThreatInfo.FromClamAv(live, "Win.Live", 2),
            ThreatInfo.FromClamAv(Path.Combine(_root, "gone.exe"), "Win.Gone", 1),
        ]);
        Assert.Equal(3, rows.Count);
        Assert.True(rows[0].CanViewInQuarantine);
        Assert.True(rows[1].CanQuarantine);
        Assert.True(rows[2].CanDismiss);
    }
}
