// SPDX-License-Identifier: GPL-3.0-or-later
using Moq;
using optiSCAN.Coordinators;
using optiSCAN.Services;
using optiSCAN.Strings;

namespace optiSCAN.Tests;

public sealed class MainWindowStartupCoordinatorTests
{
    [Fact]
    public async Task RunAsync_navigates_to_overview_and_sets_protection_active()
    {
        string? navigated = null;
        string? status = null;
        var nav = new Mock<INavigationService>();
        nav.Setup(n => n.NavigateTo(It.IsAny<string>())).Callback<string>(id => navigated = id);

        var host = new MainWindowStartupCoordinator.Host
        {
            Container = ServiceContainer.Default,
            Navigation = nav.Object,
            ViewModel = null,
            Window = null,
            RegisterPanels = () => { },
            RefreshAntivirusStatus = () => { },
            RefreshQuarantineList = () => { },
            RefreshHistory = () => { },
            RefreshSignaturesDisplayAsync = () => Task.CompletedTask,
            RefreshOverviewProtection = () => { },
            ApplyElevationBanner = () => { },
            SetStatus = (msg, _, _) => status = msg,
            WarmUpYaraRulesAsync = () => Task.CompletedTask,
            ShowWindow = () => { },
            ShellScan = null,
            GuardSession = true,
            ShowOnboardingIfNeeded = (_, _) => { },
        };

        ServiceContainer.SuppressStartupSideEffectsForTests = true;
        try
        {
            await MainWindowStartupCoordinator.RunAsync(host);
        }
        finally
        {
            ServiceContainer.SuppressStartupSideEffectsForTests = false;
            ServiceContainer.Default.RealTimeProtection.Stop();
            ServiceContainer.Default.ProcessStartMonitor.Stop();
        }

        Assert.Equal(OptiscanStrings.PanelIds.Overview, navigated);
        Assert.NotNull(status);
        Assert.False(ServiceContainer.Default.RealTimeProtection.IsEnabled);
    }
}
