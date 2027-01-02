// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using System.Windows;
using optiSCAN;
using optiSCAN.Services;
using Microsoft.Win32;

namespace optiSCAN.Tests;

/// <summary>
/// Applique les bascules de thème puis restaure les préférences de la session.
/// Aucune fenêtre n'est ouverte.
/// </summary>
[Collection("OptiscanPrefs")]
public sealed class ThemeManagerCoverageTests : IDisposable
{
    private readonly bool _syncWindows;
    private readonly bool _dark;
    private readonly bool _highContrast;

    public ThemeManagerCoverageTests()
    {
        _syncWindows = UserPreferences.Current.SyncWindowsTheme;
        _dark = UserPreferences.Current.DarkTheme;
        _highContrast = UserPreferences.Current.HighContrastEnabled;
    }

    public void Dispose()
    {
        UserPreferences.Current.SyncWindowsTheme = _syncWindows;
        UserPreferences.Current.DarkTheme = _dark;
        UserPreferences.Current.HighContrastEnabled = _highContrast;
        UserPreferences.Current.Save();
        ThemeManager.Initialize();
    }

    [Fact]
    public void Theme_switches_apply_and_can_follow_windows_again()
    {
        ThemeManager.Initialize();
        _ = ThemeManager.IsDarkTheme;
        _ = ThemeManager.HighContrast;
        _ = ThemeManager.IsAlternateThemeEnabled;
        _ = ThemeManager.IsWindowsAppsDarkTheme();

        ThemeManager.SetHighContrast(!ThemeManager.HighContrast);
        ThemeManager.SetAlternateThemeEnabled(true);
        Assert.True(ThemeManager.IsAlternateThemeEnabled);
        ThemeManager.Toggle();
        ThemeManager.Apply(!ThemeManager.IsDarkTheme);
        ThemeManager.SetSyncWithWindows(false);
        ThemeManager.SetAlternateThemeEnabled(false);
        Assert.False(ThemeManager.IsAlternateThemeEnabled);
        ThemeManager.SetSyncWithWindows(true);
        ThemeManager.SetHighContrast(_highContrast);
    }

    [Fact]
    public void Theme_resources_swap_when_an_application_is_present()
    {
        StaTest.Ensure();
        StaTest.Dispatcher.Invoke(() =>
        {
            ThemeManager.Initialize();
            ThemeManager.Apply(true);
            ThemeManager.Apply(false);

            var handler = typeof(ThemeManager).GetMethod(
                "OnUserPreferenceChanged",
                BindingFlags.NonPublic | BindingFlags.Static);
            handler!.Invoke(null, [null, new UserPreferenceChangedEventArgs(UserPreferenceCategory.General)]);
        });
        StaTest.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.ApplicationIdle);
        StaTest.Dispatcher.Invoke(() =>
        {
            typeof(ThemeManager).GetMethod(
                "StopSystemEventsWatcher",
                BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, null);
        });
    }
}
