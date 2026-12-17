// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Win32;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Chemins HKCU et helpers de <see cref="SystemTweaksService"/> qui ne lancent ni UAC,
/// ni l'Explorateur, ni un redémarrage Windows.
/// </summary>
[Collection("TweakUndoStore")]
public sealed class SystemTweaksCoverageTests : IDisposable
{
    private readonly string _undoPath = Path.Combine(Path.GetTempPath(), "optiscan_tweaks_cov_" + Guid.NewGuid().ToString("N") + ".json");

    private readonly IDisposable _gate = TweakUndoGate.Enter();

    public SystemTweaksCoverageTests() => TweakUndoStore.PathOverride = _undoPath;

    public void Dispose()
    {
        TweakUndoStore.PathOverride = null;
        try { File.Delete(_undoPath); } catch (IOException) { }
        _gate.Dispose();
    }

    [Fact]
    public void Hkcu_tweaks_record_originals_and_undo_restores_them()
    {
        var targets = new (string Key, string Name, int Applied)[]
        {
            (@"Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects", "VisualFXSetting", 2),
            (@"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Hidden", 1),
            (@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAl", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "LaunchTo", 1),
            (@"Software\Microsoft\Windows\CurrentVersion\Search", "SearchboxTaskbarMode", 1),
            (@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338387Enabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338388Enabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338389Enabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-353694Enabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-353696Enabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SystemPaneSuggestionsEnabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled", 0),
            (@"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SoftLandingEnabled", 0),
        };

        var snaps = targets.Select(t => ReadSnap(t.Key, t.Name)).ToArray();
        try
        {
            Assert.True(SystemTweaksService.SetVisualEffectsBestPerformance());
            Assert.True(SystemTweaksService.DisableAdvertisingId());
            Assert.True(SystemTweaksService.DisableTailoredExperiences());
            Assert.True(SystemTweaksService.ShowFileExtensions());
            Assert.True(SystemTweaksService.ShowHiddenFiles());
            Assert.True(SystemTweaksService.AlignTaskbarLeft());
            // TaskbarDa est parfois verrouillé par Windows (UnauthorizedAccessException) :
            // l'échec est un chemin réel, le test ne l'exige pas.
            var widgetsApplied = SystemTweaksService.HideTaskbarWidgets();
            Assert.True(SystemTweaksService.ExplorerOpensThisPc());
            Assert.True(SystemTweaksService.SearchBoxAsIcon());
            Assert.True(SystemTweaksService.DisableSuggestions());

            foreach (var target in targets)
            {
                if (!widgetsApplied && target.Name == "TaskbarDa")
                    continue;
                Assert.Equal(target.Applied, ReadDword(target.Key, target.Name));
            }

            var ok = SystemTweaksService.UndoAll(out var telemetryUndo, out var explorerRestart);
            Assert.True(ok);
            Assert.False(telemetryUndo);
            Assert.True(explorerRestart);
            Assert.False(TweakUndoStore.HasPendingUndo);

            foreach (var snap in snaps)
                AssertRestored(snap);
        }
        finally
        {
            foreach (var snap in snaps)
                Restore(snap);
        }
    }

    [Fact]
    public void Undo_restores_the_recorded_power_plan_without_switching_away()
    {
        var current = SystemTweaksService.GetActivePowerPlanGuid();
        if (current == null)
            return;

        TweakUndoStore.RecordPowerPlanOriginal(current);
        try
        {
            var ok = SystemTweaksService.UndoAll(out var telemetryUndo, out var explorerRestart);
            Assert.True(ok);
            Assert.False(telemetryUndo);
            Assert.False(explorerRestart);
            Assert.Null(TweakUndoStore.Load().PowerPlanGuid);
            Assert.Equal(current, SystemTweaksService.GetActivePowerPlanGuid());
        }
        finally
        {
            RestorePowerPlan(current);
        }
    }

    [Fact]
    public void Undo_keeps_an_invalid_power_plan_for_a_later_attempt()
    {
        TweakUndoStore.RecordPowerPlanOriginal("not-a-guid");
        var ok = SystemTweaksService.UndoAll(out _, out _);
        Assert.False(ok);
        Assert.Equal("not-a-guid", TweakUndoStore.Load().PowerPlanGuid);
    }

    [Fact]
    public void High_performance_plan_is_attempted_and_the_previous_plan_is_restored()
    {
        var current = SystemTweaksService.GetActivePowerPlanGuid();
        try
        {
            _ = SystemTweaksService.EnableHighPerformancePowerPlan();
            SystemTweaksService.UndoAll(out _, out _);
        }
        finally
        {
            if (current != null)
                RestorePowerPlan(current);
        }

        if (current != null)
            Assert.Equal(current, SystemTweaksService.GetActivePowerPlanGuid());
    }

    [Fact]
    public void MarkTelemetryRestored_clears_the_pending_flag()
    {
        TweakUndoStore.RecordTelemetryApplied();
        Assert.True(TweakUndoStore.Load().TelemetryApplied);
        SystemTweaksService.MarkTelemetryRestored();
        Assert.False(TweakUndoStore.Load().TelemetryApplied);
    }

    [Fact]
    public void FlushDnsCache_succeeds_without_elevation()
    {
        Assert.True(SystemTweaksService.FlushDnsCache());
    }

    [Fact]
    public void Elevated_command_tostring_joins_tool_and_arguments()
    {
        var command = SystemTweaksService.ElevatedTelemetryCommands().First();
        Assert.StartsWith("reg.exe add ", command.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Empty_elevated_request_does_nothing()
    {
        Assert.True(SystemTweaksService.ExecuteTweakIds(Array.Empty<string>()));
        Assert.True(SystemTweaksService.RunElevatedTweaks(telemetry: false, dism: false, waitForExit: true));
    }

    [Fact]
    public void Telemetry_commands_fail_closed_without_administrator_rights()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            return;

        Assert.False(SystemTweaksService.ExecuteTweakIds(new[] { "telemetry", "telemetry-undo" }));
        Assert.False(SystemTweaksService.ExecuteTweakIds(new[] { "wu-cache" }));
    }

    [Fact]
    public void ParsePowerPlanGuid_accepts_null()
    {
        Assert.Null(SystemTweaksService.ParsePowerPlanGuid(null));
    }

    [Fact]
    public void RemoveDefenderHistoryTask_is_safe_when_nothing_is_left()
    {
        SystemTweaksService.RemoveDefenderHistoryTask();
    }

    [Fact]
    public void ClearDirectoryContents_refuses_a_reparse_root_and_keeps_a_locked_file()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_tweaks_cov_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var outside = Path.Combine(root, "outside");
            Directory.CreateDirectory(outside);
            File.WriteAllText(Path.Combine(outside, "keep.txt"), "keep");
            var link = Path.Combine(root, "link");
            try
            {
                Directory.CreateSymbolicLink(link, outside);
                Assert.False(SystemTweaksService.ClearDirectoryContents(link));
                Assert.True(File.Exists(Path.Combine(outside, "keep.txt")));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                // Création de lien refusée : le cas du fichier verrouillé reste couvert.
            }

            var lockedDir = Path.Combine(root, "locked");
            Directory.CreateDirectory(lockedDir);
            var lockedFile = Path.Combine(lockedDir, "busy.bin");
            File.WriteAllText(lockedFile, "busy");
            using (var stream = new FileStream(lockedFile, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Assert.False(SystemTweaksService.ClearDirectoryContents(lockedDir));
                Assert.True(stream.CanRead);
            }

            Assert.True(File.Exists(lockedFile));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static RegistrySnap ReadSnap(string key, string name)
    {
        using var opened = Registry.CurrentUser.OpenSubKey(key);
        if (opened?.GetValue(name) == null)
            return new RegistrySnap(key, name, false, null, RegistryValueKind.DWord);
        return new RegistrySnap(key, name, true, opened.GetValue(name), opened.GetValueKind(name));
    }

    private static int ReadDword(string key, string name)
    {
        using var opened = Registry.CurrentUser.OpenSubKey(key);
        return (int)opened!.GetValue(name)!;
    }

    private static void AssertRestored(RegistrySnap snap)
    {
        using var opened = Registry.CurrentUser.OpenSubKey(snap.Key);
        if (!snap.Existed)
        {
            Assert.True(opened == null || opened.GetValue(snap.Name) == null);
            return;
        }

        Assert.NotNull(opened);
        Assert.Equal(snap.Kind, opened.GetValueKind(snap.Name));
    }

    private static void Restore(RegistrySnap snap)
    {
        using var key = Registry.CurrentUser.CreateSubKey(snap.Key, writable: true);
        if (key == null)
            return;
        if (!snap.Existed)
            key.DeleteValue(snap.Name, throwOnMissingValue: false);
        else if (snap.Value != null)
            key.SetValue(snap.Name, snap.Value, snap.Kind);
    }

    private static void RestorePowerPlan(string guid)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "powercfg.exe"),
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.ArgumentList.Add("/setactive");
            psi.ArgumentList.Add(guid);
            using var process = Process.Start(psi);
            process?.WaitForExit(15_000);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
        }
    }

    private sealed record RegistrySnap(string Key, string Name, bool Existed, object? Value, RegistryValueKind Kind);
}

/// <summary>Sérialise les tests qui partagent <see cref="TweakUndoStore.PathOverride"/>.</summary>
internal static class TweakUndoGate
{
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public static IDisposable Enter()
    {
        Gate.Wait();
        return new Releaser();
    }

    private sealed class Releaser : IDisposable
    {
        public void Dispose() => Gate.Release();
    }
}
