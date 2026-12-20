// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

public class RemovableDriveDiscoveryTests
{
    [Theory]
    [InlineData(0, 100_000_000_000L, true)]
    [InlineData(64, 32L * 1024 * 1024 * 1024, true)]
    [InlineData(64, 65L * 1024 * 1024 * 1024, false)]
    [InlineData(32, 40L * 1024 * 1024 * 1024, false)]
    public void IsWithinSizeLimit_respects_max_gb(int maxGb, long totalBytes, bool expected) =>
        Assert.Equal(expected, RemovableDriveDiscovery.IsWithinSizeLimit(totalBytes, maxGb));

    [Theory]
    [InlineData("E:", "E:\\")]
    [InlineData("F:\\", "F:\\")]
    [InlineData("", null)]
    public void NormalizeRootFromDriveName_maps_letters(string input, string? expected) =>
        Assert.Equal(expected, RemovableDriveDiscovery.NormalizeRootFromDriveName(input));

    [Fact]
    public void FindNewRemovableRoots_skips_known()
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"E:\" };
        var found = RemovableDriveDiscovery.FindNewRemovableRoots(known);
        Assert.DoesNotContain(@"E:\", found, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void ReconcileKnownRoots_reclaims_root_after_removal_and_return()
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"E:\" };

        var duringRemoval = RemovableDriveDiscovery.ReconcileKnownRoots([], known);
        Assert.Empty(duringRemoval);
        Assert.DoesNotContain(@"E:\", known, StringComparer.OrdinalIgnoreCase);

        var onReturn = RemovableDriveDiscovery.ReconcileKnownRoots([@"E:\"], known);
        Assert.Equal([@"E:\"], onReturn);
        Assert.Contains(@"E:\", known, StringComparer.OrdinalIgnoreCase);

        var nextPoll = RemovableDriveDiscovery.ReconcileKnownRoots([@"E:\"], known);
        Assert.Empty(nextPoll);
    }

    [Fact]
    public void ReconcileKnownRoots_claims_new_letter_without_reclaiming_existing()
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"E:\" };

        var claimed = RemovableDriveDiscovery.ReconcileKnownRoots([@"E:\", @"F:\"], known);
        Assert.Equal([@"F:\"], claimed);
        Assert.Contains(@"E:\", known, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(@"F:\", known, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void ReconcileKnownRoots_never_reclaims_root_that_stays_present()
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"E:\" };

        Assert.Empty(RemovableDriveDiscovery.ReconcileKnownRoots([@"E:\"], known));
        Assert.Empty(RemovableDriveDiscovery.ReconcileKnownRoots([@"E:\"], known));
        Assert.Single(known);
    }

    [Fact]
    public void ReconcileKnownRoots_matches_case_insensitively()
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"e:\" };

        var claimed = RemovableDriveDiscovery.ReconcileKnownRoots([@"E:\"], known);
        Assert.Empty(claimed);
        Assert.Contains(@"E:\", known, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void CollectRiskyFiles_skips_non_executable_extensions()
    {
        var dir = Path.Combine(Path.GetTempPath(), "optiscan_usb_risky_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var doc = Path.Combine(dir, "readme.txt");
            var exe = Path.Combine(dir, "app.exe");
            File.WriteAllText(doc, "test");
            File.WriteAllText(exe, "MZ");

            var files = RemovableDriveDiscovery.CollectRiskyFiles(dir, 10, CancellationToken.None);
            Assert.Contains(exe, files);
            Assert.DoesNotContain(doc, files);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* ignore */ }
        }
    }

    [Fact]
    public void ShouldSkipUsbScanPath_skips_only_the_volume_system_folder()
    {
        // Les corbeilles d'une clé USB sont une cachette classique de vers : analysées.
        Assert.False(RemovableDriveDiscovery.ShouldSkipUsbScanPath(@"F:\$RECYCLE.BIN\file.exe"));
        Assert.False(RemovableDriveDiscovery.ShouldSkipUsbScanPath(@"F:\RECYCLER\S-1-5-21\autorun.exe"));
        Assert.True(RemovableDriveDiscovery.ShouldSkipUsbScanPath(@"F:\System Volume Information\idx"));
        Assert.False(RemovableDriveDiscovery.ShouldSkipUsbScanPath(@"F:\tools\setup.exe"));
    }

    [Fact]
    public void EnumerateRiskyFiles_includes_non_executable_extensions()
    {
        var dir = Path.Combine(Path.GetTempPath(), "optiscan_usb_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var doc = Path.Combine(dir, "readme.txt");
            File.WriteAllText(doc, "test");
            var files = RemovableDriveDiscovery.EnumerateAllFiles(dir, 10).ToList();
            Assert.Contains(doc, files);
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { /* ignore */ }
        }
    }
}
