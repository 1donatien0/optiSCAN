// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ProcessTrustLevelTests
{
    [Theory]
    [InlineData(false, false, false, ProcessTrust.User)]
    [InlineData(false, false, true, ProcessTrust.User)]
    [InlineData(false, true, false, ProcessTrust.User)]
    [InlineData(true, false, false, ProcessTrust.System)]
    [InlineData(true, false, true, ProcessTrust.System)]
    [InlineData(true, true, false, ProcessTrust.System)]
    [InlineData(true, true, true, ProcessTrust.System)]
    [InlineData(false, true, true, ProcessTrust.ElevatedAdministrator)]
    public void Classify_covers_the_eight_combinations(bool isSystem, bool elevated, bool admin, ProcessTrust expected) =>
        Assert.Equal(expected, ProcessTrustLevel.Classify(isSystem, elevated, admin));

    [Theory]
    [InlineData(ProcessTrust.User)]
    [InlineData(ProcessTrust.System)]
    [InlineData(ProcessTrust.ElevatedAdministrator)]
    public void Resolved_paths_follow_the_trust(ProcessTrust trust)
    {
        const string programData = @"C:\ProgramData\optiSCAN";
        const string elevated = @"C:\ProgramData\optiSCAN.Elevated";
        const string local = @"C:\Users\u\AppData\Local\optiSCAN";
        var localRules = Path.Combine(local, "rules");
        var userDatabase = Path.Combine(local, "clamav", "database");
        const string tempStaging = @"C:\Users\u\AppData\Local\Temp\optiscan_scan-staging";

        var container = SessionPaths.ContainerDirectory(trust, programData, elevated, local);
        var clamd = SessionPaths.ClamdRuntimeDirectory(trust, programData, elevated, local);
        var database = SessionPaths.ClamAvDatabaseDirectory(trust, programData, elevated, userDatabase);
        var rules = SessionPaths.YaraRulesDirectory(trust, elevated, localRules);
        var staging = SessionPaths.ScanStagingDirectory(trust, programData, elevated, tempStaging);
        const string tempWork = @"C:\Users\u\AppData\Local\Temp\optiscan_scanner-work";
        var work = SessionPaths.ScannerWorkDirectory(trust, programData, elevated, tempWork);

        switch (trust)
        {
            case ProcessTrust.ElevatedAdministrator:
                Assert.Equal(elevated, container);
                Assert.Equal(Path.Combine(elevated, "clamd"), clamd);
                Assert.Equal(Path.Combine(elevated, "clamav", "database"), database);
                Assert.Equal(Path.Combine(elevated, "rules"), rules);
                Assert.Equal(Path.Combine(elevated, "scan-staging"), staging);
                Assert.Equal(Path.Combine(elevated, "scanner-work"), work);
                break;
            case ProcessTrust.System:
                Assert.Equal(programData, container);
                Assert.Equal(Path.Combine(programData, "clamd"), clamd);
                Assert.Equal(Path.Combine(programData, "clamav", "database"), database);
                Assert.Equal(localRules, rules);
                Assert.Equal(Path.Combine(programData, "scan-staging"), staging);
                Assert.Equal(Path.Combine(programData, "scanner-work"), work);
                break;
            default:
                Assert.Equal(local, container);
                Assert.Equal(Path.Combine(local, "clamd"), clamd);
                Assert.Equal(userDatabase, database);
                Assert.Equal(localRules, rules);
                Assert.Equal(tempStaging, staging);
                Assert.Equal(tempWork, work);
                break;
        }
    }

    [Fact]
    public void Elevated_paths_are_outside_the_user_profile_and_temp()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var elevated = Path.Combine(programData, "optiSCAN.Elevated");
        var local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "optiSCAN");
        var temp = Path.Combine(Path.GetTempPath(), "optiscan_scan-staging");
        var trust = ProcessTrust.ElevatedAdministrator;
        var paths = new[]
        {
            SessionPaths.ContainerDirectory(trust, Path.Combine(programData, "optiSCAN"), elevated, local),
            SessionPaths.ClamdRuntimeDirectory(trust, Path.Combine(programData, "optiSCAN"), elevated, local),
            SessionPaths.ClamAvDatabaseDirectory(trust, Path.Combine(programData, "optiSCAN"), elevated, Path.Combine(local, "clamav", "database")),
            SessionPaths.YaraRulesDirectory(trust, elevated, Path.Combine(local, "rules")),
            SessionPaths.ScanStagingDirectory(trust, Path.Combine(programData, "optiSCAN"), elevated, temp),
            SessionPaths.ScannerWorkDirectory(trust, Path.Combine(programData, "optiSCAN"), elevated, Path.Combine(Path.GetTempPath(), "optiscan_scanner-work")),
        };

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var tempRoot = Path.GetTempPath();
        foreach (var path in paths)
        {
            Assert.False(IsUnder(path, profile), path);
            Assert.False(IsUnder(path, tempRoot), path);
            Assert.True(IsUnder(path, elevated), path);
        }
    }

    [Fact]
    public void User_staging_stays_in_temp_whatever_the_live_token()
    {
        var staging = ScanStaging.RootFor(ProcessTrust.User);

        Assert.StartsWith(Path.GetTempPath(), staging, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(
            Path.DirectorySeparatorChar + "optiscan_scan-staging",
            Path.GetFullPath(staging).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUnder(string path, string root)
    {
        var full = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var basePath = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return full.Equals(basePath, StringComparison.OrdinalIgnoreCase)
            || full.StartsWith(basePath + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }
}

public sealed class TrustedRootTests
{
    [Fact]
    public void A_user_writable_folder_cannot_receive_the_container_grant()
    {
        var dir = Directory.CreateTempSubdirectory("optiscan-install-").FullName;
        try
        {
            Assert.False(ClamdIsolation.InstallMayReceiveContainerGrant(dir));
        }
        finally
        {
            TryDelete(dir);
        }
    }

    [Fact]
    public void Program_Files_may_receive_the_container_grant()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(programFiles))
            return;
        Assert.True(ClamdIsolation.InstallMayReceiveContainerGrant(Path.Combine(programFiles, "optiSCAN")));
    }

    [Fact]
    public void Created_root_is_owned_by_administrators_and_hides_the_user()
    {
        RequireElevated();
        var parent = NewDirectory("created");
        var path = Path.Combine(parent, "root");
        try
        {
            var opened = TrustedRoot.TryOpen(path);
            Assert.Equal(Path.GetFullPath(path), opened, ignoreCase: true);

            var security = new DirectoryInfo(path).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);
            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            Assert.NotNull(owner);
            Assert.True(owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));

            var user = WindowsIdentity.GetCurrent().User;
            Assert.NotNull(user);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                Assert.False(user.Equals(rule.IdentityReference));
        }
        finally
        {
            TrustedRoot.Release(path);
            TryDelete(parent);
        }
    }

    [Fact]
    public void Precreated_root_with_another_owner_is_refused_and_unchanged()
    {
        RequireElevated();
        var parent = NewDirectory("foreign");
        var path = Path.Combine(parent, "root");
        Directory.CreateDirectory(path);
        try
        {
            var user = WindowsIdentity.GetCurrent().User;
            Assert.NotNull(user);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.SetOwner(user);
            security.AddAccessRule(new FileSystemAccessRule(
                user,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            try
            {
                new DirectoryInfo(path).SetAccessControl(security);
            }
            catch (UnauthorizedAccessException)
            {
                Assert.Skip("impossible de changer le propriétaire");
            }

            var owner = new DirectoryInfo(path).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner == null || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || owner.IsWellKnown(WellKnownSidType.LocalSystemSid))
                Assert.Skip("le propriétaire n'a pas pu être remplacé");

            var before = Sddl(path);
            Assert.Null(TrustedRoot.TryOpen(path));
            Assert.Equal(before, Sddl(path));
        }
        finally
        {
            TrustedRoot.Release(path);
            TryDelete(parent);
        }
    }

    [Fact]
    public void Pinned_root_cannot_be_renamed()
    {
        RequireElevated();
        var parent = NewDirectory("pinned");
        var path = Path.Combine(parent, "root");
        var destination = Path.Combine(parent, "moved");
        try
        {
            Assert.NotNull(TrustedRoot.TryOpen(path));
            var moved = false;
            try
            {
                Directory.Move(path, destination);
                moved = true;
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }

            Assert.False(moved);
            Assert.True(Directory.Exists(path));
            Assert.False(Directory.Exists(destination));
        }
        finally
        {
            TrustedRoot.Release(path);
            TryDelete(parent);
        }
    }

    [Fact]
    public void Reparse_root_is_refused_and_its_target_stays()
    {
        var root = NewDirectory("reparse");
        var target = Path.Combine(root, "target");
        var link = Path.Combine(root, "link");
        Directory.CreateDirectory(target);
        var marker = Path.Combine(target, "keep.txt");
        File.WriteAllText(marker, "keep");
        var before = Sddl(target);
        try
        {
            if (!CreateSymbolicLink(link, target, SymbolicLinkFlagDirectory | SymbolicLinkFlagAllowUnprivilegedCreate))
                Assert.Skip("jonction indisponible");

            Assert.Null(TrustedRoot.TryOpen(link));
            Assert.Equal("keep", File.ReadAllText(marker));
            Assert.Equal(before, Sddl(target));
        }
        finally
        {
            TrustedRoot.Release(link);
            TryDelete(root);
        }
    }

    [Fact]
    public void TryGrant_on_a_junction_does_not_change_the_target()
    {
        var root = NewDirectory("grant");
        var target = Path.Combine(root, "target");
        var link = Path.Combine(root, "link");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, "keep.txt"), "keep");
        var before = Sddl(target);
        try
        {
            if (!CreateSymbolicLink(link, target, SymbolicLinkFlagDirectory | SymbolicLinkFlagAllowUnprivilegedCreate))
                Assert.Skip("jonction indisponible");

            Assert.False(ClamdIsolation.TryGrant(link, readOnly: false));
            Assert.Equal(before, Sddl(target));
            Assert.Equal("keep", File.ReadAllText(Path.Combine(target, "keep.txt")));
        }
        finally
        {
            TryDelete(root);
        }
    }

    [Fact]
    public void PurgeStale_refuses_a_junction_root_and_leaves_the_target()
    {
        var root = NewDirectory("purge");
        var target = Path.Combine(root, "target");
        var child = Path.Combine(target, "old");
        var link = Path.Combine(root, "stage");
        Directory.CreateDirectory(child);
        var marker = Path.Combine(child, "keep.txt");
        File.WriteAllText(marker, "keep");
        Directory.SetCreationTimeUtc(child, DateTime.UtcNow.AddDays(-2));
        Directory.SetLastWriteTimeUtc(child, DateTime.UtcNow.AddDays(-2));
        try
        {
            if (!CreateSymbolicLink(link, target, SymbolicLinkFlagDirectory | SymbolicLinkFlagAllowUnprivilegedCreate))
                Assert.Skip("jonction indisponible");

            var removed = ScanStaging.PurgeStale(TimeSpan.Zero, link);
            Assert.Equal(0, removed);
            Assert.Equal("keep", File.ReadAllText(marker));
        }
        finally
        {
            TryDelete(root);
        }
    }

    private static void RequireElevated()
    {
        if (ProcessTrustLevel.Current != ProcessTrust.ElevatedAdministrator)
            Assert.Skip("réservé à un jeton administrateur élevé");
    }

    private static string NewDirectory(string name)
    {
        var path = Path.Combine(Path.GetTempPath(), "optiscan-root-" + name + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static string Sddl(string path) =>
        new DirectoryInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.All);

    private static void TryDelete(string path)
    {
        try { Directory.Delete(path, recursive: true); }
        catch { /* la poignée épinglée ou un lien peut encore retenir le dossier */ }
    }

    private const int SymbolicLinkFlagDirectory = 1;
    private const int SymbolicLinkFlagAllowUnprivilegedCreate = 2;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateSymbolicLink(string link, string target, int flags);
}
