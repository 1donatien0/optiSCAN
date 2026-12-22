// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Models;
using optiSCAN.Platform;
using optiSCAN.Services;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace optiSCAN.Tests;

public sealed class QuarantineManagerSecurityTests
{
    [Theory]
    [InlineData("ProgramData")]
    public void IsSensitivePath_blocks_extended_folders(string folder)
    {
        var basePath = folder switch
        {
            "ProgramData" => Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            _ => throw new ArgumentOutOfRangeException(nameof(folder)),
        };

        if (string.IsNullOrWhiteSpace(basePath))
            return;

        var target = Path.Combine(basePath, "optiscan_test_restore.exe");
        Assert.True(QuarantineManager.IsSensitivePath(target));
    }

    [Theory]
    [InlineData("System32")]
    [InlineData("Windows")]
    public void IsSensitivePath_blocks_critical_folders(string folder)
    {
        var basePath = folder switch
        {
            "System32" => Environment.GetFolderPath(Environment.SpecialFolder.System),
            "Windows" => Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            _ => throw new ArgumentOutOfRangeException(nameof(folder)),
        };

        if (string.IsNullOrWhiteSpace(basePath))
            return;

        var target = Path.Combine(basePath, "optiscan_test_restore.exe");
        Assert.True(QuarantineManager.IsSensitivePath(target));
    }

    [Fact]
    public void IsSensitivePath_allows_user_profile_path()
    {
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var target = Path.Combine(user, "Downloads", "sample.exe");
        Assert.False(QuarantineManager.IsSensitivePath(target));
    }

    [Fact]
    public void IsSensitivePath_does_not_block_sibling_with_shared_prefix()
    {
        // Régression : « C:\WindowsApps\… » ne doit PAS être considéré comme
        // étant sous « C:\Windows » (comparaison par segment de chemin, pas par préfixe brut).
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windows))
            return;

        var sibling = Path.Combine(Path.TrimEndingDirectorySeparator(windows) + "Apps", "sample.exe");
        Assert.False(QuarantineManager.IsSensitivePath(sibling));
    }

    [Fact]
    public void IsSensitivePath_blocks_exact_system_root()
    {
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        if (string.IsNullOrWhiteSpace(system))
            return;

        // L'égalité exacte avec un dossier interdit doit être bloquée.
        Assert.True(QuarantineManager.IsSensitivePath(system));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void IsSensitivePath_returns_false_for_blank(string path)
    {
        // La garde évite que Path.GetFullPath ne lève sur une chaîne vide.
        Assert.False(QuarantineManager.IsSensitivePath(path));
    }

    [Fact]
    public void Privileged_quarantine_reports_a_system32_binary_without_touching_it()
    {
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var target = Path.Combine(system, "cmd.exe");
        if (!File.Exists(target))
            return;

        var before = new FileInfo(target);
        var length = before.Length;
        var stamp = before.LastWriteTimeUtc;
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_sys32_" + Guid.NewGuid().ToString("N"));
        var threat = new ThreatInfo
        {
            FilePath = target,
            VirusName = "Win.Test.FalsePositive",
            FileSize = length,
            DetectedAt = DateTime.UtcNow,
            Status = ThreatStatus.Detected,
        };

        try
        {
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            Assert.False(qm.Quarantine(threat, default, null, ProcessTrust.System));
            Assert.Equal(ThreatStatus.Detected, threat.Status);
            Assert.True(File.Exists(target));
            var after = new FileInfo(target);
            Assert.Equal(length, after.Length);
            Assert.Equal(stamp, after.LastWriteTimeUtc);
            Assert.Empty(qm.GetEntries());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Inherit_only_creator_owner_on_system32_is_ignored()
    {
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var raw = new RawSecurityDescriptor(new DirectoryInfo(system).GetAccessControl().GetSecurityDescriptorBinaryForm(), 0);
        var inheritOnlyCreator = false;
        foreach (GenericAce ace in raw.DiscretionaryAcl!)
        {
            if (ace is CommonAce common
                && common.AceFlags.HasFlag(AceFlags.InheritOnly)
                && common.SecurityIdentifier.IsWellKnown(WellKnownSidType.CreatorOwnerSid))
                inheritOnlyCreator = true;
        }

        Assert.True(inheritOnlyCreator);
        Assert.False(SafePathDelete.NonPrivilegedCanWrite(raw));
        Assert.False(SafePathDelete.NonPrivilegedCanWrite(new RawSecurityDescriptor(
            "O:SYD:P(A;IO;FA;;;CO)(A;;FA;;;SY)(A;;FA;;;BA)")));
    }

    [Fact]
    public void Add_file_ace_for_remote_desktop_users_opens_quarantine()
    {
        AssertQuarantinedWhen(dir =>
        {
            var security = ClosedParent(dir, suppressOwner: true);
            security.AddAccessRule(Allow(new SecurityIdentifier("S-1-5-32-555"), FileSystemRights.CreateFiles));
            new DirectoryInfo(dir).SetAccessControl(security);
        });
    }

    [Fact]
    public void User_owner_with_a_closed_dacl_opens_quarantine()
    {
        AssertQuarantinedWhen(dir =>
        {
            var security = ClosedParent(dir, suppressOwner: false);
            // Un jeton élevé crée le dossier au nom des Administrateurs.
            security.SetOwner(WindowsIdentity.GetCurrent().User!);
            new DirectoryInfo(dir).SetAccessControl(security);
        });
    }

    [Fact]
    public void Write_dac_ace_for_users_opens_quarantine()
    {
        AssertQuarantinedWhen(dir =>
        {
            var security = ClosedParent(dir, suppressOwner: true);
            security.AddAccessRule(Allow(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ChangePermissions));
            new DirectoryInfo(dir).SetAccessControl(security);
        });
    }

    [Theory]
    [InlineData(FileSystemRights.WriteData)]
    [InlineData(FileSystemRights.AppendData)]
    [InlineData(FileSystemRights.ChangePermissions)]
    public void Privileged_parent_quarantines_a_file_a_standard_account_can_write(FileSystemRights right)
    {
        AssertFileDaclCase(
            file =>
            {
                file.AddAccessRule(Allow(WindowsIdentity.GetCurrent().User!, right));
            },
            expectQuarantine: true);
    }

    [Fact]
    public void Privileged_parent_quarantines_a_file_whose_owner_keeps_implicit_write_dac()
    {
        // Un jeton élevé crée le fichier au nom des Administrateurs.
        AssertFileDaclCase(
            file => file.SetOwner(WindowsIdentity.GetCurrent().User!),
            expectQuarantine: true,
            suppressFileOwner: false);
    }

    [Fact]
    public void Privileged_parent_leaves_a_file_whose_owner_rights_are_read_only()
    {
        AssertFileDaclCase(_ => { }, expectQuarantine: false, suppressFileOwner: true);
    }

    [Fact]
    public void Unreadable_file_dacl_leaves_the_file_when_the_parent_is_privileged()
    {
        SafePathDelete.ForceUnreadableFileDacl = true;
        try
        {
            AssertFileDaclCase(_ => { }, expectQuarantine: false, suppressFileOwner: true, expectLog: "DACL du fichier illisible, quarantaine refusée");
        }
        finally
        {
            SafePathDelete.ForceUnreadableFileDacl = false;
        }
    }

    [Fact]
    public void Unreadable_file_dacl_does_not_block_quarantine_when_the_parent_is_writable()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_filedacl_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var sample = Path.Combine(root, "sample.bin");
        SafePathDelete.ForceUnreadableFileDacl = true;
        try
        {
            File.WriteAllBytes(sample, [5, 5, 5, 5]);
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest.FileDacl",
                FileSize = 4,
                DetectedAt = DateTime.UtcNow,
                Status = ThreatStatus.Detected,
            };
            Assert.True(qm.Quarantine(threat, default, null, ProcessTrust.System));
            Assert.False(File.Exists(sample));
            Assert.Equal(ThreatStatus.Quarantined, threat.Status);
        }
        finally
        {
            SafePathDelete.ForceUnreadableFileDacl = false;
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Unreadable_parent_dacl_leaves_the_file_and_is_logged()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_dacl_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var sample = Path.Combine(root, "sample.bin");
        SafePathDelete.ForceUnreadableParentDacl = true;
        try
        {
            File.WriteAllBytes(sample, [7, 7, 7, 7]);
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest.Unreadable",
                FileSize = 4,
                DetectedAt = DateTime.UtcNow,
                Status = ThreatStatus.Detected,
            };
            Assert.False(qm.Quarantine(threat, default, null, ProcessTrust.System));
            Assert.Equal(ThreatStatus.Detected, threat.Status);
            Assert.True(File.Exists(sample));
            Assert.Empty(qm.GetEntries());
            var log = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "optiSCAN", "Logs", "optiscan-" + DateTime.Now.ToString("yyyy-MM-dd") + ".log");
            var written = File.ReadAllText(log);
            Assert.Contains("DACL du dossier parent illisible, quarantaine refusée", written);
            Assert.Contains(Path.GetFileName(root), written);
        }
        finally
        {
            SafePathDelete.ForceUnreadableParentDacl = false;
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    private static void AssertFileDaclCase(
        Action<FileSecurity> configureFile,
        bool expectQuarantine,
        bool suppressFileOwner = false,
        string? expectLog = null)
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_fileacl_" + Guid.NewGuid().ToString("N"));
        var dir = Path.Combine(root, "folder");
        Directory.CreateDirectory(dir);
        var sample = Path.Combine(dir, "sample.bin");
        try
        {
            File.WriteAllBytes(sample, [6, 6, 6, 6]);
            var file = new FileInfo(sample).GetAccessControl();
            file.SetAccessRuleProtection(true, false);
            foreach (FileSystemAccessRule rule in file.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                file.RemoveAccessRuleSpecific(rule);
            file.AddAccessRule(Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl));
            file.AddAccessRule(Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl));
            file.AddAccessRule(Allow(
                WindowsIdentity.GetCurrent().User!,
                FileSystemRights.Read | FileSystemRights.Delete | FileSystemRights.ReadPermissions));
            if (suppressFileOwner)
                file.AddAccessRule(Allow(new SecurityIdentifier("S-1-3-4"), FileSystemRights.ReadAndExecute | FileSystemRights.ReadPermissions));
            configureFile(file);
            new FileInfo(sample).SetAccessControl(file);
            new DirectoryInfo(dir).SetAccessControl(ClosedParent(dir, suppressOwner: true));

            var qm = new QuarantineManager(Path.Combine(root, "q"));
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest.FileAcl",
                FileSize = 4,
                DetectedAt = DateTime.UtcNow,
                Status = ThreatStatus.Detected,
            };
            var quarantined = qm.Quarantine(threat, default, null, ProcessTrust.System);
            if (expectQuarantine)
            {
                Assert.True(quarantined);
                Assert.False(File.Exists(sample));
                Assert.Equal(ThreatStatus.Quarantined, threat.Status);
            }
            else
            {
                Assert.False(quarantined);
                Assert.True(File.Exists(sample));
                Assert.Equal(ThreatStatus.Detected, threat.Status);
                Assert.Empty(qm.GetEntries());
            }

            if (expectLog != null)
            {
                var log = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "optiSCAN", "Logs", "optiscan-" + DateTime.Now.ToString("yyyy-MM-dd") + ".log");
                var written = File.ReadAllText(log);
                Assert.Contains(expectLog, written);
                Assert.Contains(Path.GetFileName(sample), written);
            }
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    private static void AssertQuarantinedWhen(Action<string> protectParent)
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_acl_" + Guid.NewGuid().ToString("N"));
        var dir = Path.Combine(root, "folder");
        Directory.CreateDirectory(dir);
        var sample = Path.Combine(dir, "sample.bin");
        try
        {
            File.WriteAllBytes(sample, [4, 4, 4, 4]);
            var file = new FileInfo(sample).GetAccessControl();
            file.SetAccessRuleProtection(true, false);
            file.AddAccessRule(new FileSystemAccessRule(
                WindowsIdentity.GetCurrent().User!,
                FileSystemRights.Read | FileSystemRights.Delete,
                AccessControlType.Allow));
            new FileInfo(sample).SetAccessControl(file);
            protectParent(dir);
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest.Acl",
                FileSize = 4,
                DetectedAt = DateTime.UtcNow,
                Status = ThreatStatus.Detected,
            };
            Assert.True(qm.Quarantine(threat, default, null, ProcessTrust.System));
            Assert.False(File.Exists(sample));
            Assert.Equal(ThreatStatus.Quarantined, threat.Status);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    /// <summary>
    /// DACL sans héritage : SYSTEM et Administrateurs ont tout, le compte courant peut encore
    /// ouvrir et supprimer, sans droit d'écriture. <paramref name="suppressOwner"/> pose une
    /// ACE OWNER RIGHTS en lecture seule, qui retire le WRITE_DAC implicite du propriétaire.
    /// </summary>
    private static DirectorySecurity ClosedParent(string dir, bool suppressOwner)
    {
        var me = WindowsIdentity.GetCurrent().User!;
        var open = FileSystemRights.ListDirectory | FileSystemRights.ReadAttributes
            | FileSystemRights.ReadPermissions | FileSystemRights.Traverse
            | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.Synchronize;
        var security = new DirectoryInfo(dir).GetAccessControl();
        security.SetAccessRuleProtection(true, false);
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            security.RemoveAccessRuleSpecific(rule);
        security.AddAccessRule(Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl));
        security.AddAccessRule(Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl));
        security.AddAccessRule(Allow(me, open));
        if (suppressOwner)
            security.AddAccessRule(Allow(new SecurityIdentifier("S-1-3-4"), FileSystemRights.ReadAndExecute | FileSystemRights.ReadPermissions));
        return security;
    }

    private static FileSystemAccessRule Allow(SecurityIdentifier sid, FileSystemRights rights) =>
        new(sid, rights, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow);

    [Theory]
    [InlineData("ProgramData")]
    [InlineData("Startup")]
    public void Privileged_quarantine_isolates_a_file_a_standard_account_could_plant(string place)
    {
        var dir = place switch
        {
            "ProgramData" => Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "optiscan_ut_" + Guid.NewGuid().ToString("N")),
            "Startup" => Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            _ => throw new ArgumentOutOfRangeException(nameof(place)),
        };
        if (string.IsNullOrWhiteSpace(dir))
            return;

        Directory.CreateDirectory(dir);
        var ownedDir = place == "ProgramData";
        var sample = Path.Combine(dir, "optiscan_ut_" + Guid.NewGuid().ToString("N") + ".bin");
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_qplant_" + Guid.NewGuid().ToString("N"));
        try
        {
            File.WriteAllBytes(sample, [9, 9, 9, 9]);
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest.Planted",
                FileSize = 4,
                DetectedAt = DateTime.UtcNow,
                Status = ThreatStatus.Detected,
            };
            Assert.True(qm.Quarantine(threat, default, null, ProcessTrust.System));
            Assert.False(File.Exists(sample));
            Assert.Equal(ThreatStatus.Quarantined, threat.Status);
            Assert.Single(qm.GetEntries());
        }
        finally
        {
            try { if (File.Exists(sample)) File.Delete(sample); } catch { /* best effort */ }
            if (ownedDir)
                try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Privileged_quarantine_refuses_a_file_replaced_since_the_scan()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_swap_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var sample = Path.Combine(root, "sample.bin");
        try
        {
            var scanned = new byte[] { 1, 2, 3, 4 };
            File.WriteAllBytes(sample, scanned);
            var scannedHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(scanned));
            File.WriteAllBytes(sample, [9, 9, 9, 9]);
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest.Replaced",
                FileSize = 4,
                DetectedAt = DateTime.UtcNow,
                Status = ThreatStatus.Detected,
            };
            Assert.False(qm.Quarantine(threat, default, scannedHash, ProcessTrust.System));
            Assert.Equal(ThreatStatus.Detected, threat.Status);
            Assert.True(File.Exists(sample));
            Assert.Equal(new byte[] { 9, 9, 9, 9 }, File.ReadAllBytes(sample));
            Assert.Empty(qm.GetEntries());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Privileged_quarantine_still_removes_an_unsigned_file()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_unsigned_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var sample = Path.Combine(root, "sample.bin");
        try
        {
            File.WriteAllBytes(sample, [1, 2, 3, 4]);
            var qm = new QuarantineManager(Path.Combine(root, "q"));
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "UnitTest",
                FileSize = 4,
                DetectedAt = DateTime.UtcNow,
            };
            Assert.True(qm.Quarantine(threat, default, null, ProcessTrust.System));
            Assert.False(File.Exists(sample));
            Assert.Equal(ThreatStatus.Quarantined, threat.Status);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void LoadManifest_rejects_tampered_hmac()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_hmac_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "q");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);

        try
        {
            File.WriteAllBytes(sample, [0xAB, 0xCD]);
            var qm = new QuarantineManager(qDir);
            Assert.True(qm.Quarantine(new ThreatInfo
            {
                FilePath = sample,
                VirusName = "Test",
                FileSize = 2,
                DetectedAt = DateTime.UtcNow,
            }));

            var manifestPath = Path.Combine(qDir, "manifest.json");
            var text = File.ReadAllText(manifestPath);
            text = text.Replace("\"Hmac\": \"", "\"Hmac\": \"ZZZZ");
            File.WriteAllText(manifestPath, text);

            var reloaded = new QuarantineManager(qDir);
            Assert.Empty(reloaded.GetEntries());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void LoadManifest_rejects_unsigned_v2_with_entries()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_unsigned_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "q");
        Directory.CreateDirectory(qDir);

        try
        {
            var doc = new QuarantineDocument
            {
                Version = 2,
                Hmac = string.Empty,
                Entries =
                [
                    new QuarantineEntry
                    {
                        Id = "deadbeef",
                        OriginalPath = @"C:\Users\test\evil.exe",
                        QuarantinePath = Path.Combine(qDir, "deadbeef.quar"),
                        VirusName = "Fake",
                        QuarantinedAt = DateTime.UtcNow,
                    }
                ]
            };
            File.WriteAllText(
                Path.Combine(qDir, "manifest.json"),
                JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true }));

            var qm = new QuarantineManager(qDir);
            Assert.Empty(qm.GetEntries());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void LoadManifest_rejects_unsigned_v1_and_never_resigns_it()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_unsigned_v1_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "q");
        Directory.CreateDirectory(qDir);

        try
        {
            var doc = new QuarantineDocument
            {
                Version = 1,
                Hmac = string.Empty,
                Entries =
                [
                    new QuarantineEntry
                    {
                        Id = "0123456789abcdef0123456789abcdef",
                        OriginalPath = @"C:\Users\test\Documents\victim.docx",
                        QuarantinePath = Path.Combine(qDir, "planted.quar"),
                        VirusName = "Fake",
                        QuarantinedAt = DateTime.UtcNow,
                    }
                ]
            };
            var manifest = Path.Combine(qDir, "manifest.json");
            File.WriteAllText(manifest, JsonSerializer.Serialize(doc));

            var qm = new QuarantineManager(qDir);
            Assert.Empty(qm.GetEntries());

            // Rechargé : toujours vide, l'entrée injectée n'a pas été signée au passage.
            Assert.Empty(new QuarantineManager(qDir).GetEntries());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void IsResolvedPathUnderDirectory_allows_file_inside_folder()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_scope_" + Guid.NewGuid().ToString("N"));
        var inside = Path.Combine(root, "subdir", "file.bin");
        Assert.True(QuarantineManager.IsResolvedPathUnderDirectory(inside, Path.Combine(root, "subdir")));
    }

    [Fact]
    public void IsResolvedPathUnderDirectory_blocks_parent_escape()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_scope2_" + Guid.NewGuid().ToString("N"));
        var escaped = Path.GetFullPath(Path.Combine(root, "..", "outside.bin"));
        Assert.False(QuarantineManager.IsResolvedPathUnderDirectory(escaped, root));
    }

    [Fact]
    public void IsResolvedPathUnderDirectory_blocks_prefix_folder_trick()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_restore");
        var sibling = Path.Combine(Path.GetTempPath(), "optiscan_restore-evil", "file.bin");
        Assert.False(QuarantineManager.IsResolvedPathUnderDirectory(sibling, root));
    }

    [Fact]
    public void RestoreTo_refuses_path_outside_destination_folder()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_restoreto_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "q");
        var destDir = Path.Combine(root, "dest");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);

        try
        {
            File.WriteAllBytes(sample, [1, 2, 3]);
            var qm = new QuarantineManager(qDir);
            Assert.True(qm.Quarantine(new ThreatInfo
            {
                FilePath = sample,
                VirusName = "Test",
                FileSize = 3,
                DetectedAt = DateTime.UtcNow,
            }));

            var entry = qm.GetEntries()[0];
            entry.OriginalPath = "..";

            Directory.CreateDirectory(destDir);
            Assert.False(qm.RestoreTo(entry.Id, destDir));
            Assert.Single(qm.GetEntries());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Restore_refuses_system32_destination()
    {
        var root = Path.Combine(Path.GetTempPath(), "optiscan_ut_restore_" + Guid.NewGuid().ToString("N"));
        var qDir = Path.Combine(root, "q");
        var sample = Path.Combine(root, "sample.bin");
        Directory.CreateDirectory(root);

        try
        {
            File.WriteAllBytes(sample, [1, 2, 3]);
            var qm = new QuarantineManager(qDir);
            var threat = new ThreatInfo
            {
                FilePath = sample,
                VirusName = "Test",
                FileSize = 3,
                DetectedAt = DateTime.UtcNow,
            };
            Assert.True(qm.Quarantine(threat));
            var id = qm.GetEntries()[0].Id;

            var systemRoot = Environment.GetFolderPath(Environment.SpecialFolder.System);
            if (string.IsNullOrWhiteSpace(systemRoot))
                return;

            var entry = qm.GetEntries()[0];
            var method = typeof(QuarantineManager).GetMethod(
                "RestoreToPath",
                System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
            Assert.NotNull(method);

            var dest = Path.Combine(systemRoot, "optiscan_restore_test.bin");
            var ok = (bool)method.Invoke(qm, [entry, dest])!;
            Assert.False(ok);
            Assert.Single(qm.GetEntries());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { /* best effort */ }
        }
    }
}
