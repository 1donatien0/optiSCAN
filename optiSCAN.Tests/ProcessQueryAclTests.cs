// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using optiSCAN.Platform;

namespace optiSCAN.Tests;

/// <summary>
/// ACE PROCESS_QUERY_LIMITED_INFORMATION sur le processus courant : sans elle, un client
/// AMSI non élevé ne peut pas authentifier l'hôte SYSTEM.
/// </summary>
public sealed class ProcessQueryAclTests
{
    [Fact]
    public void Authenticated_users_receive_query_limited_and_a_second_call_is_idempotent()
    {
        if (!OperatingSystem.IsWindows())
            return;

        Assert.True(
            ProcessQueryAcl.TryAllowAuthenticatedQueryLimited(out var firstReason),
            firstReason);
        Assert.True(
            ProcessQueryAcl.TryReadCurrentDacl(out var dacl, out var readReason),
            readReason);
        Assert.NotNull(dacl);

        var users = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        Assert.True(ProcessQueryAcl.HasQueryLimited(dacl!, users));

        Assert.True(
            ProcessQueryAcl.TryAllowAuthenticatedQueryLimited(out var secondReason),
            secondReason);
        Assert.True(ProcessQueryAcl.TryReadCurrentDacl(out var again, out var againReason), againReason);
        Assert.NotNull(again);
        Assert.True(ProcessQueryAcl.HasQueryLimited(again!, users));

        // Une seule ACE Allow 0x1000 dédiée (ou une ACE plus large qui l'inclut) : pas de double ajout.
        var dedicated = 0;
        foreach (GenericAce ace in again!)
        {
            if (ace is not CommonAce common || common.AceType != AceType.AccessAllowed)
                continue;
            if (!common.SecurityIdentifier.Equals(users))
                continue;
            if (common.AccessMask == ProcessQueryAcl.ProcessQueryLimitedInformation)
                dedicated++;
        }
        Assert.True(dedicated <= 1, "ACE 0x1000 dupliquée : " + dedicated);
    }

    [Fact]
    public void WithQueryLimitedAce_adds_only_the_query_limited_mask()
    {
        var users = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        var empty = new RawAcl(2, 0);
        var with = ProcessQueryAcl.WithQueryLimitedAce(empty, users);
        Assert.Equal(1, with.Count);
        var ace = Assert.IsType<CommonAce>(with[0]);
        Assert.Equal(AceType.AccessAllowed, ace.AceType);
        Assert.Equal(ProcessQueryAcl.ProcessQueryLimitedInformation, ace.AccessMask);
        Assert.Equal(users, ace.SecurityIdentifier);
        Assert.True(ProcessQueryAcl.HasQueryLimited(with, users));
    }

    /// <summary>
    /// Preuve live : pose l'ACE sur l'hôte et le service installés. Réservé à un jeton
    /// administrateur élevé (WRITE_DAC sur un processus SYSTEM).
    /// </summary>
    [Fact]
    public void Elevated_can_grant_query_limited_on_running_host_and_service()
    {
        if (!OperatingSystem.IsWindows())
            return;
        if (ProcessTrustLevel.Current != ProcessTrust.ElevatedAdministrator)
            return;

        var targets = Process.GetProcesses()
            .Where(p => p.ProcessName is "optiSCAN.Host" or "optiSCAN.Service")
            .ToList();
        // CI et postes sans service installé : rien à ouvrir.
        if (targets.Count == 0)
            return;

        foreach (var process in targets)
        {
            using (process)
            {
                Assert.True(
                    ProcessQueryAcl.TryAllowAuthenticatedQueryLimited(process.Id, out var reason),
                    process.ProcessName + ": " + reason);
            }
        }
    }
}
