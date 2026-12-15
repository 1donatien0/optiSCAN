// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN;
using optiSCAN.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using optiSCAN.Platform;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = ProtectionIdentifiers.ServiceName);
builder.Services.AddHostedService<ProtectionWindowsService>();
var host = builder.Build();

// Clients AMSI/IPC non élevés : OpenProcess(QUERY_LIMITED) sur ce service SYSTEM
// (contrôle parent / heure de création de l'hôte).
if (!ProcessQueryAcl.TryAllowAuthenticatedQueryLimited(out var queryAclReason))
{
    try
    {
        System.Diagnostics.EventLog.WriteEntry(
            ProtectionIdentifiers.EventSourceName,
            "ACE PROCESS_QUERY_LIMITED_INFORMATION absente : " + queryAclReason,
            System.Diagnostics.EventLogEntryType.Warning);
    }
    catch (Exception ex) when (!ex.IsFatal())
    {
        // Source absente au premier démarrage : le service continue sans journaliser ici.
    }
}

await host.RunAsync();
