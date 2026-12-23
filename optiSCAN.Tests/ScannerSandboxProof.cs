// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Platform;

namespace optiSCAN.Tests;

/// <summary>
/// La preuve du ticket 104 ne vaut que sur un administrateur eleve.
/// SYSTEM et une session medium ne la remplacent pas.
/// </summary>
internal static class ScannerSandboxProof
{
    internal static bool CanProve(ProcessTrust trust) =>
        trust == ProcessTrust.ElevatedAdministrator;

    internal static bool IsRequired =>
        string.Equals(
            Environment.GetEnvironmentVariable("OPTISCAN_REQUIRE_ELEVATED_SCANNER"),
            "1",
            StringComparison.Ordinal);
}
