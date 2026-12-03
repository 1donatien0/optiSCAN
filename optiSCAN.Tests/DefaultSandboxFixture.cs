// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

// Un runner windows-latest est administrateur élevé. Sans ce forçage, chaque
// lancement suivrait le jeton réel : l'analyseur serait confiné, et TryGrant
// refuserait le dossier de sortie des tests. Les tests de confinement repassent
// le forçage à true ; le fait élevé le remet à null.
[assembly: AssemblyFixture(typeof(optiSCAN.Tests.DefaultSandboxFixture))]

namespace optiSCAN.Tests;

public sealed class DefaultSandboxFixture
{
    public DefaultSandboxFixture()
    {
        ScannerSandbox.OverrideRequired = false;
        ClamdIsolation.ConfineGrantsToTrustedRoot = false;
    }
}
