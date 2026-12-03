// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Platform;
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class ClamdConfSupportTests
{
    [Fact]
    public void Generated_config_binds_loopback_and_disables_remote_control_commands()
    {
        var config = ClamdConfSupport.BuildConfigText(@"C:\clamav\database", 33123);

        Assert.Contains("TCPAddr 127.0.0.1", config);
        Assert.Contains("EnableShutdownCommand no", config);
        Assert.Contains("EnableReloadCommand no", config);
    }

    [Fact]
    public void User_runtime_directory_stays_in_the_profile()
    {
        var expected = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "optiSCAN", "clamd");

        var resolved = ClamdConfSupport.RuntimeDirectory(ProcessTrust.User);

        Assert.Equal(Path.GetFullPath(expected), Path.GetFullPath(resolved), ignoreCase: true);
    }
}
