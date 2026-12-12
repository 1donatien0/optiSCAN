// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class AutoStartRegistrationTests
{
    private const string CurrentExe = @"C:\Program Files\optiSCAN\optiSCAN.exe";
    private const string CurrentDll = @"C:\Program Files\optiSCAN\optiSCAN.dll";
    private const string OldExe = @"C:\Old Install\optiSCAN\optiSCAN.exe";

    [Fact]
    public void BuildCommandLine_quotes_the_executable_path() =>
        Assert.Equal("\"C:\\Program Files\\optiSCAN\\optiSCAN.exe\"",
            AutoStartRegistration.BuildCommandLine(CurrentExe));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void BuildCommandLine_returns_null_when_executable_is_unavailable(string? path) =>
        Assert.Null(AutoStartRegistration.BuildCommandLine(path));

    [Fact]
    public void IsUpToDate_accepts_the_current_executable_value() =>
        Assert.True(AutoStartRegistration.IsUpToDate(
            AutoStartRegistration.BuildCommandLine(CurrentExe), CurrentExe));

    [Fact]
    public void IsUpToDate_rejects_a_dll_or_older_install_path() =>
        Assert.False(AutoStartRegistration.IsUpToDate(
            AutoStartRegistration.BuildCommandLine(CurrentDll), CurrentExe));

    [Fact]
    public void IsUpToDate_rejects_an_old_install_path() =>
        Assert.False(AutoStartRegistration.IsUpToDate(
            AutoStartRegistration.BuildCommandLine(OldExe), CurrentExe));

    [Fact]
    public void IsUpToDate_rejects_a_missing_value() =>
        Assert.False(AutoStartRegistration.IsUpToDate(null, CurrentExe));

    [Fact]
    public void IsUpToDate_does_not_require_a_repair_when_executable_is_unavailable() =>
        Assert.True(AutoStartRegistration.IsUpToDate(
            AutoStartRegistration.BuildCommandLine(CurrentDll), null));
}
