// SPDX-License-Identifier: GPL-3.0-or-later
using optiSCAN.Services;

namespace optiSCAN.Tests;

public sealed class AutoStartRegistrationTests
{
    private const string CurrentExe = @"C:\Program Files\optiSCAN\optiSCAN.exe";
    private const string CurrentDll = @"C:\Program Files\optiSCAN\optiSCAN.dll";
    private const string OldExe = @"C:\Old Install\optiSCAN\optiSCAN.exe";
    private const string MissingExe = @"C:\Missing Install\optiSCAN\optiSCAN.exe";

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

    [Fact]
    public void IsBrokenRegistration_returns_true_when_value_points_to_a_dll() =>
        Assert.True(AutoStartRegistration.IsBrokenRegistration(
            AutoStartRegistration.BuildCommandLine(CurrentDll)));

    [Fact]
    public void IsBrokenRegistration_returns_true_when_value_points_to_a_missing_file() =>
        Assert.True(AutoStartRegistration.IsBrokenRegistration(
            AutoStartRegistration.BuildCommandLine(MissingExe)));

    [Fact]
    public void IsBrokenRegistration_returns_false_when_value_points_to_an_existing_exe()
    {
        var path = CreateTempExecutable();
        try
        {
            Assert.False(AutoStartRegistration.IsBrokenRegistration(
                AutoStartRegistration.BuildCommandLine(path)));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void IsBrokenRegistration_ignores_arguments_after_an_existing_exe()
    {
        var path = CreateTempExecutable();
        try
        {
            Assert.False(AutoStartRegistration.IsBrokenRegistration(
                AutoStartRegistration.BuildCommandLine(path) + " --minimized"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void IsBrokenRegistration_returns_true_for_a_dll_with_arguments() =>
        Assert.True(AutoStartRegistration.IsBrokenRegistration(
            AutoStartRegistration.BuildCommandLine(CurrentDll) + " --minimized"));

    [Fact]
    public void IsBrokenRegistration_ignores_arguments_after_an_unquoted_existing_exe()
    {
        var path = CreateTempExecutable();
        try
        {
            Assert.False(AutoStartRegistration.IsBrokenRegistration(path + " --minimized"));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void IsBrokenRegistration_returns_true_for_an_unquoted_dll_with_arguments() =>
        Assert.True(AutoStartRegistration.IsBrokenRegistration(CurrentDll + " --minimized"));

    [Fact]
    public void IsBrokenRegistration_returns_false_for_an_existing_exe_via_environment_variable()
    {
        var path = CreateTempExecutable();
        try
        {
            Environment.SetEnvironmentVariable("OPTISCAN_TEST_EXE_DIR", Path.GetDirectoryName(path));
            Assert.False(AutoStartRegistration.IsBrokenRegistration(
                "\"%OPTISCAN_TEST_EXE_DIR%\\" + Path.GetFileName(path) + "\""));
        }
        finally
        {
            Environment.SetEnvironmentVariable("OPTISCAN_TEST_EXE_DIR", null);
            File.Delete(path);
        }
    }

    [Fact]
    public void ShouldRepairRegistration_repairs_a_dll_entry() =>
        Assert.True(AutoStartRegistration.ShouldRepairRegistration(
            AutoStartRegistration.BuildCommandLine(CurrentDll), CurrentExe));

    [Fact]
    public void ShouldRepairRegistration_repairs_a_missing_file_entry() =>
        Assert.True(AutoStartRegistration.ShouldRepairRegistration(
            AutoStartRegistration.BuildCommandLine(MissingExe), CurrentExe));

    [Fact]
    public void ShouldRepairRegistration_leaves_a_valid_entry_untouched()
    {
        var path = CreateTempExecutable();
        try
        {
            // Entrée valide mais différente du chemin courant : ne pas la réécrire.
            Assert.False(AutoStartRegistration.ShouldRepairRegistration(
                AutoStartRegistration.BuildCommandLine(path), CurrentExe));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ShouldRepairRegistration_leaves_a_valid_entry_with_arguments_untouched()
    {
        var path = CreateTempExecutable();
        try
        {
            Assert.False(AutoStartRegistration.ShouldRepairRegistration(
                AutoStartRegistration.BuildCommandLine(path) + " --minimized", CurrentExe));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ShouldRepairRegistration_repairs_a_dll_entry_with_arguments() =>
        Assert.True(AutoStartRegistration.ShouldRepairRegistration(
            AutoStartRegistration.BuildCommandLine(CurrentDll) + " --minimized", CurrentExe));

    [Fact]
    public void ShouldRepairRegistration_leaves_an_unquoted_valid_entry_with_arguments_untouched()
    {
        var path = CreateTempExecutable();
        try
        {
            Assert.False(AutoStartRegistration.ShouldRepairRegistration(
                path + " --minimized", CurrentExe));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ShouldRepairRegistration_leaves_the_current_entry_alone() =>
        Assert.False(AutoStartRegistration.ShouldRepairRegistration(
            AutoStartRegistration.BuildCommandLine(CurrentExe), CurrentExe));

    [Fact]
    public void ShouldRepairRegistration_returns_false_for_missing_value() =>
        Assert.False(AutoStartRegistration.ShouldRepairRegistration(null, CurrentExe));

    [Theory]
    [InlineData(@"C:\Program Files\optiSCAN\optiSCAN.exe", true)]
    [InlineData(@"D:\Portable\OPTISCAN.EXE", true)]
    [InlineData(@"C:\Program Files\dotnet\dotnet.exe", false)]
    [InlineData(@"C:\Program Files\optiSCAN\optiSCAN.dll", false)]
    [InlineData(null, false)]
    public void Only_optiSCAN_exe_is_written_to_Run(string? processPath, bool written)
    {
        var command = AutoStartRegistration.CommandLineFor(processPath);
        Assert.Equal(written, command is not null);
        if (written)
            Assert.Equal($"\"{processPath}\"", command);
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\optiSCAN\\optiSCAN.exe\" --minimized", @"C:\Program Files\optiSCAN\optiSCAN.exe")]
    [InlineData(@"C:\Program Files\optiSCAN\optiSCAN.exe --minimized", @"C:\Program Files\optiSCAN\optiSCAN.exe")]
    [InlineData(@"C:\Tools\my.exe.backup\optiSCAN.exe", @"C:\Tools\my.exe.backup\optiSCAN.exe")]
    [InlineData("\"C:\\unterminated", @"C:\unterminated")]
    public void ExtractRegisteredPath_drops_arguments(string value, string expected) =>
        Assert.Equal(expected, AutoStartRegistration.ExtractRegisteredPath(value));

    [Fact]
    public void IsUpToDate_ignores_surrounding_spaces() =>
        Assert.True(AutoStartRegistration.IsUpToDate(
            "  " + AutoStartRegistration.BuildCommandLine(CurrentExe) + " ", CurrentExe));

    private static string CreateTempExecutable()
    {
        var path = Path.Combine(Path.GetTempPath(), $"optiSCAN_Test_{Guid.NewGuid():N}.exe");
        File.WriteAllText(path, string.Empty);
        return path;
    }
}
