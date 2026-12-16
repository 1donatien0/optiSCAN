// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;
using optiSCAN.Platform;

namespace optiSCAN.Tests;

public sealed class PipeServerTrustTests
{
    [Fact]
    public async Task IsTrusted_accepts_pipe_served_by_this_process()
    {
        var name = "optiscan.trust." + Guid.NewGuid().ToString("N");
        await using var server = new NamedPipeServerStream(
            name,
            PipeDirection.InOut,
            1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);

        var accept = server.WaitForConnectionAsync();
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(5_000);
        await accept;

        Assert.True(PipeServerTrust.IsTrusted(client.SafePipeHandle));
    }

    [Fact]
    public void IsProtectionServiceProcess_rejects_unknown_pid()
    {
        Assert.False(PipeServerTrust.IsProtectionServiceProcess(uint.MaxValue));
        Assert.False(PipeServerTrust.IsProtectionServiceProcess(0));
    }

    [Fact]
    public void IsTrusted_rejects_invalid_pipe_handle()
    {
        using var handle = new SafePipeHandle(IntPtr.Zero, ownsHandle: false);
        Assert.False(PipeServerTrust.IsTrusted(handle));
    }
}
