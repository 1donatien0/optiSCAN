// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text;
using optiSCAN.Services;

namespace optiSCAN.Tests;

/// <summary>
/// Relais et compagnon de clamd (normalement lancés dans un AppContainer) exécutés dans le
/// processus de test, avec de vrais tubes nommés et de vraies sockets locales : seul le
/// conteneur est absent. Le « verrou d'hôte » est un fichier <c>.lock</c> ouvert en exclusif.
/// </summary>
public sealed class ClamdRelayDialerTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "optiscan_relay_" + Guid.NewGuid().ToString("N"));
    private readonly string _control;
    private FileStream? _hostLock;

    public ClamdRelayDialerTests()
    {
        Directory.CreateDirectory(_root);
        _control = Path.Combine(_root, "relay-handles.txt");
    }

    public void Dispose()
    {
        _hostLock?.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch { /* nettoyage best-effort */ }
    }

    private void HoldHostLock() =>
        _hostLock = new FileStream(_control + ".lock", FileMode.Create, FileAccess.Write, FileShare.None);

    private void ReleaseHostLock()
    {
        _hostLock?.Dispose();
        _hostLock = null;
    }

    /// <summary>
    /// Tube connecté : le test garde le côté serveur et remet la valeur du handle client au
    /// relais, qui en devient propriétaire (le handle n'est donc plus fermé de notre côté).
    /// </summary>
    private static (NamedPipeServerStream Server, long ClientHandle) ConnectedPipe()
    {
        var name = "optiSCAN_TestRelay_" + Guid.NewGuid().ToString("N");
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.None);
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.None);
        client.Connect(2000);
        server.WaitForConnection();
        var handle = client.SafePipeHandle.DangerousGetHandle().ToInt64();
        client.SafePipeHandle.SetHandleAsInvalid();
        return (server, handle);
    }

    [Fact]
    public void Host_is_holding_only_while_the_lock_file_is_open_exclusively()
    {
        Assert.False(ClamdRelay.HostHolding(_control));
        Assert.False(ClamdRelay.HostHolding(Path.Combine(_root, "missing-folder", "relay.txt")));

        HoldHostLock();
        Assert.True(ClamdRelay.HostHolding(_control));

        ReleaseHostLock();
        Assert.False(ClamdRelay.HostHolding(_control));
    }

    [Fact]
    public void Relay_without_a_live_host_returns_immediately()
    {
        ClamdRelay.Run(_control);
    }

    [Fact]
    public async Task Relay_ignores_malformed_lines_and_stops_when_the_host_leaves()
    {
        File.WriteAllText(_control, "garbage\n0 abc\n-5 AAAA\n12 not-a-protocol\n");
        HoldHostLock();

        var relay = Task.Run(() => ClamdRelay.Run(_control));
        await Task.Delay(300);
        Assert.False(relay.IsCompleted);

        ReleaseHostLock();
        await relay.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Relay_forwards_a_command_to_the_local_socket_and_returns_the_answer()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var accepted = listener.AcceptTcpClientAsync();
        using var source = new TcpClient();
        await source.ConnectAsync(IPAddress.Loopback, port);
        using var clamd = await accepted;

        var protocol = ClamdSocketHandoff.Describe(source.Client.Handle, Environment.ProcessId);
        Assert.NotNull(protocol);
        var (pipe, handle) = ConnectedPipe();
        await using var user = pipe;

        File.WriteAllText(_control, handle.ToString(CultureInfo.InvariantCulture) + " " + Convert.ToBase64String(protocol!) + "\n");
        HoldHostLock();
        var relay = Task.Run(() => ClamdRelay.Run(_control));

        // « clamd » : répond PONG à PING.
        var clamdSide = Task.Run(async () =>
        {
            var stream = clamd.GetStream();
            var buffer = new byte[64];
            var read = await stream.ReadAsync(buffer);
            Assert.Equal("PING", Encoding.ASCII.GetString(buffer, 0, read).Trim());
            await stream.WriteAsync(Encoding.ASCII.GetBytes("PONG\n"));
        });

        await user.WriteAsync(Encoding.ASCII.GetBytes("PING\n"));
        await user.FlushAsync();
        var answer = new byte[64];
        var got = await user.ReadAsync(answer).AsTask().WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal("PONG", Encoding.ASCII.GetString(answer, 0, got).Trim());
        await clamdSide.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(File.Exists(_control + ".ready"));

        user.Dispose();
        ReleaseHostLock();
        await relay.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void Dialer_without_a_live_host_does_nothing()
    {
        ClamdDialer.Run(1, Path.Combine(_root, "dial.txt"), _control);
    }

    [Fact]
    public async Task Dialer_stops_when_the_dial_file_never_holds_a_usable_handle()
    {
        var dial = Path.Combine(_root, "dial.txt");
        File.WriteAllText(dial, "pas un handle");
        HoldHostLock();

        var dialer = Task.Run(() => ClamdDialer.Run(1, dial, _control));
        await Task.Delay(300);
        Assert.False(dialer.IsCompleted);

        ReleaseHostLock();
        await dialer.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Dialer_hands_a_connected_local_socket_to_the_requesting_process()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var (pipe, handle) = ConnectedPipe();
        await using var host = pipe;

        var dial = Path.Combine(_root, "dial.txt");
        File.WriteAllText(dial, handle.ToString(CultureInfo.InvariantCulture));
        HoldHostLock();
        var dialer = Task.Run(() => ClamdDialer.Run(port, dial, _control));

        var request = Encoding.ASCII.GetBytes("c 0 " + Environment.ProcessId.ToString(CultureInfo.InvariantCulture) + "\n");
        await host.WriteAsync(request);
        await host.FlushAsync();
        var buffer = new byte[8192];
        var read = await host.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        var payload = Encoding.ASCII.GetString(buffer, 0, read).Trim();

        Assert.True(ClamdSocketHandoff.TryDecode(payload, out _), "le compagnon doit décrire une socket adoptable");
        using (await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(5))) { }

        // Une demande mal formée reçoit « 0 » : aucune socket.
        await host.WriteAsync(Encoding.ASCII.GetBytes(".\n"));
        await host.FlushAsync();
        // L'accusé et la demande suivante ne doivent pas arriver dans la même lecture.
        await Task.Delay(300);
        await host.WriteAsync(Encoding.ASCII.GetBytes("n'importe quoi\n"));
        await host.FlushAsync();
        read = await host.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal("0", Encoding.ASCII.GetString(buffer, 0, read).Trim());

        host.Dispose();
        ReleaseHostLock();
        await dialer.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void Multi_response_commands_are_recognised_by_their_prefix()
    {
        Assert.True(ClamdBroker.IsMultiResponse("nCONTSCAN C:\\x"u8));
        Assert.True(ClamdBroker.IsMultiResponse("zCONTSCAN C:\\x"u8));
        Assert.False(ClamdBroker.IsMultiResponse("PING"u8));
        Assert.False(ClamdBroker.IsMultiResponse(ReadOnlySpan<byte>.Empty));
    }
}
