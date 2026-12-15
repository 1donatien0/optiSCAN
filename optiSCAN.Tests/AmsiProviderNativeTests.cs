// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace optiSCAN.Tests;

/// <summary>
/// Fournisseur AMSI natif, chargé comme le ferait Windows : fabrique COM, nom affiché, analyse
/// d'un flux. Sans hôte de protection joignable, le contenu doit passer vite (fail-open).
/// S'exécute quand la DLL a été compilée (scripts/build-amsi.ps1).
/// </summary>
public sealed class AmsiProviderNativeTests
{
    private static readonly Guid Clsid = new("A8F4E2B1-9C3D-4E5F-8A7B-1C2D3E4F5A6B");
    private const int AmsiResultNotDetected = 1;
    private const int AttributeAppName = 0;
    private const int AttributeContentSize = 2;

    [ComImport, Guid("00000001-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IClassFactory
    {
        [PreserveSig] int CreateInstance(IntPtr outer, ref Guid iid, out IntPtr instance);
        [PreserveSig] int LockServer([MarshalAs(UnmanagedType.Bool)] bool fLock);
    }

    [ComImport, ComVisible(true), Guid("3e47f2e5-81d4-4d3b-897f-545096770373"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IAmsiStream
    {
        [PreserveSig] int GetAttribute(int attribute, uint dataSize, IntPtr data, out uint retData);
        [PreserveSig] int Read(ulong position, uint size, IntPtr buffer, out uint readSize);
    }

    [ComImport, Guid("b2cabfe3-fe04-42b1-a5df-08d483d4d125"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAntimalwareProvider
    {
        [PreserveSig] int Scan(IAmsiStream stream, out int result);
        [PreserveSig] void CloseSession(ulong session);
        [PreserveSig] int DisplayName(out IntPtr displayName);
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int DllGetClassObjectFn(ref Guid clsid, ref Guid iid, out IntPtr factory);

    [ComVisible(true)]
    public sealed class BufferStream : IAmsiStream
    {
        private readonly byte[] _content;
        private readonly string _appName;

        public BufferStream(byte[] content, string appName)
        {
            _content = content;
            _appName = appName;
        }

        public int GetAttribute(int attribute, uint dataSize, IntPtr data, out uint retData)
        {
            byte[] value;
            if (attribute == AttributeContentSize)
                value = BitConverter.GetBytes((ulong)_content.Length);
            else if (attribute == AttributeAppName)
                value = Encoding.Unicode.GetBytes(_appName + "\0");
            else
            {
                retData = 0;
                return unchecked((int)0x80070057); // E_INVALIDARG
            }

            retData = (uint)value.Length;
            if (dataSize < value.Length)
                return unchecked((int)0x8007007A); // E_NOT_SUFFICIENT_BUFFER
            Marshal.Copy(value, 0, data, value.Length);
            return 0;
        }

        public int Read(ulong position, uint size, IntPtr buffer, out uint readSize)
        {
            var available = Math.Max(0, _content.Length - (int)position);
            var count = (int)Math.Min(size, (uint)available);
            Marshal.Copy(_content, (int)position, buffer, count);
            readSize = (uint)count;
            return 0;
        }
    }

    private static string? FindDll()
    {
        var dir = AppContext.BaseDirectory;
        for (var i = 0; i < 10 && dir != null; i++, dir = Directory.GetParent(dir)?.FullName)
        {
            var candidate = Path.Combine(dir, "native", "optiSCAN.AmsiProvider", "x64", "Release", "optiSCAN.AmsiProvider.dll");
            if (File.Exists(candidate))
                return candidate;
        }
        return null;
    }

    [Fact]
    public void Provider_loads_answers_and_fails_open_without_the_service()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
            return;
        var dll = FindDll();
        if (dll == null)
            return; // DLL non compilée sur ce poste (Visual Studio C++ absent) : la CI l'exige.

        var module = NativeLibrary.Load(dll);
        var getClassObject = Marshal.GetDelegateForFunctionPointer<DllGetClassObjectFn>(
            NativeLibrary.GetExport(module, "DllGetClassObject"));

        var clsid = Clsid;
        var iidFactory = typeof(IClassFactory).GUID;
        Assert.Equal(0, getClassObject(ref clsid, ref iidFactory, out var factoryPtr));
        var factory = (IClassFactory)Marshal.GetObjectForIUnknown(factoryPtr);
        Marshal.Release(factoryPtr);

        var iidProvider = typeof(IAntimalwareProvider).GUID;
        Assert.Equal(0, factory.CreateInstance(IntPtr.Zero, ref iidProvider, out var providerPtr));
        var provider = (IAntimalwareProvider)Marshal.GetObjectForIUnknown(providerPtr);
        Marshal.Release(providerPtr);

        Assert.Equal(0, provider.DisplayName(out var namePtr));
        var name = Marshal.PtrToStringUni(namePtr);
        Marshal.FreeCoTaskMem(namePtr);
        Assert.Equal("optiSCAN", name);

        // Le tube de protection n'appartient pas à ce processus de test : soit il n'existe pas,
        // soit c'est le vrai service. Dans les deux cas, un script anodin est « non détecté ».
        var watch = Stopwatch.StartNew();
        Assert.Equal(0, provider.Scan(new BufferStream(Encoding.UTF8.GetBytes("Write-Output 'bonjour'"), "PowerShell_C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe_10.0"), out var result));
        watch.Stop();
        Assert.Equal(AmsiResultNotDetected, result);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), "AMSI ne doit pas bloquer : " + watch.Elapsed);

        // Flux vide : rien à analyser, réponse immédiate.
        Assert.Equal(0, provider.Scan(new BufferStream(Array.Empty<byte>(), "test"), out var empty));
        Assert.Equal(AmsiResultNotDetected, empty);
        provider.CloseSession(1);

        // Service arrêté : un tube présent mais occupé reste « non détecté », et vite.
        // Le cas « service en cours + ERROR_PIPE_BUSY » bloque ; il est décidé par l'export,
        // le gestionnaire de services ne se laisse pas simuler.
        var busy = HoldBusyProtectionPipe();
        try
        {
            var again = Stopwatch.StartNew();
            Assert.Equal(0, provider.Scan(new BufferStream(Encoding.UTF8.GetBytes("Write-Output 'bonjour'"), "PowerShell"), out var held));
            again.Stop();
            Assert.Equal(AmsiResultNotDetected, held);
            Assert.True(again.Elapsed < TimeSpan.FromSeconds(2), "service arrêté : pas de réessai de 3 s (" + again.Elapsed + ")");
        }
        finally
        {
            busy?.Dispose();
        }

        var classify = RequireExport<ClassifyPipeBusyFn>(module, "OptiscanClassifyPipeBusy");

        const uint ErrorFileNotFound = 2;
        const uint ErrorSemTimeout = 121;
        const uint ErrorPipeBusy = 231;
        Assert.Equal(1, classify(1, ErrorPipeBusy));
        Assert.Equal(1, classify(1, ErrorSemTimeout));
        Assert.Equal(0, classify(0, ErrorPipeBusy));
        Assert.Equal(0, classify(0, ErrorSemTimeout));
        Assert.Equal(0, classify(1, ErrorFileNotFound));
        Assert.Equal(0, classify(0, ErrorFileNotFound));
    }

    [Fact]
    public void Running_service_and_untrusted_server_blocks_at_the_deadline()
    {
        var module = LoadProviderOrSkip();
        if (module == IntPtr.Zero)
            return;
        var untrusted = RequireExport<ClassifyUntrustedFn>(module, "OptiscanClassifyUntrustedServer");
        Assert.Equal(1, untrusted(1));
        Assert.Equal(0, untrusted(0));
    }

    [Fact]
    public void Running_service_and_missing_pipe_does_not_spin_then_fails_open()
    {
        var module = LoadProviderOrSkip();
        if (module == IntPtr.Zero)
            return;
        var delay = RequireExport<RetryDelayFn>(module, "OptiscanPipeRetryDelayMs");
        var classify = RequireExport<ClassifyPipeBusyFn>(module, "OptiscanClassifyPipeBusy");
        const uint ErrorFileNotFound = 2;
        const uint ErrorPathNotFound = 3;
        var pause = delay(ErrorFileNotFound);
        Assert.True(pause > 0, "un tube absent doit attendre avant de réessayer");
        var calls = 0;
        for (var elapsed = 0; elapsed < 3000; elapsed += pause)
            calls++;
        Assert.True(calls < 100, calls + " essais en 3 s");
        Assert.Equal(pause, delay(ErrorPathNotFound));
        Assert.Equal(0, classify(1, ErrorFileNotFound));
        Assert.Equal(0, classify(1, ErrorPathNotFound));
    }

    private static IntPtr LoadProviderOrSkip()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
            return IntPtr.Zero;
        var dll = FindDll();
        if (dll == null)
            return IntPtr.Zero;
        return NativeLibrary.Load(dll);
    }

    private static T RequireExport<T>(IntPtr module, string name) where T : Delegate
    {
        Assert.True(
            NativeLibrary.TryGetExport(module, name, out var address),
            "DLL ancienne : l'export " + name + " est absent. Recompilez optiSCAN.AmsiProvider.dll.");
        return Marshal.GetDelegateForFunctionPointer<T>(address);
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ClassifyPipeBusyFn(int serviceRunning, uint error);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ClassifyUntrustedFn(int serviceRunning);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int RetryDelayFn(uint error);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint RemainingMsFn(ulong nowTick, ulong deadlineTick);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ScanBudgetFn();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ScanBufferForTestFn([MarshalAs(UnmanagedType.LPWStr)] string pipeName,
        [MarshalAs(UnmanagedType.LPStr)] string jsonRequest,
        ulong deadlineTick, int serviceRunning, uint servicePid);

    private const int PipeFateOk = 0;
    private const int PipeFateFailOpen = 1;
    private const int PipeFateBlock = 2;

    [Fact]
    public void Scan_budget_and_remaining_time_are_exposed()
    {
        var module = LoadProviderOrSkip();
        if (module == IntPtr.Zero)
            return;
        var budget = RequireExport<ScanBudgetFn>(module, "OptiscanScanBudgetMs")();
        var remaining = RequireExport<RemainingMsFn>(module, "OptiscanRemainingMs");
        Assert.Equal(3000, budget);
        Assert.Equal(0u, remaining(100, 100));
        Assert.Equal(0u, remaining(101, 100));
        Assert.Equal(250u, remaining(100, 350));
    }

    [Fact]
    public void Busy_pipe_blocks_only_until_the_call_deadline()
    {
        var module = LoadProviderOrSkip();
        if (module == IntPtr.Zero)
            return;
        var scan = RequireExport<ScanBufferForTestFn>(module, "OptiscanScanBufferViaPipeForTest");
        var pipeName = "optiSCAN_Busy_" + Guid.NewGuid().ToString("N");
        using var busy = HoldNamedPipe(pipeName);
        if (busy == null)
            return;

        var watch = Stopwatch.StartNew();
        var fate = scan(PipePath(pipeName), "{}", (ulong)Environment.TickCount64 + 250, 1, 0);
        watch.Stop();

        Assert.Equal(PipeFateBlock, fate);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), "budget global dépassé : " + watch.Elapsed);
    }

    [Fact]
    public void Missing_pipe_fails_open_at_deadline_when_service_runs()
    {
        var module = LoadProviderOrSkip();
        if (module == IntPtr.Zero)
            return;
        var scan = RequireExport<ScanBufferForTestFn>(module, "OptiscanScanBufferViaPipeForTest");
        var pipeName = "optiSCAN_Missing_" + Guid.NewGuid().ToString("N");

        var watch = Stopwatch.StartNew();
        var fate = scan(PipePath(pipeName), "{}", (ulong)Environment.TickCount64 + 200, 1, 0);
        watch.Stop();

        Assert.Equal(PipeFateFailOpen, fate);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), "tube absent : ne doit pas boucler longtemps (" + watch.Elapsed + ")");
    }

    [Fact]
    public void Slow_untrusted_server_blocks_at_the_call_deadline()
    {
        var module = LoadProviderOrSkip();
        if (module == IntPtr.Zero)
            return;
        var scan = RequireExport<ScanBufferForTestFn>(module, "OptiscanScanBufferViaPipeForTest");
        var pipeName = "optiSCAN_Slow_" + Guid.NewGuid().ToString("N");
        using var server = new SlowPipeServer(pipeName);

        var watch = Stopwatch.StartNew();
        var fate = scan(PipePath(pipeName), "{}", (ulong)Environment.TickCount64 + 250, 1, 0);
        watch.Stop();

        Assert.Equal(PipeFateBlock, fate);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2), "serveur lent/non fiable : budget global dépassé (" + watch.Elapsed + ")");
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref server.Accepted) >= 1, TimeSpan.FromSeconds(2)),
            "le serveur factice devait recevoir une connexion");
    }

    [Fact]
    public void One_deadline_bounds_many_chunks_when_service_runs()
    {
        var module = LoadProviderOrSkip();
        if (module == IntPtr.Zero)
            return;
        var scan = RequireExport<ScanBufferForTestFn>(module, "OptiscanScanBufferViaPipeForTest");
        var pipeName = "optiSCAN_Missing_" + Guid.NewGuid().ToString("N");
        // Service "en cours" mais tube absent : chaque bloc devrait échouer vite, et le budget
        // global (déjà expiré) doit faire passer le reste sans redémarrer 3 s par bloc.
        var deadline = (ulong)Environment.TickCount64 - 1; // déjà expiré
        var watch = Stopwatch.StartNew();
        int last = PipeFateFailOpen;
        for (var i = 0; i < 23; i++)
            last = scan(PipePath(pipeName), "{}", deadline, 1, 0);
        watch.Stop();

        Assert.Equal(PipeFateFailOpen, last);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2),
            "23 blocs ne doivent pas relancer le budget chacun (" + watch.Elapsed + ")");
    }

    [Fact]
    public void One_deadline_bounds_many_busy_chunks_when_service_runs()
    {
        var module = LoadProviderOrSkip();
        if (module == IntPtr.Zero)
            return;
        var scan = RequireExport<ScanBufferForTestFn>(module, "OptiscanScanBufferViaPipeForTest");
        var pipeName = "optiSCAN_BusyMany_" + Guid.NewGuid().ToString("N");
        using var busy = HoldNamedPipe(pipeName);
        if (busy == null)
            return;

        var deadline = (ulong)Environment.TickCount64 + 250;
        var watch = Stopwatch.StartNew();
        // Le fournisseur s'arrête au premier Block : seuls le premier verdict et la durée totale comptent.
        var first = scan(PipePath(pipeName), "{}", deadline, 1, 0);
        for (var i = 1; i < 10; i++)
            scan(PipePath(pipeName), "{}", deadline, 1, 0);
        watch.Stop();

        Assert.Equal(PipeFateBlock, first);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(2),
            "10 blocs occupés ne doivent pas attendre 3 s chacun (" + watch.Elapsed + ")");
    }

    // WaitNamedPipeW et CreateFileW exigent le chemin complet du tube.
    private static string PipePath(string pipeName) => @"\\.\pipe\" + pipeName;

    /// <summary>Une instance de tube, déjà prise : WaitNamedPipe voit un tube occupé.</summary>
    private static IDisposable? HoldBusyProtectionPipe() => HoldNamedPipe("optiSCAN_Protection");

    private static IDisposable? HoldNamedPipe(string pipeName)
    {
        try
        {
            var server = new System.IO.Pipes.NamedPipeServerStream(
                pipeName,
                System.IO.Pipes.PipeDirection.InOut,
                1,
                System.IO.Pipes.PipeTransmissionMode.Byte,
                System.IO.Pipes.PipeOptions.Asynchronous);
            var client = new System.IO.Pipes.NamedPipeClientStream(".", pipeName, System.IO.Pipes.PipeDirection.InOut);
            var accept = server.WaitForConnectionAsync();
            client.Connect(2000);
            accept.GetAwaiter().GetResult();
            return new BusyPipe(server, client);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private sealed class BusyPipe(System.IO.Pipes.NamedPipeServerStream server, System.IO.Pipes.NamedPipeClientStream client) : IDisposable
    {
        public void Dispose()
        {
            client.Dispose();
            server.Dispose();
        }
    }

    /// <summary>Serveur de tube qui accepte mais ne répond jamais (simule un serveur lent/non fiable).</summary>
    private sealed class SlowPipeServer : IDisposable
    {
        private readonly System.IO.Pipes.NamedPipeServerStream _server;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        public int Accepted;

        public SlowPipeServer(string pipeName)
        {
            _server = new System.IO.Pipes.NamedPipeServerStream(
                pipeName,
                System.IO.Pipes.PipeDirection.InOut,
                1,
                System.IO.Pipes.PipeTransmissionMode.Byte,
                System.IO.Pipes.PipeOptions.Asynchronous);
            // Appel direct : l'attente de connexion est posée avant que le client natif se connecte.
            _loop = AcceptLoop();
        }

        private async Task AcceptLoop()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    await _server.WaitForConnectionAsync(_cts.Token);
                    Interlocked.Increment(ref Accepted);
                    // Ne lit ni n'écrit : simule un serveur qui ne répond pas.
                    await Task.Delay(5000, _cts.Token);
                    if (_server.IsConnected)
                        _server.Disconnect();
                }
            }
            catch (Exception)
            {
                // arrêt normal
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _server.Dispose(); } catch { }
            try { _loop.Wait(1000); } catch { }
            _cts.Dispose();
        }
    }
}
