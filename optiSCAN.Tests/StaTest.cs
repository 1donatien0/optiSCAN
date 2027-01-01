// SPDX-License-Identifier: GPL-3.0-or-later
using System.Windows;
using System.Windows.Threading;

namespace optiSCAN.Tests;

/// <summary>
/// Garde un thread STA et un dispatcher WPF actifs pour tout le processus de test.
/// ScanViewModel appelle Dispatcher.Invoke pendant l'initialisation : sans pompe,
/// cette attente ne se termine pas.
/// </summary>
internal static class StaTest
{
    private static readonly object Gate = new();
    private static Dispatcher? _dispatcher;

    public static Dispatcher Dispatcher
    {
        get
        {
            Ensure();
            return _dispatcher!;
        }
    }

    public static void Ensure()
    {
        lock (Gate)
        {
            if (_dispatcher is { HasShutdownStarted: false })
                return;

            if (Application.Current is { } existing)
            {
                if (existing.Dispatcher.HasShutdownStarted)
                    throw new InvalidOperationException("Le dispatcher WPF de test est déjà arrêté.");
                _dispatcher = existing.Dispatcher;
                return;
            }

            var ready = new TaskCompletionSource<Dispatcher>(TaskCreationOptions.RunContinuationsAsynchronously);
            var thread = new Thread(() =>
            {
                try
                {
                    _ = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                    ready.TrySetResult(System.Windows.Threading.Dispatcher.CurrentDispatcher);
                    System.Windows.Threading.Dispatcher.Run();
                }
                catch (Exception ex)
                {
                    ready.TrySetException(ex);
                }
            })
            {
                IsBackground = true,
                Name = "optiSCAN-test-sta",
            };
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            _dispatcher = ready.Task.GetAwaiter().GetResult();
        }
    }
}
