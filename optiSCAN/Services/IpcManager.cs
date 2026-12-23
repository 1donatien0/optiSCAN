// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Windows;
using System.Windows.Interop;
using optiSCAN.Models;
using optiSCAN.Native;

namespace optiSCAN.Services
{
    /// <summary>
    /// Communication inter-instance : message Windows pour qu’une seconde instance
    /// en cours de fermeture demande à la première de réafficher sa fenêtre principale.
    /// </summary>
    public static class IpcManager
    {
        public const int HWND_BROADCAST = 0xffff;

        private const uint MsgfltAllow = 1;

        private static readonly Lazy<int> WmShowMeLazy = new(() =>
            UiNativeMethods.RegisterWindowMessage(
                $"WM_SHOWME_OPTISCAN_{Process.GetCurrentProcess().SessionId}"));

        private static readonly Lazy<int> WmShellScanLazy = new(() =>
            UiNativeMethods.RegisterWindowMessage(
                $"WM_SHELLSCAN_OPTISCAN_{Process.GetCurrentProcess().SessionId}"));

        private static readonly Lazy<int> WmScheduledScanLazy = new(() =>
            UiNativeMethods.RegisterWindowMessage(
                $"WM_SCHEDULEDSCAN_OPTISCAN_{Process.GetCurrentProcess().SessionId}"));

        public static int WM_SHOWME => WmShowMeLazy.Value;

        public static int WM_SHELL_SCAN => WmShellScanLazy.Value;

        public static int WM_SCHEDULEDSCAN => WmScheduledScanLazy.Value;

        /// <summary>
        /// Envoie le message « remonte la fenêtre » aux fenêtres top-level de la session courante.
        /// </summary>
        public static void NotifyShowExistingInstance()
        {
            UiNativeMethods.PostMessage((IntPtr)HWND_BROADCAST, WM_SHOWME, IntPtr.Zero, IntPtr.Zero);
        }

        /// <summary>Demande à l'instance principale de lancer un scan menu contextuel.</summary>
        public static void NotifyShellScanRequest()
        {
            UiNativeMethods.PostMessage((IntPtr)HWND_BROADCAST, WM_SHELL_SCAN, IntPtr.Zero, IntPtr.Zero);
        }

        /// <summary>
        /// Demande à l'instance principale d'exécuter le scan planifié (instance secondaire).
        /// Le mode demandé (analyse complète ou rapide) voyage dans <c>wParam</c>.
        /// </summary>
        public static void NotifyScheduledScanRequest(ScanType scanType)
        {
            UiNativeMethods.PostMessage(
                (IntPtr)HWND_BROADCAST, WM_SCHEDULEDSCAN, (IntPtr)(int)scanType, IntPtr.Zero);
        }

        /// <summary>
        /// Branche un hook WndProc sur la fenêtre passée pour détecter le
        /// message WM_SHOWME et exécuter <paramref name="onShow"/>.
        /// </summary>
        public static void HookShowMessage(Window window, Action onShow) =>
            HookMessage(window, WM_SHOWME, onShow);

        /// <summary>Écoute les demandes de scan depuis une seconde instance (Explorateur).</summary>
        public static void HookShellScanRequest(Window window, Action onShellScan) =>
            HookMessage(window, WM_SHELL_SCAN, onShellScan);

        /// <summary>Écoute les demandes de scan planifié (instance secondaire, « Exécuter maintenant »).</summary>
        public static void HookScheduledScanRequest(Window window, Action<long> onScheduledScan) =>
            HookMessage(window, WM_SCHEDULEDSCAN, onScheduledScan);

        private static void HookMessage(Window window, int messageId, Action handler) =>
            HookMessage(window, messageId, _ => handler());

        private static void HookMessage(Window window, int messageId, Action<long> handler)
        {
            window.SourceInitialized += (_, _) =>
            {
                if (PresentationSource.FromVisual(window) is HwndSource src)
                {
                    // Fenêtre élevée : Windows bloque par défaut les messages d'un processus moins
                    // élevé (seconde instance lancée normalement, menu contextuel). Ce message-là
                    // seul est autorisé, sans quoi la fenêtre ne se rouvrait pas.
                    try { UiNativeMethods.ChangeWindowMessageFilterEx(src.Handle, messageId, MsgfltAllow, IntPtr.Zero); }
                    catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Debug("IpcManager", "Filtre de message : " + ex.Message); }

                    src.AddHook((IntPtr h, int m, IntPtr w, IntPtr l, ref bool handled) =>
                    {
                        if (m == messageId)
                        {
                            try { handler(w.ToInt64()); } catch (Exception ex) when (!ex.IsFatal()) { AppLogger.Warn("IpcManager", "HookMessage", ex); }
                            handled = true;
                        }
                        return IntPtr.Zero;
                    });
                }
            };
        }

    }
}
