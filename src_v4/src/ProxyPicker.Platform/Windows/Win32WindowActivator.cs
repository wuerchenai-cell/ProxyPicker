using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Routing;

namespace ProxyPicker.Platform.Windows
{
    /// <summary>
    /// Win32 强置顶窗口唤醒器：
    /// 解决 Windows 10/11 前台焦点锁导致托盘点击无法将主窗口提到 Chrome / Clash / ChatGPT 前面的问题；
    /// 架构级严禁包含任何向代理客户端发关闭或强杀的代码。
    /// </summary>
    public sealed class Win32WindowActivator : IWindowActivator
    {
        const int SW_SHOW = 5;
        const int SW_RESTORE = 9;
        const uint ASFW_ANY = 0xFFFFFFFF;

        delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll")]
        static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("kernel32.dll")]
        static extern uint GetCurrentThreadId();

        [DllImport("user32.dll")]
        static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

        [DllImport("user32.dll")]
        static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        static extern bool BringWindowToTop(IntPtr hWnd);

        [DllImport("user32.dll")]
        static extern bool AllowSetForegroundWindow(uint dwProcessId);

        [DllImport("user32.dll")]
        static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        /// <summary>强制将指定句柄窗口恢复并提到当前前台所有窗口之前（托盘左键单击/双击核心保障）。</summary>
        public static void ForceBringToFront(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                AllowSetForegroundWindow(ASFW_ANY);
                if (IsIconic(hwnd)) ShowWindow(hwnd, SW_RESTORE);
                else ShowWindow(hwnd, SW_SHOW);

                IntPtr fg = GetForegroundWindow();
                uint fgPid;
                uint fgThread = fg != IntPtr.Zero ? GetWindowThreadProcessId(fg, out fgPid) : 0;
                uint myThread = GetCurrentThreadId();

                bool attached = false;
                try
                {
                    if (fgThread != 0 && fgThread != myThread)
                        attached = AttachThreadInput(myThread, fgThread, true);
                    BringWindowToTop(hwnd);
                    SetForegroundWindow(hwnd);
                }
                finally
                {
                    if (attached) AttachThreadInput(myThread, fgThread, false);
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine("[ProxyPicker.Window] ForceBringToFront failed: " + ex.Message);
            }
        }

        public bool ActivateRunningProcessWindow(string exeName, string exePath = "")
        {
            string stem = Path.GetFileNameWithoutExtension(ProcessTreeRouter.NormalizeExe(exeName));
            if (string.IsNullOrEmpty(stem)) return false;

            try
            {
                var procs = Process.GetProcessesByName(stem);
                foreach (var p in procs)
                {
                    try
                    {
                        IntPtr target = p.MainWindowHandle;
                        if (target == IntPtr.Zero)
                            target = FindVisibleWindowForPid((uint)p.Id);
                        if (target != IntPtr.Zero)
                        {
                            ForceBringToFront(target);
                            return true;
                        }
                    }
                    catch (InvalidOperationException) { /* 目标进程在枚举瞬间已退出 */ }
                    catch (System.ComponentModel.Win32Exception ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Window] Activate process access error: " + ex.Message); }
                    finally { p.Dispose(); }
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine("[ProxyPicker.Window] Enumerate process error: " + ex.Message);
            }

            // 若在托盘隐藏无可见窗口，则再次拉起该程序由单实例逻辑唤醒自身界面（如 Clash Verge）
            if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
                return LaunchProcess(exePath);

            return false;
        }

        public bool LaunchProcess(string exePath, string args = "", string workingDir = "")
        {
            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) return false;
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = args ?? "",
                    WorkingDirectory = !string.IsNullOrWhiteSpace(workingDir) ? workingDir : (Path.GetDirectoryName(exePath) ?? ""),
                    UseShellExecute = true
                };
                Process.Start(psi);
                return true;
            }
            catch
            {
                return false;
            }
        }

        static IntPtr FindVisibleWindowForPid(uint pid)
        {
            IntPtr found = IntPtr.Zero;
            EnumWindows((hWnd, _) =>
            {
                uint wPid;
                GetWindowThreadProcessId(hWnd, out wPid);
                if (wPid == pid && IsWindowVisible(hWnd))
                {
                    found = hWnd;
                    return false;
                }
                return true;
            }, IntPtr.Zero);
            return found;
        }
    }
}
