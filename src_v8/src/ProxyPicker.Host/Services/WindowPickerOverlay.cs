using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace ProxyPicker.Host.Services;

/// <summary>
/// 屏幕窗口准星拾取器：点击后隐藏主窗，在屏幕顶部浮现操作提示条，
/// 用户点击桌面上任意正在运行的软件窗口即可瞬间锁定该进程 PID（按 Esc 或右键取消）。
/// </summary>
public static class WindowPickerOverlay
{
    public static Task<int?> PickWindowProcessIdAsync(Window owner)
    {
        var tcs = new TaskCompletionSource<int?>();

        owner.Dispatcher.Invoke(() =>
        {
            var prevState = owner.WindowState;
            owner.Hide();

            var overlay = new Window
            {
                WindowStyle = WindowStyle.None,
                AllowsTransparency = true,
                Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(14, 15, 23, 42)),
                Topmost = true,
                ShowInTaskbar = false,
                Left = SystemParameters.VirtualScreenLeft,
                Top = SystemParameters.VirtualScreenTop,
                Width = SystemParameters.VirtualScreenWidth,
                Height = SystemParameters.VirtualScreenHeight,
                Cursor = System.Windows.Input.Cursors.Cross
            };

            var banner = new Border
            {
                Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(235, 15, 23, 42)),
                BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(45, 212, 191)),
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(20, 10, 20, 10),
                HorizontalAlignment = System.Windows.HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 36, 0, 0),
                Child = new TextBlock
                {
                    Text = "🎯 准星拾取模式：请左键点击要设置分流的软件窗口（右键或按 Esc 取消）",
                    Foreground = System.Windows.Media.Brushes.White,
                    FontSize = 14,
                    FontWeight = FontWeights.SemiBold
                }
            };
            overlay.Content = banner;

            void Finish(int? pid)
            {
                try { overlay.Close(); } catch { }
                try
                {
                    owner.Show();
                    owner.WindowState = prevState == WindowState.Minimized ? WindowState.Normal : prevState;
                    owner.Activate();
                }
                catch { }
                tcs.TrySetResult(pid);
            }

            overlay.KeyDown += (_, e) =>
            {
                if (e.Key == Key.Escape) Finish(null);
            };

            overlay.MouseRightButtonDown += (_, _) => Finish(null);

            overlay.MouseLeftButtonDown += (_, _) =>
            {
                GetCursorPos(out var pt);
                overlay.Hide();
                // 短暂让出命中测试，精准定位屏幕下方的目标窗口
                IntPtr hWnd = WindowFromPoint(pt);
                if (hWnd != IntPtr.Zero)
                {
                    IntPtr root = GetAncestor(hWnd, 2); // GA_ROOT
                    if (root != IntPtr.Zero) hWnd = root;
                    GetWindowThreadProcessId(hWnd, out uint pid);
                    if (pid > 4 && pid != (uint)Environment.ProcessId)
                    {
                        Finish((int)pid);
                        return;
                    }
                }
                Finish(null);
            };

            overlay.Show();
            overlay.Activate();
        });

        return tcs.Task;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT { public int X; public int Y; }

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out POINT lpPoint);

    [DllImport("user32.dll")]
    private static extern IntPtr WindowFromPoint(POINT point);

    [DllImport("user32.dll")]
    private static extern IntPtr GetAncestor(IntPtr hwnd, uint gaFlags);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
}
