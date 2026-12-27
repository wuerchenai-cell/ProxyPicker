using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Web.WebView2.Core;
using ProxyPicker.Core;
using ProxyPicker.Host.Bridge;
using ProxyPicker.Host.Services;

namespace ProxyPicker.Host;

public partial class MainWindow : Window
{
    private const string VirtualHostName = "app.proxypicker.local";

    private readonly V7Coordinator _coordinator;
    private readonly Func<Task> _gracefulShutdown;
    private readonly HostRpcBridge _bridge;
    private readonly TrayIconManager _tray;
    private MiniMonitorWindow? _miniWindow;
    private bool _allowCloseForExit;
    private int _statusSyncRunning;

    public MainWindow(V7Coordinator coordinator, Func<Task> gracefulShutdown)
    {
        InitializeComponent();
        _coordinator = coordinator;
        _gracefulShutdown = gracefulShutdown;

        _bridge = new HostRpcBridge(this, coordinator, ApplyNativeWindowTheme, ToggleMiniMonitor, () => _ = _gracefulShutdown());
        _tray = new TrayIconManager(
            coordinator,
            showWindow: ShowAndActivate,
            toggleMiniMonitor: ToggleMiniMonitor,
            exitApp: () => _ = _gracefulShutdown());

        _coordinator.StateChanged += TriggerStateSync;

        Loaded += OnWindowLoaded;
        SourceInitialized += (_, _) => ApplyNativeWindowTheme(_coordinator.GetPreferences().Theme);
        ApplyBrandWindowIcon();
        RestoreWindowBoundsSafely();
    }

    private void RestoreWindowBoundsSafely()
    {
        try
        {
            var raw = _coordinator.GetPreferences().LastWindowBounds;
            if (string.IsNullOrWhiteSpace(raw)) return;
            var parts = raw.Split(',');
            if (parts.Length == 4 &&
                double.TryParse(parts[0], out double l) &&
                double.TryParse(parts[1], out double t) &&
                double.TryParse(parts[2], out double w) &&
                double.TryParse(parts[3], out double h))
            {
                if (w >= 420 && h >= 420 &&
                    l >= SystemParameters.VirtualScreenLeft - 80 &&
                    l <= SystemParameters.VirtualScreenLeft + SystemParameters.VirtualScreenWidth - 120 &&
                    t >= SystemParameters.VirtualScreenTop - 40 &&
                    t <= SystemParameters.VirtualScreenTop + SystemParameters.VirtualScreenHeight - 100)
                {
                    WindowStartupLocation = WindowStartupLocation.Manual;
                    Left = l;
                    Top = t;
                    Width = w;
                    Height = h;
                }
            }
        }
        catch { }
    }

    private void SaveWindowBoundsQuietly()
    {
        try
        {
            if (WindowState != WindowState.Normal) return;
            var st = _coordinator.StateStore.Load();
            st.Preferences.LastWindowBounds = $"{Math.Round(Left)},{Math.Round(Top)},{Math.Round(Width)},{Math.Round(Height)}";
            _coordinator.StateStore.Save(st);
        }
        catch { }
    }

    private void ToggleMiniMonitor()
    {
        if (_miniWindow == null)
        {
            _miniWindow = new MiniMonitorWindow(ShowAndActivate);
        }
        if (_miniWindow.IsVisible)
            _miniWindow.Hide();
        else
            _miniWindow.Show();
    }

    private void TriggerStateSync()
    {
        if (Interlocked.Exchange(ref _statusSyncRunning, 1) != 0) return;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(40).ConfigureAwait(false);
                var snap = await _coordinator.GetStatusSnapshotAsync().ConfigureAwait(false);
                _bridge.PushEvent("status", snap);
                _ = Dispatcher.BeginInvoke(() =>
                {
                    _tray.UpdateState(snap);
                    if (_miniWindow?.IsVisible == true) _miniWindow.UpdateSnapshot(snap);
                });
            }
            catch { }
            finally { Interlocked.Exchange(ref _statusSyncRunning, 0); }
        });
    }

    private void ApplyBrandWindowIcon()
    {
        try
        {
            var path = TrayIconManager.ResolveIconPath("app.ico");
            if (!string.IsNullOrEmpty(path) && File.Exists(path))
                Icon = new System.Windows.Media.Imaging.BitmapImage(new Uri(path, UriKind.Absolute));
        }
        catch { }
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        try
        {
            var userDataFolder = Path.Combine(_coordinator.BaseStore.DataDir, "webview2");
            var env = await CoreWebView2Environment.CreateAsync(null, userDataFolder);
            await WebView.EnsureCoreWebView2Async(env);

            var core = WebView.CoreWebView2;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsZoomControlEnabled = false;
            core.Settings.AreDevToolsEnabled = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PROXYPICKER_DEVTOOLS"));

            _bridge.Attach(core);

            var devUrl = Environment.GetEnvironmentVariable("PROXYPICKER_DEV_URL");
            if (!string.IsNullOrWhiteSpace(devUrl))
            {
                core.Navigate(devUrl);
            }
            else
            {
                var wwwroot = ResolveWwwRoot();
                if (!Directory.Exists(wwwroot) || !File.Exists(Path.Combine(wwwroot, "index.html")))
                {
                    LoadingSubtitle.Text = $"未找到前端静态资源目录: {wwwroot}";
                    return;
                }
                var startTab = Environment.GetEnvironmentVariable("PROXYPICKER_START_TAB");
                var hashSuffix = string.IsNullOrWhiteSpace(startTab) ? "" : ("#" + startTab.Trim());
                core.SetVirtualHostNameToFolderMapping(VirtualHostName, wwwroot, CoreWebView2HostResourceAccessKind.Allow);
                core.Navigate($"https://{VirtualHostName}/index.html{hashSuffix}");
            }

            core.NavigationCompleted += (_, _) => { LoadingOverlay.Visibility = Visibility.Collapsed; };

            var snap = await _coordinator.GetStatusSnapshotAsync();
            _tray.UpdateState(snap);
            if (_coordinator.GetPreferences().ShowMiniMonitor)
            {
                _miniWindow = new MiniMonitorWindow(ShowAndActivate);
                _miniWindow.UpdateSnapshot(snap);
                _miniWindow.Show();
            }
        }
        catch (Exception ex)
        {
            LoadingSubtitle.Text = $"WebView2 初始化失败：{ex.Message}";
        }
    }

    private static string ResolveWwwRoot()
    {
        var direct = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        if (Directory.Exists(direct)) return direct;
        var cur = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 6 && cur != null; i++)
        {
            var cand = Path.Combine(cur.FullName, "src", "ProxyPicker.Host", "wwwroot");
            if (Directory.Exists(cand)) return cand;
            cur = cur.Parent;
        }
        return direct;
    }

    public void ShowAndActivate()
    {
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    public void MarkAndCloseForExit()
    {
        SaveWindowBoundsQuietly();
        _allowCloseForExit = true;
        try { _miniWindow?.Close(); } catch { }
        try { _tray.Dispose(); } catch { }
        Close();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowCloseForExit)
        {
            SaveWindowBoundsQuietly();
            if (_coordinator.GetPreferences().CloseToTray)
            {
                e.Cancel = true;
                Hide();
                return;
            }
            e.Cancel = true;
            _ = _gracefulShutdown();
            return;
        }
        base.OnClosing(e);
    }

    private void ApplyNativeWindowTheme(string theme)
    {
        bool isDark = string.Equals(theme, "dark", StringComparison.OrdinalIgnoreCase);
        Background = new SolidColorBrush(isDark
            ? System.Windows.Media.Color.FromRgb(14, 21, 33)
            : System.Windows.Media.Color.FromRgb(242, 245, 250));
        try
        {
            WebView.DefaultBackgroundColor = isDark
                ? System.Drawing.Color.FromArgb(255, 14, 21, 33)
                : System.Drawing.Color.FromArgb(255, 242, 245, 250);
            if (LoadingOverlay != null)
                LoadingOverlay.Background = Background;
        }
        catch { }
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero) return;
            int val = isDark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, 20, ref val, sizeof(int));
        }
        catch { }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
