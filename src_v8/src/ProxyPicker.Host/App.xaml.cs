using System.IO;
using System.Threading;
using System.Windows;
using ProxyPicker.Core;
using ProxyPicker.Host.Services;

namespace ProxyPicker.Host;

/// <summary>
/// ProxyPicker 7.0 宿主入口：
/// - 支持 --cli-audit [输出路径] 只读脱敏命令行诊断（无需启动 GUI，满足 T67-D04）；
/// - 严格单实例互斥锁所有权与有序交接；
/// - 所有退出路径统一走幂等异步 ShutdownGracefullyAsync，彻底释放托盘/小窗/系统代理租约/内核。
/// </summary>
public partial class App : System.Windows.Application
{
    private const string SingleInstanceMutexName = "Local\\ProxyPickerNext_SingleInstance_v8";
    private const string ShowWindowEventName = "Local\\ProxyPickerNext_ShowWindow_v8";
    private const string HandoverShutdownEventName = "Local\\ProxyPickerNext_HandoverShutdown_v8";

    private Mutex? _instanceMutex;
    private bool _ownsMutex;
    private EventWaitHandle? _showWindowEvent;
    private EventWaitHandle? _handoverEvent;
    private CancellationTokenSource? _signalCts;

    private V7Coordinator? _coordinator;
    private MainWindow? _mainWindow;
    private int _shutdownStarted;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // T67-D04：只读脱敏命令行诊断模式（不修改网络、不抢单实例锁）
        int auditIdx = Array.FindIndex(e.Args, a => string.Equals(a, "--cli-audit", StringComparison.OrdinalIgnoreCase));
        if (auditIdx >= 0)
        {
            using var ro = new V7Coordinator(dryRunNoHostMutation: true);
            var json = ro.RunReadOnlyCliAuditJson();
            if (auditIdx + 1 < e.Args.Length && !e.Args[auditIdx + 1].StartsWith("--", StringComparison.Ordinal))
                File.WriteAllText(e.Args[auditIdx + 1], json, new System.Text.UTF8Encoding(false));
            else
                Console.WriteLine(json);
            Shutdown(0);
            return;
        }

        bool replaceInstance = e.Args.Any(a => string.Equals(a, "--replace-instance", StringComparison.OrdinalIgnoreCase));
        bool startMinimized = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));

        _instanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out bool createdNew);
        _ownsMutex = createdNew;

        if (!_ownsMutex)
        {
            if (replaceInstance)
            {
                TrySignalNamedEvent(HandoverShutdownEventName);
                try { _ownsMutex = _instanceMutex.WaitOne(TimeSpan.FromSeconds(10)); }
                catch (AbandonedMutexException) { _ownsMutex = true; }

                if (!_ownsMutex)
                {
                    System.Windows.MessageBox.Show(
                        "等待旧实例退出超时，未获得单实例独占权限；本次启动已取消。",
                        "ProxyPicker", MessageBoxButton.OK, MessageBoxImage.Warning);
                    Shutdown(1);
                    return;
                }
            }
            else
            {
                TrySignalNamedEvent(ShowWindowEventName);
                Shutdown(0);
                return;
            }
        }

        StartCrossProcessSignalWatcher();
        SessionEnding += (_, _) => _ = ShutdownGracefullyAsync();

        _coordinator = new V7Coordinator(richIconProvider: NativeIconExtractor.GetRichIcon);
        _mainWindow = new MainWindow(_coordinator, ShutdownGracefullyAsync);
        MainWindow = _mainWindow;

        if (!startMinimized && _coordinator.GetPreferences().OpenWindowOnStartup)
            _mainWindow.Show();

        await _coordinator.InitializeAsync();

        // T67-L05：支持带白名单 ID 的联动快捷方式启动（--launch-app <appId>），绝不执行未知外部路径参数
        int launchAppIdx = Array.FindIndex(e.Args, a => string.Equals(a, "--launch-app", StringComparison.OrdinalIgnoreCase));
        if (launchAppIdx >= 0 && launchAppIdx + 1 < e.Args.Length)
        {
            var appId = e.Args[launchAppIdx + 1].Trim();
            if (!string.IsNullOrEmpty(appId) && !appId.StartsWith("--", StringComparison.Ordinal))
                await _coordinator.LaunchAppAfterReadyAsync(appId);
        }
    }

    public async Task ShutdownGracefullyAsync()
    {
        if (Interlocked.Exchange(ref _shutdownStarted, 1) != 0)
            return;

        try { _signalCts?.Cancel(); } catch { }
        try
        {
            if (_coordinator != null)
            {
                await _coordinator.DisconnectAsync().ConfigureAwait(false);
                _coordinator.Dispose();
                _coordinator = null;
            }
        }
        catch { }

        await Dispatcher.InvokeAsync(() =>
        {
            try { _mainWindow?.MarkAndCloseForExit(); } catch { }
            ReleaseSingleInstanceResources();
            Shutdown(0);
        });
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try { _coordinator?.Dispose(); } catch { }
        ReleaseSingleInstanceResources();
        base.OnExit(e);
    }

    private void StartCrossProcessSignalWatcher()
    {
        try
        {
            _showWindowEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName);
            _handoverEvent = new EventWaitHandle(false, EventResetMode.AutoReset, HandoverShutdownEventName);
            _signalCts = new CancellationTokenSource();
            var ct = _signalCts.Token;

            _ = Task.Run(() =>
            {
                var handles = new WaitHandle[] { _showWindowEvent, _handoverEvent, ct.WaitHandle };
                while (!ct.IsCancellationRequested)
                {
                    int idx = WaitHandle.WaitAny(handles);
                    if (idx == 0) Dispatcher.BeginInvoke(() => _mainWindow?.ShowAndActivate());
                    else if (idx == 1) { _ = ShutdownGracefullyAsync(); break; }
                    else break;
                }
            }, ct);
        }
        catch { }
    }

    private static void TrySignalNamedEvent(string name)
    {
        try { using var ev = EventWaitHandle.OpenExisting(name); ev.Set(); } catch { }
    }

    private void ReleaseSingleInstanceResources()
    {
        try { _signalCts?.Cancel(); _signalCts?.Dispose(); _signalCts = null; } catch { }
        try { _showWindowEvent?.Dispose(); _showWindowEvent = null; } catch { }
        try { _handoverEvent?.Dispose(); _handoverEvent = null; } catch { }
        if (_instanceMutex != null)
        {
            if (_ownsMutex)
            {
                try { _instanceMutex.ReleaseMutex(); } catch { }
                _ownsMutex = false;
            }
            try { _instanceMutex.Dispose(); } catch { }
            _instanceMutex = null;
        }
    }
}
