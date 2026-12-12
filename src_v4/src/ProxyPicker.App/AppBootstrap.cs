using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using ProxyPicker.App.Theme;
using ProxyPicker.App.ViewModels;
using ProxyPicker.App.Views;
using ProxyPicker.Core;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Security;
using ProxyPicker.Engine;
using ProxyPicker.Platform.Clash;
using ProxyPicker.Platform.Storage;
using ProxyPicker.Platform.Windows;

namespace ProxyPicker.App
{
    internal static class AppBootstrap
    {
        public static void Run(string[] args)
        {
            string selfExe = Assembly.GetExecutingAssembly().Location;
            if (string.IsNullOrEmpty(selfExe)) selfExe = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ProxyPicker.exe");
            string dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyPicker");

            if (TryRunCliCommand(args, selfExe, dataDir)) return;

            if (args.Length >= 2 && args[0].Equals("--render-preview", StringComparison.OrdinalIgnoreCase))
            {
                RenderPreviewScreenshots(args[1]);
                return;
            }

            bool startTray = args.Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase) || a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
            bool fromCompanion = args.Any(a => a.Equals("--from-companion", StringComparison.OrdinalIgnoreCase));

            bool created;
            using (var mutex = new Mutex(true, WindowsAutostartStore.MainMutexName, out created))
            {
                if (!created)
                {
                    WindowsAutostartStore.TrySignalShowMain();
                    return;
                }
                RunInteractiveWorkbench(selfExe, dataDir, startTray, fromCompanion);
            }
        }

        static bool TryRunCliCommand(string[] args, string selfExe, string dataDir)
        {
            if (args == null || args.Length == 0) return false;
            string cmd = args[0];

            if (cmd.Equals("--version", StringComparison.OrdinalIgnoreCase))
            {
                WriteCliOut(args.Length >= 2 ? args[1] : null, ProductInfo.Name + " " + ProductInfo.Version + " (" + ProductInfo.BuildId + ")\r\n");
                return true;
            }

            if (cmd.Equals("--watch-companion", StringComparison.OrdinalIgnoreCase))
            {
                bool created;
                using (var m = new Mutex(true, WindowsAutostartStore.WatcherMutexName, out created))
                {
                    if (!created) return true;
                    var red = new LogRedactor();
                    var audit = new FileAuditSink(dataDir, red);
                    var store = new FileConfigStore(dataDir, red, audit);
                    TrafficAndCompanionService.RunStandaloneCompanionWatcher(
                        store,
                        new Win32ProcessTreeScanner(),
                        new Win32WindowActivator(),
                        selfExe,
                        WindowsAutostartStore.MainMutexName,
                        WindowsAutostartStore.StopWatcherEventName,
                        WindowsAutostartStore.UserExitedEventName);
                }
                return true;
            }

            if (cmd.Equals("--diag", StringComparison.OrdinalIgnoreCase) || cmd.Equals("--checknet", StringComparison.OrdinalIgnoreCase))
            {
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                var mihomo = new MihomoApiClient(new ClientDiscoveryService());
                using (var rt = new ProxyPickerRuntime(mihomo, store, new Win32ProcessTreeScanner(), new Win32WindowActivator(), new WindowsAutostartStore(dataDir), audit, red, selfExe))
                {
                    rt.RefreshAllAsync(true).GetAwaiter().GetResult();
                    if (cmd.Equals("--checknet", StringComparison.OrdinalIgnoreCase))
                    {
                        var rep = rt.Connectivity.RunFullConnectivityCheckAsync().GetAwaiter().GetResult();
                        var sb = new StringBuilder();
                        sb.AppendLine("=== ProxyPicker v" + ProductInfo.Version + " (" + ProductInfo.BuildId + ") 所选服务连通测试 ===");
                        sb.AppendLine("结论: " + rep.Summary);
                        if (rep.PrimaryConnectivity != null)
                        {
                            sb.AppendLine("[普通代理] " + rep.PrimaryConnectivity.OutboundNode + " -> " + rep.PrimaryConnectivity.SummaryText);
                            foreach (var s in rep.PrimaryConnectivity.Services)
                                sb.AppendLine("  - " + s.DisplayName + ": " + (s.Reachable ? (s.DelayMs + "ms") : ("不通(" + s.Error + ")")));
                        }
                        foreach (var sc in rep.StaticConnectivities)
                        {
                            sb.AppendLine("[固定IP] " + sc.ChannelName + " -> " + sc.SummaryText);
                            foreach (var s in sc.Services)
                                sb.AppendLine("  - " + s.DisplayName + ": " + (s.Reachable ? (s.DelayMs + "ms") : ("不通(" + s.Error + ")")));
                        }
                        WriteCliOut(args.Length >= 2 ? args[1] : null, red.Apply(sb.ToString()));
                    }
                    else
                    {
                        WriteCliOut(args.Length >= 2 ? args[1] : null, rt.BuildDiagnosticSummary());
                    }
                }
                return true;
            }
            return false;
        }

        static void RunInteractiveWorkbench(string selfExe, string dataDir, bool startTray, bool fromCompanion)
        {
            var red = new LogRedactor();
            var audit = new FileAuditSink(dataDir, red);
            var store = new FileConfigStore(dataDir, red, audit);
            var discovery = new ClientDiscoveryService();
            var mihomo = new MihomoApiClient(discovery);
            var scanner = new Win32ProcessTreeScanner();
            var activator = new Win32WindowActivator();
            var autostart = new WindowsAutostartStore(dataDir);

            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            InitAppResources(app, store.LoadSettings().Theme);

            using (var runtime = new ProxyPickerRuntime(mihomo, store, scanner, activator, autostart, audit, red, selfExe))
            {
                var vm = new MainViewModel(runtime, autostart, selfExe, pref => ThemeManager.Apply(app.Resources, pref));
                var mainWin = new MainWindow(vm);
                app.MainWindow = mainWin;

                Action showMain = () => app.Dispatcher.BeginInvoke(new Action(() => mainWin.BringToFrontForce()));

                int exiting = 0;
                TrayHost trayRef = null;
                var showListenerCts = new CancellationTokenSource();

                // 监听 Windows 睡眠唤醒，自动恢复纯内存分流状态（P0-2）
                PowerModeChangedEventHandler onPowerChanged = (_, pe) =>
                {
                    if (pe.Mode == PowerModes.Resume && Volatile.Read(ref exiting) == 0)
                        _ = Task.Run(() => runtime.HandleSystemResumeAsync());
                };
                SystemEvents.PowerModeChanged += onPowerChanged;

                Action<bool> performExit = triggeredByHost =>
                {
                    if (Interlocked.Exchange(ref exiting, 1) != 0) return;
                    if (!triggeredByHost)
                        WindowsAutostartStore.TrySignalUserExited();
                    try { SystemEvents.PowerModeChanged -= onPowerChanged; } catch { }
                    try { showListenerCts.Cancel(); } catch { }

                    // 第 0ms 立刻隐藏主窗口与托盘图标，杜绝卡住或残留幽灵图标
                    try
                    {
                        app.Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Send, new Action(() =>
                        {
                            try { trayRef?.HideImmediately(); } catch { }
                            try { mainWin.Hide(); } catch { }
                        }));
                    }
                    catch { }

                    _ = Task.Run(async () =>
                    {
                        KernelOpResult exitRes = null;
                        try
                        {
                            var t = runtime.ShutdownAsync(triggeredByHost);
                            var finished = await Task.WhenAny(t, Task.Delay(5000)).ConfigureAwait(false);
                            if (finished == t) exitRes = await t.ConfigureAwait(false);
                            else exitRes = new KernelOpResult { Ok = false, FailedStep = "等待还原超时 (5s)", Message = "Clash 内核未在 5 秒内响应还原请求" };
                        }
                        finally
                        {
                            try
                            {
                                _ = app.Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Send, new Action(() =>
                                {
                                    if (!triggeredByHost && exitRes != null && !exitRes.Ok)
                                    {
                                        MessageBox.Show(
                                            "退出时还原 Clash 原始配置未完成（绝不谎报已干净恢复）：\r\n" +
                                            "失败阶段：" + (string.IsNullOrEmpty(exitRes.FailedStep) ? "还原 Clash 配置" : exitRes.FailedStep) + "\r\n" +
                                            "原因：" + exitRes.Message + "\r\n\r\n请在 Clash Verge 中重载一次订阅即可恢复，本程序现在立即退出。",
                                            "ProxyPicker 退出还原提示",
                                            MessageBoxButton.OK,
                                            MessageBoxImage.Warning);
                                    }
                                    try { trayRef?.Dispose(); } catch { }
                                    mainWin.AllowRealClose();
                                    try { mainWin.Close(); } catch { }
                                    try { app.Shutdown(0); } catch { }
                                    _ = Task.Run(async () =>
                                    {
                                        await Task.Delay(800).ConfigureAwait(false);
                                        Environment.Exit(0);
                                    });
                                }));
                            }
                            catch
                            {
                                Environment.Exit(0);
                            }
                        }
                    });
                };

                runtime.HostClosedAutoExitRequested += () => performExit(true);
                vm.ExitRequested += () => performExit(false);
                mainWin.HiddenToTrayFirstTime += () =>
                    trayRef?.ShowBalloon("ProxyPicker 已收到托盘继续分流", "如需彻底关闭，请点左侧或托盘菜单中的「退出 ProxyPicker」。");

                // 单实例二次双击唤醒监听
                Task.Run(() =>
                {
                    try
                    {
                        bool created;
                        using (var ev = new EventWaitHandle(false, EventResetMode.AutoReset, WindowsAutostartStore.ShowEventName, out created))
                        {
                            while (!showListenerCts.IsCancellationRequested)
                            {
                                if (ev.WaitOne(500)) showMain();
                            }
                        }
                    }
                    catch { }
                });

                using (var tray = new TrayHost(
                    showMain,
                    () => runtime.OpenClashWindow(),
                    () => _ = app.Dispatcher.BeginInvoke(new Action(() => vm.RunFullConnectivityCheckCommand.Execute(null))),
                    () => _ = runtime.Routing.RestoreCleanKernelAsync(markSuspended: true),
                    () => performExit(false)))
                {
                    trayRef = tray;
                    app.DispatcherUnhandledException += (_, e) =>
                    {
                        audit.RecordError(e.Exception, "DispatcherUnhandled");
                        e.Handled = true;
                        vm.ShowToast("已安全拦截界面异常", e.Exception.Message, "danger");
                    };
                    app.SessionEnding += (_, __) =>
                    {
                        if (Interlocked.Exchange(ref exiting, 1) != 0) return;
                        try { runtime.ShutdownAsync(false).Wait(3500); } catch { }
                    };

                    if (!startTray) mainWin.BringToFrontForce();

                    _ = Task.Run(async () =>
                    {
                        await runtime.InitializeAsync(startBackgroundTimers: true).ConfigureAwait(false);
                        if (fromCompanion && startTray && Volatile.Read(ref exiting) == 0)
                        {
                            _ = app.Dispatcher.BeginInvoke(new Action(() =>
                                trayRef?.ShowBalloon("ProxyPicker v4.0 已就绪", "单击托盘图标即可打开界面。")));
                        }
                    });

                    app.Run();
                }
            }
        }

        static void InitAppResources(Application app, ThemePreference pref)
        {
            ThemeManager.Apply(app.Resources, pref);
            app.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri("pack://application:,,,/ProxyPicker;component/Theme/FluentStyles.xaml", UriKind.Absolute)
            });
        }

        static void RenderPreviewScreenshots(string outDir)
        {
            Directory.CreateDirectory(outDir);
            var app = Application.Current ?? new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            InitAppResources(app, ThemePreference.Light);
            var vm = new MainViewModel(null, null, "", pref => ThemeManager.Apply(app.Resources, pref));
            vm.LoadVisualPreviewData();

            var win = new MainWindow(vm) { Width = 1060, Height = 690, ShowInTaskbar = false, Left = -3000, Top = -3000 };
            win.LoadDemoSparkline();
            win.Show();

            Action<string, ThemePreference, int, bool, double, double, double> capture = (fileName, theme, navIdx, expert, dipW, dipH, dpi) =>
            {
                ThemeManager.Apply(app.Resources, theme);
                vm.ExpertMode = expert;
                vm.SelectedNavIndex = navIdx;
                win.SwitchPage(navIdx);
                win.Width = dipW;
                win.Height = dipH;
                win.Measure(new Size(dipW, dipH));
                win.Arrange(new Rect(0, 0, dipW, dipH));
                win.UpdateLayout();
                var frame = new System.Windows.Threading.DispatcherFrame();
                app.Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Render,
                    new System.Windows.Threading.DispatcherOperationCallback(f => { ((System.Windows.Threading.DispatcherFrame)f).Continue = false; return null; }), frame);
                System.Windows.Threading.Dispatcher.PushFrame(frame);

                int pxW = (int)Math.Round(dipW * dpi / 96.0);
                int pxH = (int)Math.Round(dipH * dpi / 96.0);
                var rtb = new RenderTargetBitmap(pxW, pxH, dpi, dpi, PixelFormats.Pbgra32);
                rtb.Render(win);
                var enc = new PngBitmapEncoder();
                enc.Frames.Add(BitmapFrame.Create(rtb));
                using (var fs = File.Create(Path.Combine(outDir, fileName))) enc.Save(fs);
            };

            // 1. 100% DPI (96 DPI, 1060x690) 浅/深 4 页 = 8 张
            capture("dpi100_light_01_apps.png", ThemePreference.Light, 0, false, 1060, 690, 96);
            capture("dpi100_light_02_nodes.png", ThemePreference.Light, 1, false, 1060, 690, 96);
            capture("dpi100_light_03_settings.png", ThemePreference.Light, 2, false, 1060, 690, 96);
            capture("dpi100_light_04_health.png", ThemePreference.Light, 3, true, 1060, 690, 96);
            capture("dpi100_dark_01_apps.png", ThemePreference.Dark, 0, false, 1060, 690, 96);
            capture("dpi100_dark_02_nodes.png", ThemePreference.Dark, 1, false, 1060, 690, 96);
            capture("dpi100_dark_03_settings.png", ThemePreference.Dark, 2, false, 1060, 690, 96);
            capture("dpi100_dark_04_health.png", ThemePreference.Dark, 3, true, 1060, 690, 96);

            // 2. 150% DPI (144 DPI, 独立新建 980x640 窗口模拟 1080p@150% 缩放桌面 -> 1470x960 物理像素) 浅/深 4 页 = 8 张
            win.AllowRealClose();
            win.Close();
            win = new MainWindow(vm) { Width = 980, Height = 640, ShowInTaskbar = false, Left = -3000, Top = -3000 };
            win.LoadDemoSparkline();
            win.Show();
            capture("dpi150_light_01_apps.png", ThemePreference.Light, 0, false, 980, 640, 144);
            capture("dpi150_light_02_nodes.png", ThemePreference.Light, 1, false, 980, 640, 144);
            capture("dpi150_light_03_settings.png", ThemePreference.Light, 2, false, 980, 640, 144);
            capture("dpi150_light_04_health.png", ThemePreference.Light, 3, true, 980, 640, 144);
            capture("dpi150_dark_01_apps.png", ThemePreference.Dark, 0, false, 980, 640, 144);
            capture("dpi150_dark_02_nodes.png", ThemePreference.Dark, 1, false, 980, 640, 144);
            capture("dpi150_dark_03_settings.png", ThemePreference.Dark, 2, false, 980, 640, 144);
            capture("dpi150_dark_04_health.png", ThemePreference.Dark, 3, true, 980, 640, 144);

            // 3. 异常告警横幅态 + 五问脱敏浮层（恢复 1060x690 标准窗）
            win.AllowRealClose();
            win.Close();
            win = new MainWindow(vm) { Width = 1060, Height = 690, ShowInTaskbar = false, Left = -3000, Top = -3000 };
            win.LoadDemoSparkline();
            win.Show();
            vm.HasAlertBanner = true;
            vm.AlertTone = "danger";
            vm.AlertTitle = "固定出口不可用，已阻止受保护应用的新连接";
            vm.AlertBody = "原绑定的固定出口已停用或删除，当前已阻止新连接（未降级为直连或普通代理）。请检查或重新配置固定出口。";
            vm.AlertActionLabel = "检查固定出口";
            capture("dpi100_dark_05_alert_banner.png", ThemePreference.Dark, 0, false, 1060, 690, 96);
            vm.HasAlertBanner = false;

            // 4. 「记录刚才的问题」五问脱敏诊断浮层 1 张（共 18 张视觉样本）
            vm.CaptureIncidentCommand.Execute(null);
            capture("dpi100_light_06_incident_overlay.png", ThemePreference.Light, 0, false, 1060, 690, 96);
            vm.DismissIncidentPanelCommand.Execute(null);

            win.AllowRealClose();
            win.Close();
        }

        static void WriteCliOut(string filePath, string content)
        {
            if (!string.IsNullOrWhiteSpace(filePath))
                File.WriteAllText(filePath, content ?? "", new UTF8Encoding(false));
            else
                Console.Write(content ?? "");
        }
    }
}
