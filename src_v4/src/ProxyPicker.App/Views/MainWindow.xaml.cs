using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using ProxyPicker.App.ViewModels;
using ProxyPicker.Platform.Windows;

namespace ProxyPicker.App.Views
{
    public partial class MainWindow : Window
    {
        readonly DispatcherTimer _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4.5) };
        readonly UIElement[] _pages;
        static readonly string[] PageTitles = { "应用分流", "线路与固定出口", "设置", "连接与诊断" };
        bool _allowRealClose;
        bool _trayHintShownOnce;

        public event Action HiddenToTrayFirstTime;

        public MainWindow(MainViewModel vm)
        {
            InitializeComponent();
            DataContext = vm;
            _pages = new UIElement[] { PageApps, PageNodes, PageSettings, PageHealth };

            vm.PropertyChanged += OnVmChanged;
            vm.TrafficSampleReceived += (p, s, d) => PageHealth.PushTrafficPoint(p, s, d);
            vm.ToastRequested += (_, __, ___) =>
            {
                _toastTimer.Stop();
                _toastTimer.Start();
            };
            _toastTimer.Tick += (_, __) =>
            {
                _toastTimer.Stop();
                vm.ToastVisible = false;
            };

            IsVisibleChanged += (_, __) =>
            {
                UpdateSparklinePower();
                if (IsVisible) vm.OnWindowRestoredFromTray();
            };
            StateChanged += (_, __) => UpdateSparklinePower();

            SwitchPage(vm.SelectedNavIndex);
        }

        void OnVmChanged(object sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName == nameof(MainViewModel.SelectedNavIndex) && sender is MainViewModel vm)
                SwitchPage(vm.SelectedNavIndex);
        }

        public void SwitchPage(int index)
        {
            int idx = Math.Max(0, Math.Min(_pages.Length - 1, index));
            for (int i = 0; i < _pages.Length; i++)
                _pages[i].Visibility = (i == idx) ? Visibility.Visible : Visibility.Collapsed;
            PageHeaderTitle.Text = PageTitles[idx];
            UpdateSparklinePower();
        }

        /// <summary>
        /// 托盘单击/双击强置顶唤醒：彻底解决 Windows 10/11 前台焦点锁导致主窗口被压在 Chrome/Clash 底层弹不出来的痛点！
        /// </summary>
        public void BringToFrontForce()
        {
            if (!IsVisible) Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;

            // 先用 Win32 AttachThreadInput + SetForegroundWindow 破除前台焦点锁，再配合瞬时 Topmost 闪置顶双重保障
            IntPtr hwnd = new WindowInteropHelper(this).EnsureHandle();
            Win32WindowActivator.ForceBringToFront(hwnd);

            bool oldTop = Topmost;
            Topmost = true;
            Activate();
            Focus();
            Topmost = oldTop;
        }

        public void LoadDemoSparkline() => PageHealth.LoadDemoSparkline();
        public void AllowRealClose() => _allowRealClose = true;

        void UpdateSparklinePower()
        {
            bool live = IsVisible && WindowState != WindowState.Minimized && PageHealth.Visibility == Visibility.Visible;
            PageHealth.SetSparklineLive(live);
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            if (!_allowRealClose)
            {
                // 点右上角 ✕ 默认收进托盘继续守护：先立即刷盘任何未满防抖期的用户点击，防丢选（T59 §3.1-#4 / J07）
                if (DataContext is MainViewModel vm) vm.FlushPendingEditsIfAny();
                e.Cancel = true;
                Hide();
                if (!_trayHintShownOnce)
                {
                    _trayHintShownOnce = true;
                    HiddenToTrayFirstTime?.Invoke();
                }
                return;
            }
            if (DataContext is MainViewModel vmExit) vmExit.FlushPendingEditsIfAny();
            PageHealth.SetSparklineLive(false);
            base.OnClosing(e);
        }
    }
}
