using System;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using ProxyPicker.Core;

namespace ProxyPicker.App
{
    /// <summary>
    /// v4.0 系统托盘宿主：
    /// - 彻底修复托盘唤不起问题：左键单击 &amp; 左键双击均直接强置顶唤起主窗口；
    /// - 集成 TaskbarCreated 消息自愈与退出 0ms 即时隐藏防僵死幽灵图标。
    /// </summary>
    internal sealed class TrayHost : IDisposable
    {
        readonly NotifyIcon _icon;
        readonly TaskbarMessageWindow _msgWin;
        readonly Action _onShowMain;
        readonly Action _onOpenClash;
        readonly Action _onCheckNet;
        readonly Action _onPause;
        readonly Action _onExit;
        bool _disposed;

        public TrayHost(Action onShowMain, Action onOpenClash, Action onCheckNet, Action onPause, Action onExit)
        {
            _onShowMain = onShowMain;
            _onOpenClash = onOpenClash;
            _onCheckNet = onCheckNet;
            _onPause = onPause;
            _onExit = onExit;

            _icon = new NotifyIcon
            {
                Icon = LoadIcon(),
                Text = ProductInfo.Name + " v" + ProductInfo.Version + " — 单击打开主界面",
                Visible = true,
                ContextMenuStrip = BuildMenu()
            };

            // 核心体验修复：左键单击直接唤起（与 Clash / 微信一致），双击同样唤起！
            _icon.MouseClick += (_, e) =>
            {
                if (e.Button == MouseButtons.Left) _onShowMain?.Invoke();
            };
            _icon.MouseDoubleClick += (_, e) =>
            {
                if (e.Button == MouseButtons.Left) _onShowMain?.Invoke();
            };

            _msgWin = new TaskbarMessageWindow(RecreateIcon);
        }

        ContextMenuStrip BuildMenu()
        {
            var menu = new ContextMenuStrip();
            var mOpen = new ToolStripMenuItem("打开 ProxyPicker") { Font = new Font(menu.Font, FontStyle.Bold) };
            mOpen.Click += (_, __) => _onShowMain?.Invoke();
            menu.Items.Add(mOpen);

            var mCheck = new ToolStripMenuItem("测试所选服务连通性");
            mCheck.Click += (_, __) => { _onShowMain?.Invoke(); _onCheckNet?.Invoke(); };
            menu.Items.Add(mCheck);

            var mClash = new ToolStripMenuItem("打开代理客户端");
            mClash.Click += (_, __) => _onOpenClash?.Invoke();
            menu.Items.Add(mClash);

            menu.Items.Add(new ToolStripSeparator());

            var mPause = new ToolStripMenuItem("暂停分流（保留名单）");
            mPause.Click += (_, __) => _onPause?.Invoke();
            menu.Items.Add(mPause);

            var mExit = new ToolStripMenuItem("退出 ProxyPicker（恢复代理原规则）");
            mExit.Click += (_, __) => _onExit?.Invoke();
            menu.Items.Add(mExit);
            return menu;
        }

        public void ShowBalloon(string title, string text)
        {
            if (_disposed) return;
            try { _icon.ShowBalloonTip(3000, title, text, ToolTipIcon.Info); } catch { }
        }

        public void HideImmediately()
        {
            if (_disposed) return;
            try { _icon.Visible = false; } catch { }
        }

        void RecreateIcon()
        {
            if (_disposed) return;
            try { _icon.Visible = false; _icon.Visible = true; } catch { }
        }

        static Icon LoadIcon()
        {
            try
            {
                using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("ProxyPicker.Assets.ProxyPicker.ico"))
                {
                    if (s != null) return new Icon(s);
                }
            }
            catch { }
            return SystemIcons.Application;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _icon.Visible = false; } catch { }
            try { _msgWin.DestroyHandle(); } catch { }
            try { _icon.Dispose(); } catch { }
        }

        sealed class TaskbarMessageWindow : NativeWindow
        {
            [DllImport("user32.dll", CharSet = CharSet.Unicode)]
            static extern uint RegisterWindowMessage(string lpString);

            readonly uint _msgId;
            readonly Action _onCreated;

            public TaskbarMessageWindow(Action onCreated)
            {
                _onCreated = onCreated;
                _msgId = RegisterWindowMessage("TaskbarCreated");
                CreateHandle(new CreateParams { Caption = "ProxyPickerV4TrayMsg" });
            }

            protected override void WndProc(ref Message m)
            {
                if (_msgId != 0 && (uint)m.Msg == _msgId) _onCreated?.Invoke();
                base.WndProc(ref m);
            }
        }
    }
}
