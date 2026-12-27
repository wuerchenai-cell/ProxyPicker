using System.Drawing;
using System.IO;
using System.Windows.Forms;
using ProxyPicker.Core;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Host.Services;

/// <summary>
/// ProxyPicker 7.0 四态系统托盘管理器（离线 / 切换中 / 已连接 / 需处理）：
/// 与首页大圆盘共用 V7Coordinator 单一状态源，零 GetHicon 句柄泄漏。
/// </summary>
public sealed class TrayIconManager : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly V7Coordinator _coordinator;
    private readonly Action _showWindow;
    private readonly Action _toggleMiniMonitor;
    private readonly Action _exitApp;

    private readonly ToolStripMenuItem _miConnectToggle;
    private readonly ToolStripMenuItem _miPause15;
    private readonly ToolStripMenuItem _miMiniWindow;
    private readonly ToolStripMenuItem _miStatusLine;

    private readonly Icon _iconActive;
    private readonly Icon _iconIdle;
    private readonly Icon _iconAlert;
    private bool _disposed;

    public TrayIconManager(
        V7Coordinator coordinator,
        Action showWindow,
        Action toggleMiniMonitor,
        Action exitApp)
    {
        _coordinator = coordinator;
        _showWindow = showWindow;
        _toggleMiniMonitor = toggleMiniMonitor;
        _exitApp = exitApp;

        _iconActive = LoadPackagedIcon("active.ico");
        _iconIdle = LoadPackagedIcon("idle.ico");
        _iconAlert = LoadPackagedIcon("alert.ico");

        var menu = new ContextMenuStrip();
        _miStatusLine = new ToolStripMenuItem("ProxyPicker 8.0 · 尚未连接") { Enabled = false };
        menu.Items.Add(_miStatusLine);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("打开主界面", null, (_, _) => _showWindow());

        _miConnectToggle = new ToolStripMenuItem("一键连接", null, async (_, _) =>
        {
            var snap = await _coordinator.GetStatusSnapshotAsync();
            if (snap.Phase is ConnectionPhase.Connected or ConnectionPhase.PartiallyAvailable or ConnectionPhase.LimitedCoverage)
                await _coordinator.DisconnectAsync();
            else if (snap.Phase is ConnectionPhase.Connecting or ConnectionPhase.Checking)
                _coordinator.CancelPendingConnect();
            else
                await _coordinator.ConnectAsync();
        });
        menu.Items.Add(_miConnectToggle);

        _miPause15 = new ToolStripMenuItem("暂停普通线路 15 分钟（固定出口保留）", null, async (_, _) =>
        {
            var snap = await _coordinator.GetStatusSnapshotAsync();
            if (snap.PauseNormalRoutesActive)
                await _coordinator.ResumeNormalRoutesAsync();
            else
                await _coordinator.PauseNormalRoutesAsync(15);
        });
        menu.Items.Add(_miPause15);

        var modeSub = new ToolStripMenuItem("分流模式");
        modeSub.DropDownItems.Add("按软件", null, async (_, _) => await _coordinator.SetScopeModeAndTargetAsync(ScopeMode.SelectedAppsOnly, null, null, null));
        modeSub.DropDownItems.Add("规则分流", null, async (_, _) => await _coordinator.SetScopeModeAndTargetAsync(ScopeMode.SubscriptionRules, null, null, null));
        modeSub.DropDownItems.Add("全局代理", null, async (_, _) => await _coordinator.SetScopeModeAndTargetAsync(ScopeMode.ProxyAllRemaining, null, null, null));
        modeSub.DropDownItems.Add("全局直连", null, async (_, _) => await _coordinator.SetScopeModeAndTargetAsync(ScopeMode.DirectAllRemaining, null, null, null));
        menu.Items.Add(modeSub);

        menu.Items.Add(new ToolStripSeparator());
        _miMiniWindow = new ToolStripMenuItem("显示/隐藏悬浮监控小窗", null, (_, _) => _toggleMiniMonitor());
        menu.Items.Add(_miMiniWindow);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("完全退出并恢复原网络", null, (_, _) => _exitApp());

        _notifyIcon = new NotifyIcon
        {
            Icon = _iconIdle,
            Text = "ProxyPicker · 尚未连接",
            Visible = true,
            ContextMenuStrip = menu
        };
        _notifyIcon.MouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left) _showWindow();
        };
    }

    public void UpdateState(V7StatusSnapshot snap)
    {
        if (_disposed) return;
        try
        {
            bool needsAttention = snap.Phase is ConnectionPhase.PartiallyAvailable or ConnectionPhase.RestorePending or ConnectionPhase.AwaitingAuth
                                  || snap.PendingMemberReviewCount > 0
                                  || !string.IsNullOrWhiteSpace(snap.CoreError);
            bool online = snap.Phase is ConnectionPhase.Connected or ConnectionPhase.LimitedCoverage or ConnectionPhase.PartiallyAvailable;

            _notifyIcon.Icon = needsAttention ? _iconAlert : (online ? _iconActive : _iconIdle);

            string stateText = snap.Phase switch
            {
                ConnectionPhase.Connected => $"已连接 · {snap.SelectedAppCount} 款软件",
                ConnectionPhase.PartiallyAvailable => $"部分可用 · {snap.PausedAppCount} 款暂停",
                ConnectionPhase.LimitedCoverage => "已连接（兼容/有限覆盖）",
                ConnectionPhase.Connecting or ConnectionPhase.Checking => "正在连接…",
                ConnectionPhase.AwaitingAuth => "等待授权服务",
                ConnectionPhase.RestorePending => "网络恢复需确认",
                _ => "尚未连接"
            };

            string tip = $"ProxyPicker · {stateText}";
            _notifyIcon.Text = tip.Length > 63 ? tip[..63] : tip;
            _miStatusLine.Text = tip;

            _miConnectToggle.Text = snap.Phase is ConnectionPhase.Connecting or ConnectionPhase.Checking
                ? "取消连接"
                : (online ? "断开连接" : "一键连接");
            _miPause15.Enabled = online;
            _miPause15.Text = snap.PauseNormalRoutesActive ? "立即恢复普通线路" : "暂停普通线路 15 分钟（固定出口保留）";
        }
        catch { }
    }

    public static Icon LoadPackagedIcon(string fileName)
    {
        var path = ResolveIconPath(fileName);
        if (!string.IsNullOrEmpty(path) && File.Exists(path))
        {
            try { return new Icon(path); } catch { }
        }
        return (Icon)SystemIcons.Application.Clone();
    }

    public static string ResolveIconPath(string fileName)
    {
        var direct = Path.Combine(AppContext.BaseDirectory, "Assets", "icons", fileName);
        if (File.Exists(direct)) return direct;
        var cur = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 6 && cur != null; i++)
        {
            var cand = Path.Combine(cur.FullName, "src", "ProxyPicker.Host", "Assets", "icons", fileName);
            if (File.Exists(cand)) return cand;
            cur = cur.Parent;
        }
        return "";
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
            _iconActive.Dispose();
            _iconIdle.Dispose();
            _iconAlert.Dispose();
        }
        catch { }
    }
}
