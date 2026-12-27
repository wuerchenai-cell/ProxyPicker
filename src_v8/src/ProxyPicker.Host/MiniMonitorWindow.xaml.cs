using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Host;

/// <summary>T67-A13 悬浮监控小窗：共享 V7Coordinator 单一状态源，显示实时上下行速率、连接状态与活跃软件数。</summary>
public partial class MiniMonitorWindow : Window
{
    private readonly Action _openMain;

    public MiniMonitorWindow(Action openMain)
    {
        InitializeComponent();
        _openMain = openMain;
        Left = SystemParameters.WorkArea.Right - Width - 22;
        Top = SystemParameters.WorkArea.Bottom - Height - 22;
        MouseLeftButtonDown += (_, e) =>
        {
            if (e.ClickCount == 2) _openMain();
            else try { DragMove(); } catch { }
        };
    }

    public void UpdateSnapshot(V7StatusSnapshot snap)
    {
        bool online = snap.Phase is ConnectionPhase.Connected or ConnectionPhase.LimitedCoverage;
        bool warn = snap.Phase is ConnectionPhase.PartiallyAvailable or ConnectionPhase.RestorePending or ConnectionPhase.AwaitingAuth;

        StatusDot.Fill = warn
            ? new SolidColorBrush(System.Windows.Media.Color.FromRgb(180, 83, 9))
            : online
                ? new SolidColorBrush(System.Windows.Media.Color.FromRgb(24, 88, 218))
                : new SolidColorBrush(System.Windows.Media.Color.FromRgb(87, 103, 128));

        TitleText.Text = $"ProxyPicker · {snap.Headline}";
        DownText.Text = $"↓ {FormatRate(snap.DownSpeedBytes)}";
        UpText.Text = $"↑ {FormatRate(snap.UpSpeedBytes)}";
        ConnText.Text = $"{snap.ActiveConnectionCount} 连接";
        SubText.Text = online
            ? $"{snap.SelectedAppCount} 款软件已分配 · 双击打开主界面"
            : (string.IsNullOrWhiteSpace(snap.Subtitle) ? "双击打开主窗口" : snap.Subtitle);
    }

    private static string FormatRate(long bps)
    {
        if (bps < 1024) return $"{bps} B/s";
        if (bps < 1024 * 1024) return $"{bps / 1024.0:F1} KB/s";
        return $"{bps / (1024.0 * 1024.0):F2} MB/s";
    }

    private void CloseMini_Click(object sender, RoutedEventArgs e) => Hide();
}
