using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Storage;

namespace ProxyPicker.Core.Network;

/// <summary>系统代理注册表键值快照。</summary>
public sealed class RegistryValueSnapshot
{
    public bool Existed { get; set; }
    public string Value { get; set; } = "";
}

/// <summary>系统代理接管租约（含所有者进程身份、精确接管目标及接管前完整字段存在性与原始值）。</summary>
public sealed class SystemProxyLease
{
    public bool Active { get; set; }
    public bool PendingRestore { get; set; }
    public int OwnerPid { get; set; }
    public long OwnerStartTimeUtcTicks { get; set; }
    public string SetServer { get; set; } = "";
    public string SetOverride { get; set; } = "";

    public bool PreviousEnableExisted { get; set; }
    public int PreviousEnableValue { get; set; }
    public RegistryValueSnapshot PreviousServer { get; set; } = new();
    public RegistryValueSnapshot PreviousOverride { get; set; } = new();
}

/// <summary>系统代理注册表访问抽象（允许隔离单元测试精确覆盖全部真实注册表还原逻辑）。</summary>
public interface ISystemProxyRegistryBackend
{
    (bool Existed, int Value) ReadDword(string name);
    (bool Existed, string Value) ReadString(string name);
    void WriteDword(string name, int value);
    void WriteString(string name, string value);
    void DeleteValueIfExists(string name);
    void NotifySystemChanged();
}

/// <summary>Windows 真实 HKCU Internet Settings + WinINet 广播实现。</summary>
public sealed class Win32SystemProxyRegistryBackend : ISystemProxyRegistryBackend
{
    private const string InternetSettingsSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
    private const int INTERNET_OPTION_REFRESH = 37;

    public (bool Existed, int Value) ReadDword(string name)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, false);
        var raw = key?.GetValue(name, null);
        if (raw == null) return (false, 0);
        return (true, Convert.ToInt32(raw));
    }

    public (bool Existed, string Value) ReadString(string name)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, false);
        var raw = key?.GetValue(name, null);
        if (raw == null) return (false, "");
        return (true, raw.ToString() ?? "");
    }

    public void WriteDword(string name, int value)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true)
            ?? throw new InvalidOperationException("无法打开 Windows Internet Settings 注册表项");
        key.SetValue(name, value, RegistryValueKind.DWord);
    }

    public void WriteString(string name, string value)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true)
            ?? throw new InvalidOperationException("无法打开 Windows Internet Settings 注册表项");
        key.SetValue(name, value, RegistryValueKind.String);
    }

    public void DeleteValueIfExists(string name)
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsSubKey, writable: true);
        key?.DeleteValue(name, throwOnMissingValue: false);
    }

    public void NotifySystemChanged()
    {
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}

/// <summary>
/// Windows 一键系统代理管理器（严格所有权租约 + 逐字段无损还原，彻底根治 P0-03）：
/// - 绝不通过 127.0.0.1 前缀误认领其他代理客户端；
/// - 端口检测精确解析整数端口号，绝不把 17899 误认成 1789；
/// - 停用/恢复前严格核对租约与当前注册表快照：若第三方中途接管则放弃写入，绝不覆盖；
/// - 完整恢复接管前的 ProxyEnable（含原为 1 的场景）、ProxyServer、ProxyOverride 存在性与原值；
/// - 恢复失败时保留 PendingRestore 标记以便用户重试。
/// </summary>
public sealed class WindowsSystemProxyService
{
    private readonly ConfigStore _store;
    private readonly bool _dryRunNoHostMutation;
    private readonly ISystemProxyRegistryBackend _registry;

    public WindowsSystemProxyService(
        ConfigStore store,
        bool dryRunNoHostMutation = false,
        ISystemProxyRegistryBackend? customBackend = null)
    {
        _store = store;
        _dryRunNoHostMutation = customBackend == null && (dryRunNoHostMutation ||
            string.Equals(Environment.GetEnvironmentVariable("PROXYPICKER_NO_SYSTEM_PROXY"), "1", StringComparison.Ordinal));
        _registry = customBackend ?? new Win32SystemProxyRegistryBackend();
    }

    public bool HasPendingRestore => _store.ReadLease(_store.SystemProxyLeasePath, () => new SystemProxyLease()).PendingRestore;

    public (bool Enabled, string Server) ReadCurrentSystemProxy()
    {
        if (_dryRunNoHostMutation)
        {
            var lease = _store.ReadLease(_store.SystemProxyLeasePath, () => new SystemProxyLease());
            return (lease.Active, lease.SetServer);
        }

        try
        {
            var en = _registry.ReadDword("ProxyEnable");
            var sv = _registry.ReadString("ProxyServer");
            return (en.Existed && en.Value != 0, sv.Value);
        }
        catch
        {
            return (false, "");
        }
    }

    /// <summary>精确判断当前系统代理是否指向 127.0.0.1:{mixedPort}（整数端口精确比对，杜绝前缀误判）。</summary>
    public bool IsPointingToPort(int mixedPort)
    {
        if (mixedPort <= 0 || mixedPort > 65535) return false;
        var (enabled, server) = ReadCurrentSystemProxy();
        if (!enabled || string.IsNullOrWhiteSpace(server)) return false;
        return MatchesExactLoopbackPort(server, mixedPort);
    }

    /// <summary>解析 ProxyServer（支持 "127.0.0.1:7897" 或 "http=127.0.0.1:7897;https=127.0.0.1:7897"）做精确端口匹配。</summary>
    public static bool MatchesExactLoopbackPort(string proxyServer, int port)
    {
        if (string.IsNullOrWhiteSpace(proxyServer) || port <= 0) return false;
        var expected1 = $"127.0.0.1:{port}";
        var expected2 = $"localhost:{port}";
        var segments = proxyServer.Split(new[] { ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawSeg in segments)
        {
            var seg = rawSeg.Trim();
            int eq = seg.IndexOf('=');
            if (eq >= 0) seg = seg[(eq + 1)..].Trim();
            if (seg.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) seg = seg[7..];
            else if (seg.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) seg = seg[8..];
            seg = seg.TrimEnd('/');
            if (string.Equals(seg, expected1, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(seg, expected2, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>开启系统代理并记录接管前的完整注册表快照。</summary>
    public OperationResult Enable(int mixedPort, string bypassList)
    {
        if (mixedPort is <= 0 or > 65535) return OperationResult.Fail("代理内核尚未启动，无法开启系统代理。");
        string server = $"127.0.0.1:{mixedPort}";
        string effectiveBypass = string.IsNullOrWhiteSpace(bypassList) ? "localhost;127.*;<local>" : bypassList;
        var existingLease = _store.ReadLease(_store.SystemProxyLeasePath, () => new SystemProxyLease());

        long myStartTicks = GetCurrentProcessStartTicks();

        if (_dryRunNoHostMutation)
        {
            _store.WriteLease(_store.SystemProxyLeasePath, new SystemProxyLease
            {
                Active = true,
                PendingRestore = false,
                OwnerPid = Environment.ProcessId,
                OwnerStartTimeUtcTicks = myStartTicks,
                SetServer = server,
                SetOverride = effectiveBypass
            });
            return OperationResult.Success($"系统代理已开启 ({server}) [隔离模拟]");
        }

        try
        {
            // 仅在尚未持有有效租约时抓取原始注册表快照；若已持有租约则保留最初原始值避免覆盖
            bool alreadyOwned = existingLease.Active &&
                                !string.IsNullOrWhiteSpace(existingLease.SetServer) &&
                                string.Equals(_registry.ReadString("ProxyServer").Value, existingLease.SetServer, StringComparison.OrdinalIgnoreCase);

            SystemProxyLease lease;
            if (!alreadyOwned)
            {
                var prevEn = _registry.ReadDword("ProxyEnable");
                var prevSrv = _registry.ReadString("ProxyServer");
                var prevOvr = _registry.ReadString("ProxyOverride");
                lease = new SystemProxyLease
                {
                    Active = true,
                    PendingRestore = false,
                    OwnerPid = Environment.ProcessId,
                    OwnerStartTimeUtcTicks = myStartTicks,
                    SetServer = server,
                    SetOverride = effectiveBypass,
                    PreviousEnableExisted = prevEn.Existed,
                    PreviousEnableValue = prevEn.Value,
                    PreviousServer = new RegistryValueSnapshot { Existed = prevSrv.Existed, Value = prevSrv.Value },
                    PreviousOverride = new RegistryValueSnapshot { Existed = prevOvr.Existed, Value = prevOvr.Value }
                };
            }
            else
            {
                lease = existingLease;
                lease.OwnerPid = Environment.ProcessId;
                lease.OwnerStartTimeUtcTicks = myStartTicks;
                lease.SetServer = server;
                lease.SetOverride = effectiveBypass;
                lease.PendingRestore = false;
            }

            _store.WriteLease(_store.SystemProxyLeasePath, lease);

            _registry.WriteDword("ProxyEnable", 1);
            _registry.WriteString("ProxyServer", server);
            _registry.WriteString("ProxyOverride", effectiveBypass);
            _registry.NotifySystemChanged();
            return OperationResult.Success($"系统代理已开启 ({server})");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("开启系统代理失败", ex.Message);
        }
    }

    /// <summary>
    /// 仅当持有有效租约且当前系统代理仍精确等于我们写入的 SetServer 时，才逐字段恢复原始值。
    /// 无租约或第三方中途接管时严格放弃写入（绝不误关其他本机代理！）。
    /// </summary>
    public OperationResult Disable()
    {
        var lease = _store.ReadLease(_store.SystemProxyLeasePath, () => new SystemProxyLease());
        if (!lease.Active && !lease.PendingRestore)
        {
            // 没有活跃租约，严禁修改任何系统代理设置！
            return OperationResult.Success("未持有系统代理租约，保持系统当前代理不变");
        }

        if (_dryRunNoHostMutation)
        {
            _store.DeleteFileIfExists(_store.SystemProxyLeasePath);
            return OperationResult.Success("系统代理已关闭 [隔离模拟]");
        }

        try
        {
            var curEnable = _registry.ReadDword("ProxyEnable");
            var curServer = _registry.ReadString("ProxyServer");

            bool stillOwnedByUs = curEnable.Existed && curEnable.Value != 0 &&
                                  !string.IsNullOrWhiteSpace(lease.SetServer) &&
                                  string.Equals(curServer.Value.Trim(), lease.SetServer.Trim(), StringComparison.OrdinalIgnoreCase);

            if (!stillOwnedByUs)
            {
                // 第三方软件或用户手动更改了系统代理：立即放弃写入并清理过期租约
                _store.DeleteFileIfExists(_store.SystemProxyLeasePath);
                return OperationResult.Success("检测到系统代理已被外部修改或关闭，已放弃覆盖并释放本程序租约");
            }

            // 严格逐字段恢复接管前状态（存在性 + 原值）
            if (lease.PreviousEnableExisted)
                _registry.WriteDword("ProxyEnable", lease.PreviousEnableValue);
            else
                _registry.DeleteValueIfExists("ProxyEnable");

            if (lease.PreviousServer.Existed)
                _registry.WriteString("ProxyServer", lease.PreviousServer.Value);
            else
                _registry.DeleteValueIfExists("ProxyServer");

            if (lease.PreviousOverride.Existed)
                _registry.WriteString("ProxyOverride", lease.PreviousOverride.Value);
            else
                _registry.DeleteValueIfExists("ProxyOverride");

            _registry.NotifySystemChanged();
            _store.DeleteFileIfExists(_store.SystemProxyLeasePath);
            return OperationResult.Success("系统代理已恢复至接管前状态");
        }
        catch (Exception ex)
        {
            // 恢复失败保留租约并标 PendingRestore，方便后续重试
            lease.PendingRestore = true;
            try { _store.WriteLease(_store.SystemProxyLeasePath, lease); } catch { }
            return OperationResult.Fail("恢复系统代理失败（已保留可重试租约）", ex.Message);
        }
    }

    /// <summary>启动时自检：若上次异常崩溃残留了由已退出旧实例写入的租约，按严格快照安全还原。</summary>
    public string RecoverCrashLeaseIfNeeded()
    {
        var lease = _store.ReadLease(_store.SystemProxyLeasePath, () => new SystemProxyLease());
        if (!lease.Active && !lease.PendingRestore) return "";

        bool ownerStillAlive = IsLeaseOwnerStillAlive(lease);
        if (ownerStillAlive) return "";

        var res = Disable();
        return res.Ok
            ? $"已检测并安全处理上次异常退出遗留的系统代理租约 ({lease.SetServer})：{res.Message}"
            : $"检测到上次遗留的系统代理租约，自动恢复失败：{res.Message}";
    }

    private static bool IsLeaseOwnerStillAlive(SystemProxyLease lease)
    {
        if (lease.OwnerPid <= 0 || lease.OwnerPid == Environment.ProcessId) return false;
        try
        {
            using var p = Process.GetProcessById(lease.OwnerPid);
            if (p.HasExited) return false;
            if (lease.OwnerStartTimeUtcTicks > 0)
            {
                return p.StartTime.ToUniversalTime().Ticks == lease.OwnerStartTimeUtcTicks;
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static long GetCurrentProcessStartTicks()
    {
        try
        {
            using var p = Process.GetCurrentProcess();
            return p.StartTime.ToUniversalTime().Ticks;
        }
        catch { return 0; }
    }
}
