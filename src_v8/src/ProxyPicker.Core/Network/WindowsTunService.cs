using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Network;

/// <summary>
/// Windows TUN 权限与免 UAC 提权辅助管理：
/// - 异步缓存 schtasks 状态（绝不在每次快照轮询阻塞主线程 2.5 秒，根治 P2-02）；
/// - 严格区分“当前进程管理员权限”与“免 UAC 启动任务是否已安装”（根治 P1-17）；
/// - 提权交接附带 --handover 参数配合真实互斥体所有权移交（根治 P1-16）。
/// </summary>
public static class WindowsTunElevationService
{
    private const string ElevatedTaskName = "ProxyPickerNextElevatedTun";
    private static readonly object CacheGate = new();
    private static bool? _cachedTaskInstalled;
    private static DateTime _cacheUpdatedUtc = DateTime.MinValue;
    private static int _refreshingFlag;

    public static bool IsCurrentProcessAdmin()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>非阻塞读取已缓存的免 UAC 提权任务安装状态，超过 60 秒后台静默刷新。</summary>
    public static bool IsElevatedTaskInstalledCached()
    {
        bool needRefresh;
        bool current;
        lock (CacheGate)
        {
            current = _cachedTaskInstalled ?? false;
            needRefresh = !_cachedTaskInstalled.HasValue || (DateTime.UtcNow - _cacheUpdatedUtc) > TimeSpan.FromSeconds(60);
        }

        if (needRefresh && Interlocked.CompareExchange(ref _refreshingFlag, 1, 0) == 0)
        {
            _ = Task.Run(() =>
            {
                try
                {
                    bool installed = QueryElevatedTaskInstalledSync();
                    lock (CacheGate)
                    {
                        _cachedTaskInstalled = installed;
                        _cacheUpdatedUtc = DateTime.UtcNow;
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _refreshingFlag, 0);
                }
            });
        }

        return current;
    }

    public static void InvalidateTaskCache()
    {
        lock (CacheGate)
        {
            _cachedTaskInstalled = null;
            _cacheUpdatedUtc = DateTime.MinValue;
        }
    }

    public static bool QueryElevatedTaskInstalledSync()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = $"/Query /TN \"{ElevatedTaskName}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p == null) return false;
            if (!p.WaitForExit(2000))
            {
                try { p.Kill(); } catch { }
                return false;
            }
            return p.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>通过 UAC 拉起具备管理员权限的新实例并请求有序互斥体交接后自动启用 TUN。</summary>
    public static OperationResult LaunchElevatedSelf(string? currentExePath = null, bool enableTunAfterLaunch = true)
    {
        var exe = string.IsNullOrWhiteSpace(currentExePath) ? Environment.ProcessPath : currentExePath;
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
            return OperationResult.Fail("无法定位当前程序可执行文件路径。");

        string args = enableTunAfterLaunch ? "--enable-tun --replace-instance" : "--replace-instance";
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(psi);
            return OperationResult.Success("已请求以管理员身份重新启动并开启 TUN 虚拟网卡。");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return OperationResult.Fail("您取消了管理员权限授权，TUN 模式未开启。");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("以管理员身份启动失败", ex.Message);
        }
    }

    /// <summary>安装免 UAC 管理员登录任务（仅用于登录高权自启，不伪称后台常驻服务）。</summary>
    public static OperationResult InstallElevatedTask(string? currentExePath = null)
    {
        var exe = string.IsNullOrWhiteSpace(currentExePath) ? Environment.ProcessPath : currentExePath;
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
            return OperationResult.Fail("无法定位当前程序路径。");

        try
        {
            var args = $"/Create /F /RL HIGHEST /SC ONLOGON /TN \"{ElevatedTaskName}\" /TR \"\\\"{exe}\\\" --minimized\"";
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = args,
                UseShellExecute = !IsCurrentProcessAdmin(),
                Verb = IsCurrentProcessAdmin() ? "" : "runas",
                CreateNoWindow = IsCurrentProcessAdmin(),
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using var p = Process.Start(psi);
            if (p == null) return OperationResult.Fail("无法调用 Windows 计划任务服务。");
            p.WaitForExit(8000);
            InvalidateTaskCache();
            if (p.ExitCode == 0)
            {
                lock (CacheGate) { _cachedTaskInstalled = true; _cacheUpdatedUtc = DateTime.UtcNow; }
                return OperationResult.Success("已安装管理员登录任务：下次开机登录后将以管理员权限静默就绪，可直接一键开关 TUN。");
            }
            return OperationResult.Fail($"安装管理员启动任务失败 (退出码 {p.ExitCode})");
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return OperationResult.Fail("已取消 UAC 授权，未安装管理员启动任务。");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("安装管理员启动任务异常", ex.Message);
        }
    }

    public static OperationResult UninstallElevatedTask()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = $"/Delete /F /TN \"{ElevatedTaskName}\"",
                UseShellExecute = !IsCurrentProcessAdmin(),
                Verb = IsCurrentProcessAdmin() ? "" : "runas",
                CreateNoWindow = IsCurrentProcessAdmin(),
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using var p = Process.Start(psi);
            if (p == null) return OperationResult.Fail("无法调用 Windows 计划任务服务。");
            p.WaitForExit(8000);
            InvalidateTaskCache();
            if (p.ExitCode == 0)
            {
                lock (CacheGate) { _cachedTaskInstalled = false; _cacheUpdatedUtc = DateTime.UtcNow; }
                return OperationResult.Success("已卸载管理员登录任务。");
            }
            return OperationResult.Fail($"卸载管理员登录任务失败 (退出码 {p.ExitCode})");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("卸载管理员登录任务异常", ex.Message);
        }
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern bool DnsFlushResolverCacheNative();

    /// <summary>安全刷新 Windows DNS 解析缓存，避免切换代理/TUN 前后应用继续连接旧 Fake-IP (198.18.0.x) 或污染地址。</summary>
    public static bool FlushWindowsDnsCacheSafe()
    {
        try
        {
            return DnsFlushResolverCacheNative();
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 检测当前机器是否存在活跃的第三方代理 TUN 虚拟网卡（如 Meta Tunnel / Clash / Sing-box 等）：
    /// 避免两张虚拟网卡同时抢占 198.18.0.0/16 路由表造成握手死锁。
    /// </summary>
    public static string? DetectConflictingThirdPartyTunAdapter(bool ownKernelRunning)
    {
        if (ownKernelRunning) return null;
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                var desc = nic.Description ?? "";
                var name = nic.Name ?? "";
                bool looksLikeTun =
                    desc.Contains("Meta Tunnel", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("Sing-box", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("sing-tun", StringComparison.OrdinalIgnoreCase) ||
                    desc.Contains("Clash", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("Meta Tunnel", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("Clash", StringComparison.OrdinalIgnoreCase);

                bool hasFakeIpRange = false;
                try
                {
                    foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        var b = uni.Address.GetAddressBytes();
                        if (b.Length == 4 && b[0] == 198 && (b[1] == 18 || b[1] == 19))
                        {
                            hasFakeIpRange = true;
                            break;
                        }
                    }
                }
                catch { }

                if (looksLikeTun || hasFakeIpRange)
                    return $"{name} ({desc})";
            }
        }
        catch { }
        return null;
    }

    public sealed record ExternalSystemProxyConflict(bool HasConflict, string ProxyServer, bool IsReachable, string Summary);

    /// <summary>
    /// 纯逻辑判定外部系统代理冲突（可直接单元测试）：
    /// 若系统代理已启用且不指向本机 ownMixedPort，则探测目标端口可达性区分「失效死代理残留」与「活跃外部代理」。
    /// </summary>
    public static ExternalSystemProxyConflict EvaluateExternalSystemProxyConflict(
        bool proxyEnabled,
        string? proxyServer,
        int ownMixedPort,
        Func<string, int, bool> tcpProbe)
    {
        if (!proxyEnabled || string.IsNullOrWhiteSpace(proxyServer))
            return new ExternalSystemProxyConflict(false, "", false, "");

        var raw = proxyServer.Trim();
        if (ownMixedPort > 0 && WindowsSystemProxyService.MatchesExactLoopbackPort(raw, ownMixedPort))
            return new ExternalSystemProxyConflict(false, raw, true, "");

        var (host, port) = ParseFirstProxyEndpoint(raw);
        if (string.IsNullOrEmpty(host) || port is <= 0 or > 65535)
            return new ExternalSystemProxyConflict(true, raw, false, $"检测到异常的系统代理设置 ({raw})，可能导致部分软件无法联网。");

        bool reachable = false;
        try { reachable = tcpProbe(host, port); } catch { }

        return reachable
            ? new ExternalSystemProxyConflict(
                true,
                $"{host}:{port}",
                true,
                $"检测到另一运行中的外部系统代理 ({host}:{port})，与 TUN 同时启用会导致分流被外部代理劫持。")
            : new ExternalSystemProxyConflict(
                true,
                $"{host}:{port}",
                false,
                $"检测到失效的残留系统代理 ({host}:{port})，会导致 Chrome / Electron / 反重力 / ChatGPT 等软件无法联网。");
    }

    /// <summary>检测当前 Windows 系统代理是否存在外部活跃代理或崩溃残留死代理（只读检测，绝不擅自改动）。</summary>
    public static ExternalSystemProxyConflict DetectExternalSystemProxyConflict(int ownMixedPort)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key == null) return new ExternalSystemProxyConflict(false, "", false, "");
            int enabled = key.GetValue("ProxyEnable") is int i ? i : 0;
            string server = key.GetValue("ProxyServer")?.ToString() ?? "";
            return EvaluateExternalSystemProxyConflict(enabled == 1, server, ownMixedPort, ProbeTcpEndpointFast);
        }
        catch
        {
            return new ExternalSystemProxyConflict(false, "", false, "");
        }
    }

    /// <summary>
    /// 仅在用户明确点击清理且二次复核目标端口确实不可达时，安全关闭残留的死系统代理；
    /// 若外部代理端口正在监听运行，则拒绝关闭以保护用户正在使用的其他客户端。
    /// </summary>
    public static OperationResult ClearStaleExternalSystemProxyIfUnreachable(int ownMixedPort)
    {
        var check = DetectExternalSystemProxyConflict(ownMixedPort);
        if (!check.HasConflict)
            return OperationResult.Success("当前没有需要清理的外部系统代理残留。");
        if (check.IsReachable)
            return OperationResult.Fail($"外部代理 {check.ProxyServer} 当前仍在运行，已拒绝强制关闭以免影响您正在使用的客户端。请先在原客户端退出后再试。");

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: true);
            if (key == null) return OperationResult.Fail("无法打开 Windows 系统代理设置键。");
            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
            return OperationResult.Success($"已安全清理残留的失效系统代理 ({check.ProxyServer})。");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("清理失效系统代理失败", ex.Message);
        }
    }

    private static (string Host, int Port) ParseFirstProxyEndpoint(string raw)
    {
        // 支持 "127.0.0.1:7890"、"http://127.0.0.1:7890" 或 "http=127.0.0.1:7890;https=127.0.0.1:7890"
        var candidates = raw.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var entry in candidates)
        {
            var part = entry;
            int eq = part.IndexOf('=');
            if (eq >= 0) part = part[(eq + 1)..].Trim();
            if (part.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) part = part[7..];
            else if (part.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) part = part[8..];
            else if (part.StartsWith("socks=", StringComparison.OrdinalIgnoreCase)) part = part[6..];
            part = part.TrimEnd('/');

            int colon = part.LastIndexOf(':');
            if (colon > 0 && int.TryParse(part[(colon + 1)..], out int port))
                return (part[..colon].Trim('[', ']'), port);
        }
        return ("", 0);
    }

    private static bool ProbeTcpEndpointFast(string host, int port)
    {
        try
        {
            using var client = new TcpClient();
            var task = client.ConnectAsync(host, port);
            return task.Wait(300) && client.Connected;
        }
        catch { return false; }
    }

    private const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
    private const int INTERNET_OPTION_REFRESH = 37;

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
