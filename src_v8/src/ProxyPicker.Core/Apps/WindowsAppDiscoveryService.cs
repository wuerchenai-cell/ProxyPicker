using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Apps;

/// <summary>
/// 通用 Windows 应用发现与严谨多进程归组引擎（根治 P1-11、P1-12、P2-01、P2-08）：
/// - 取消松散关键字合并（彻底修复 alpha.exe 误并同目录 web-editor.exe）；仅在严格相同有效 ProductName 或严格 <MainStem>Helper/Crash/Updater 时合并；
/// - FindMatchingItemForConnection 在连接提供 ProcessPath 时严格只按完整路径匹配，绝不将 D:\other\node.exe 错归给 C:\Lab\node.exe；
/// - 保留每款应用所有观测出口的计数字典 ObservedChainCounts，不以最后一条连接覆盖；
/// - 元数据缓存以 (FullPath, LastWriteTimeUtcTicks, Length) 为键并设上限，防止原位升级后缓存过期。
/// </summary>
public sealed class WindowsAppDiscoveryService
{
    private static readonly HashSet<string> SystemNoiseExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "idle", "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe", "sihost.exe",
        "taskhostw.exe", "ctfmon.exe", "conhost.exe", "dllhost.exe", "runtimebroker.exe",
        "searchindexer.exe", "searchhost.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
        "textinputhost.exe", "lockapp.exe", "audiodg.exe", "spoolsv.exe", "wmiprvse.exe",
        "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe", "smartscreen.exe",
        "backgroundtaskhost.exe", "applicationframehost.exe", "systemsettings.exe",
        "proxypicker.exe", "mihomo.exe", "explorer.exe"
    };

    private static readonly HashSet<string> SharedRuntimes = new(StringComparer.OrdinalIgnoreCase)
    {
        "java.exe", "javaw.exe", "python.exe", "pythonw.exe", "node.exe",
        "powershell.exe", "pwsh.exe", "cmd.exe", "dotnet.exe", "wsl.exe", "bash.exe"
    };

    private static readonly HashSet<string> GenericProductNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft® windows® operating system", "windows operating system", "electron", "chromium", "application"
    };

    private readonly Func<string, string>? _iconProvider;
    private readonly ConcurrentDictionary<string, (string DisplayName, string ProductName)> _metaCache = new(StringComparer.OrdinalIgnoreCase);
    private List<(string Name, string ExeName, string FullPath)>? _installedAppsCache;
    private DateTime _installedCacheTimeUtc = DateTime.MinValue;

    public WindowsAppDiscoveryService(Func<string, string>? iconProvider = null)
    {
        _iconProvider = iconProvider;
    }

    public List<DiscoveredAppItem> DiscoverApps(
        List<AppRuleEntry> savedRules,
        List<LiveConnectionItem>? liveConnections = null)
    {
        var liveProcs = CaptureRunningUserProcesses();
        var grouped = new Dictionary<string, DiscoveredAppItem>(StringComparer.OrdinalIgnoreCase);

        // 1. 按规范化完整路径聚合正在运行的同路径多进程
        foreach (var proc in liveProcs)
        {
            string key = !string.IsNullOrWhiteSpace(proc.FullPath)
                ? proc.FullPath.ToLowerInvariant()
                : proc.ExeName.ToLowerInvariant();

            if (!grouped.TryGetValue(key, out var item))
            {
                var (displayName, _) = ReadExecutableDisplayMeta(proc.FullPath, proc.ExeName);
                item = new DiscoveredAppItem
                {
                    AppKey = key,
                    DisplayName = displayName,
                    ExeName = proc.ExeName,
                    FullPath = proc.FullPath,
                    InstallDir = GetSafeDirectory(proc.FullPath),
                    IconDataUrl = ResolveIcon(proc.FullPath),
                    IsRunning = true
                };
                grouped[key] = item;
            }

            item.ProcessCount++;
            item.MemoryBytes += proc.MemoryBytes;
            item.Processes.Add(proc);
        }

        // 2. 严格同产品归组（杜绝同目录独立工具误合并）
        MergeSameAppSubExecutables(grouped);

        // 3. 合并已保存规则（完整透传 SavedAssociatedProcesses，避免未运行子进程丢失）
        foreach (var rule in savedRules)
        {
            var matched = FindBestMatchingItem(grouped.Values, rule);
            if (matched == null)
            {
                string normPath = NormalizeWinPath(rule.FullPath);
                string key = !string.IsNullOrWhiteSpace(normPath)
                    ? normPath.ToLowerInvariant()
                    : rule.ExeName.ToLowerInvariant();
                var item = new DiscoveredAppItem
                {
                    AppKey = key,
                    DisplayName = string.IsNullOrWhiteSpace(rule.AppName) ? Path.GetFileNameWithoutExtension(rule.ExeName) : rule.AppName,
                    ExeName = rule.ExeName,
                    FullPath = normPath,
                    InstallDir = GetSafeDirectory(normPath),
                    IconDataUrl = File.Exists(normPath) ? ResolveIcon(normPath) : "",
                    IsRunning = false
                };
                grouped[key] = item;
                matched = item;
            }

            matched.RuleId = rule.Id;
            matched.Policy = rule.Enabled ? rule.Policy : AppRoutingPolicy.FollowDefault;
            matched.TargetProxy = rule.TargetProxy;
            matched.FixedIpId = rule.FixedIpId;
            matched.MatchByFullPath = rule.MatchByFullPath;
            matched.Favorite = rule.Favorite;
            matched.SavedAssociatedProcesses = new List<string>(rule.AssociatedProcesses);
        }

        // 4. 补充已安装桌面软件
        var installed = GetInstalledAppsCached();
        foreach (var app in installed)
        {
            string normPath = NormalizeWinPath(app.FullPath);
            string key = normPath.ToLowerInvariant();
            if (grouped.ContainsKey(key)) continue;
            if (grouped.Values.Any(g => string.Equals(g.FullPath, normPath, StringComparison.OrdinalIgnoreCase)))
                continue;

            grouped[key] = new DiscoveredAppItem
            {
                AppKey = key,
                DisplayName = app.Name,
                ExeName = app.ExeName,
                FullPath = normPath,
                InstallDir = GetSafeDirectory(normPath),
                IconDataUrl = ResolveIcon(normPath),
                IsRunning = false
            };
        }

        // 5. 聚合 Mihomo 实时连接（严格路径隔离 + 多出口计数汇总）
        if (liveConnections != null && liveConnections.Count > 0)
        {
            foreach (var conn in liveConnections)
            {
                if (string.IsNullOrWhiteSpace(conn.Process) && string.IsNullOrWhiteSpace(conn.ProcessPath))
                    continue;

                var target = FindMatchingItemForConnection(grouped.Values, conn);
                if (target != null)
                {
                    target.ActiveConnections++;
                    target.UpSpeedBytes += conn.Upload;
                    target.DownSpeedBytes += conn.Download;
                    if (conn.Chains.Count > 0)
                    {
                        var chainLabel = string.Join(" → ", Enumerable.Reverse(conn.Chains));
                        target.ObservedChainCounts[chainLabel] =
                            target.ObservedChainCounts.TryGetValue(chainLabel, out var cnt) ? cnt + 1 : 1;
                    }
                }
            }

            foreach (var item in grouped.Values)
            {
                if (item.ObservedChainCounts.Count == 1)
                {
                    item.LastObservedChain = item.ObservedChainCounts.Keys.First();
                }
                else if (item.ObservedChainCounts.Count > 1)
                {
                    item.LastObservedChain = string.Join(" / ",
                        item.ObservedChainCounts
                            .OrderByDescending(kv => kv.Value)
                            .Select(kv => $"{kv.Key} ({kv.Value})"));
                }
            }
        }

        // 6. 检测同名不同路径冲突
        var exeCounts = grouped.Values
            .GroupBy(x => x.ExeName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        foreach (var item in grouped.Values)
        {
            if (exeCounts.TryGetValue(item.ExeName, out var cnt) && cnt > 1)
                item.HasSameNameConflict = true;
        }

        // 7. 智能排序：收藏 > 已设分流策略 > 有活跃连接 > 正在运行且有桌面主窗口 > 正在运行且有图标路径 > 已安装桌面软件 > 其他后台进程
        return grouped.Values
            .OrderByDescending(x => x.Favorite)
            .ThenByDescending(x => x.Policy != AppRoutingPolicy.FollowDefault)
            .ThenByDescending(x => x.ActiveConnections > 0)
            .ThenByDescending(x => x.IsRunning && x.Processes.Any(p => !string.IsNullOrWhiteSpace(p.WindowTitle)))
            .ThenByDescending(x => x.IsRunning && !string.IsNullOrWhiteSpace(x.FullPath) && !string.IsNullOrWhiteSpace(x.IconDataUrl))
            .ThenByDescending(x => !x.IsRunning && !string.IsNullOrWhiteSpace(x.IconDataUrl))
            .ThenByDescending(x => x.IsRunning)
            .ThenByDescending(x => x.MemoryBytes)
            .ThenBy(x => x.DisplayName, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
    }

    public DiscoveredAppItem? InspectProcessById(int pid)
    {
        if (pid <= 4) return null;
        try
        {
            using var p = Process.GetProcessById(pid);
            var fullPath = NormalizeWinPath(TryGetProcessPath(p));
            var exeName = !string.IsNullOrWhiteSpace(fullPath)
                ? Path.GetFileName(fullPath)
                : (p.ProcessName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? p.ProcessName : p.ProcessName + ".exe");
            var (displayName, _) = ReadExecutableDisplayMeta(fullPath, exeName);
            return new DiscoveredAppItem
            {
                AppKey = !string.IsNullOrWhiteSpace(fullPath) ? fullPath.ToLowerInvariant() : exeName.ToLowerInvariant(),
                DisplayName = displayName,
                ExeName = exeName,
                FullPath = fullPath,
                InstallDir = GetSafeDirectory(fullPath),
                IconDataUrl = ResolveIcon(fullPath),
                IsRunning = true,
                ProcessCount = 1
            };
        }
        catch { return null; }
    }

    public DiscoveredAppItem InspectExecutableFile(string fullPath)
    {
        var normPath = NormalizeWinPath(fullPath);
        var exeName = Path.GetFileName(normPath);
        var (displayName, _) = ReadExecutableDisplayMeta(normPath, exeName);
        return new DiscoveredAppItem
        {
            AppKey = normPath.ToLowerInvariant(),
            DisplayName = displayName,
            ExeName = exeName,
            FullPath = normPath,
            InstallDir = GetSafeDirectory(normPath),
            IconDataUrl = ResolveIcon(normPath),
            IsRunning = false
        };
    }

    private List<ProcessMemberItem> CaptureRunningUserProcesses()
    {
        var list = new List<ProcessMemberItem>();
        Process[] procs;
        try { procs = Process.GetProcesses(); }
        catch { return list; }

        foreach (var p in procs)
        {
            try
            {
                if (p.Id <= 4) continue;
                var rawName = p.ProcessName ?? "";
                var exeName = rawName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? rawName : rawName + ".exe";
                if (SystemNoiseExes.Contains(exeName)) continue;

                string fullPath = NormalizeWinPath(TryGetProcessPath(p));
                if (!string.IsNullOrEmpty(fullPath))
                {
                    var lower = fullPath.ToLowerInvariant();
                    if (lower.Contains(@"\windows\system32\") && string.IsNullOrWhiteSpace(SafeWindowTitle(p)) && !SharedRuntimes.Contains(exeName))
                        continue;
                }

                long mem = 0;
                try { mem = p.WorkingSet64; } catch { }

                list.Add(new ProcessMemberItem
                {
                    Pid = p.Id,
                    ExeName = !string.IsNullOrEmpty(fullPath) ? Path.GetFileName(fullPath) : exeName,
                    FullPath = fullPath,
                    MemoryBytes = mem,
                    WindowTitle = SafeWindowTitle(p)
                });
            }
            catch { }
            finally { p.Dispose(); }
        }
        return list;
    }

    /// <summary>
    /// 严谨同应用子进程归组（根治 P1-11）：
    /// 必须满足【相同有效 ProductName】或【严格以主程序名为前缀的附属助手如 AppHelper / AppCrashHandler / AppUpdater】，
    /// 绝不因为某独立工具文件名包含 "web" / "service" 而将其误并入同目录的另一个软件！
    /// </summary>
    private void MergeSameAppSubExecutables(Dictionary<string, DiscoveredAppItem> grouped)
    {
        var byDir = grouped.Values
            .Where(a => !string.IsNullOrWhiteSpace(a.InstallDir) &&
                        !SharedRuntimes.Contains(a.ExeName) &&
                        IsDedicatedAppDirectory(a.InstallDir))
            .GroupBy(a => a.InstallDir, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1)
            .ToList();

        foreach (var dirGroup in byDir)
        {
            var items = dirGroup.ToList();
            var primary = items
                .OrderByDescending(i => i.Processes.Any(p => !string.IsNullOrWhiteSpace(p.WindowTitle)))
                .ThenBy(i => IsExplicitHelperSuffix(Path.GetFileNameWithoutExtension(i.ExeName)) ? 1 : 0)
                .ThenByDescending(i => i.MemoryBytes)
                .First();

            var (_, primaryProduct) = ReadExecutableDisplayMeta(primary.FullPath, primary.ExeName);
            bool hasReliableProduct = !string.IsNullOrWhiteSpace(primaryProduct) && !GenericProductNames.Contains(primaryProduct);
            var primaryStem = Path.GetFileNameWithoutExtension(primary.ExeName);

            foreach (var sub in items)
            {
                if (ReferenceEquals(sub, primary)) continue;
                if (SharedRuntimes.Contains(sub.ExeName)) continue;

                var (_, subProduct) = ReadExecutableDisplayMeta(sub.FullPath, sub.ExeName);
                bool sameReliableProduct = hasReliableProduct &&
                                           !string.IsNullOrWhiteSpace(subProduct) &&
                                           string.Equals(primaryProduct, subProduct, StringComparison.OrdinalIgnoreCase);

                var subStem = Path.GetFileNameWithoutExtension(sub.ExeName);
                bool strictPrefixedHelper = primaryStem.Length >= 3 &&
                                            subStem.StartsWith(primaryStem, StringComparison.OrdinalIgnoreCase) &&
                                            subStem.Length > primaryStem.Length &&
                                            IsExplicitHelperSuffix(subStem[primaryStem.Length..]);

                if (sameReliableProduct || strictPrefixedHelper)
                {
                    primary.ProcessCount += sub.ProcessCount;
                    primary.MemoryBytes += sub.MemoryBytes;
                    primary.Processes.AddRange(sub.Processes);
                    grouped.Remove(sub.AppKey);
                }
            }
        }
    }

    private static bool IsExplicitHelperSuffix(string suffix)
    {
        var s = (suffix ?? "").TrimStart('-', '_', '.', ' ').ToLowerInvariant();
        return s is "helper" or "crashhandler" or "crashpad" or "updater" or "update" or "appex" or "renderer" or "gpu" or "broker" or "agent" or "daemon";
    }

    private static bool IsDedicatedAppDirectory(string dir)
    {
        var normalized = dir.TrimEnd('\\').ToLowerInvariant();
        if (normalized.EndsWith(@"\windows") || normalized.EndsWith(@"\system32") ||
            normalized.EndsWith(@"\syswow64") || normalized.EndsWith(@"\program files") ||
            normalized.EndsWith(@"\program files (x86)") || normalized.EndsWith(@"\appdata\local") ||
            normalized.EndsWith(@"\appdata\roaming") || normalized.EndsWith(@"\desktop") ||
            normalized.EndsWith(@"\downloads") || normalized.EndsWith(@"\tools") ||
            normalized.EndsWith(@"\bin"))
            return false;
        return normalized.Count(c => c == '\\') >= 2;
    }

    private static DiscoveredAppItem? FindBestMatchingItem(IEnumerable<DiscoveredAppItem> items, AppRuleEntry rule)
    {
        string normPath = NormalizeWinPath(rule.FullPath);
        if (!string.IsNullOrWhiteSpace(normPath))
        {
            var exact = items.FirstOrDefault(i =>
                string.Equals(i.FullPath, normPath, StringComparison.OrdinalIgnoreCase) ||
                i.Processes.Any(p => string.Equals(p.FullPath, normPath, StringComparison.OrdinalIgnoreCase)));
            if (exact != null) return exact;
        }
        if (!rule.MatchByFullPath && !string.IsNullOrWhiteSpace(rule.ExeName))
        {
            return items.FirstOrDefault(i =>
                string.Equals(i.ExeName, rule.ExeName, StringComparison.OrdinalIgnoreCase));
        }
        return null;
    }

    /// <summary>
    /// 严谨连接归属匹配（根治 P1-11）：
    /// 如果连接已上报 ProcessPath，只做精确路径匹配！路径对不上绝不回退按 Process 文件名错配给另一个目录的同名软件！
    /// </summary>
    private static DiscoveredAppItem? FindMatchingItemForConnection(IEnumerable<DiscoveredAppItem> items, LiveConnectionItem conn)
    {
        var connPath = NormalizeWinPath(conn.ProcessPath);
        if (!string.IsNullOrWhiteSpace(connPath))
        {
            return items.FirstOrDefault(i =>
                string.Equals(i.FullPath, connPath, StringComparison.OrdinalIgnoreCase) ||
                i.Processes.Any(p => string.Equals(p.FullPath, connPath, StringComparison.OrdinalIgnoreCase)));
        }

        if (!string.IsNullOrWhiteSpace(conn.Process))
        {
            var procName = Path.GetFileName(conn.Process);
            var candidates = items.Where(i =>
                string.Equals(i.ExeName, procName, StringComparison.OrdinalIgnoreCase) ||
                i.Processes.Any(p => string.Equals(p.ExeName, procName, StringComparison.OrdinalIgnoreCase))).ToList();
            // 仅当全局唯一同名程序时才按文件名归属，存在多路径同名冲突时不盲目归属
            return candidates.Count == 1 ? candidates[0] : null;
        }
        return null;
    }

    private List<(string Name, string ExeName, string FullPath)> GetInstalledAppsCached()
    {
        if (_installedAppsCache != null && (DateTime.UtcNow - _installedCacheTimeUtc) < TimeSpan.FromMinutes(5))
            return _installedAppsCache;

        var results = new List<(string Name, string ExeName, string FullPath)>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        string[] uninstallKeys =
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        };

        void ScanRoot(RegistryKey root)
        {
            foreach (var subPath in uninstallKeys)
            {
                try
                {
                    using var baseKey = root.OpenSubKey(subPath, false);
                    if (baseKey == null) continue;
                    foreach (var name in baseKey.GetSubKeyNames())
                    {
                        try
                        {
                            using var appKey = baseKey.OpenSubKey(name, false);
                            if (appKey == null) continue;
                            var displayName = appKey.GetValue("DisplayName")?.ToString()?.Trim() ?? "";
                            if (string.IsNullOrWhiteSpace(displayName)) continue;

                            var exePath = ExtractExeFromRegistryApp(appKey);
                            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) continue;
                            var exeName = Path.GetFileName(exePath);
                            if (SystemNoiseExes.Contains(exeName) ||
                                exeName.Contains("unins", StringComparison.OrdinalIgnoreCase) ||
                                exeName.Contains("setup", StringComparison.OrdinalIgnoreCase))
                                continue;

                            if (seenPaths.Add(exePath))
                                results.Add((displayName, exeName, exePath));
                        }
                        catch { }
                    }
                }
                catch { }
            }
        }

        ScanRoot(Registry.CurrentUser);
        ScanRoot(Registry.LocalMachine);

        _installedAppsCache = results.Take(250).ToList();
        _installedCacheTimeUtc = DateTime.UtcNow;
        return _installedAppsCache;
    }

    private static string ExtractExeFromRegistryApp(RegistryKey key)
    {
        var icon = key.GetValue("DisplayIcon")?.ToString()?.Trim() ?? "";
        if (!string.IsNullOrWhiteSpace(icon))
        {
            var cleaned = icon.Split(',')[0].Trim().Trim('"');
            if (cleaned.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(cleaned))
                return cleaned;
        }
        return "";
    }

    private (string DisplayName, string ProductName) ReadExecutableDisplayMeta(string fullPath, string exeName)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || !File.Exists(fullPath))
            return (Path.GetFileNameWithoutExtension(exeName), "");

        string cacheKey = fullPath;
        try
        {
            var fi = new FileInfo(fullPath);
            cacheKey = $"{fullPath}|{fi.LastWriteTimeUtc.Ticks}|{fi.Length}";
        }
        catch { }

        if (_metaCache.Count > 512) _metaCache.Clear();

        return _metaCache.GetOrAdd(cacheKey, _ =>
        {
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(fullPath);
                var desc = (vi.FileDescription ?? "").Trim();
                var prod = (vi.ProductName ?? "").Trim();
                string best = !string.IsNullOrWhiteSpace(desc) && desc.Length <= 42
                    ? desc
                    : (!string.IsNullOrWhiteSpace(prod) && prod.Length <= 42
                        ? prod
                        : Path.GetFileNameWithoutExtension(fullPath));
                return (best, prod);
            }
            catch
            {
                return (Path.GetFileNameWithoutExtension(fullPath), "");
            }
        });
    }

    private string ResolveIcon(string fullPath)
    {
        if (_iconProvider == null || string.IsNullOrWhiteSpace(fullPath)) return "";
        try { return _iconProvider(fullPath) ?? ""; }
        catch { return ""; }
    }

    public static string NormalizeWinPath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        return raw.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
    }

    private static string GetSafeDirectory(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return "";
        try { return Path.GetDirectoryName(fullPath) ?? ""; }
        catch { return ""; }
    }

    private static string SafeWindowTitle(Process p)
    {
        try { return p.MainWindowTitle ?? ""; }
        catch { return ""; }
    }

    private static string TryGetProcessPath(Process p)
    {
        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = OpenProcess(0x1000, false, p.Id);
            if (hProc == IntPtr.Zero) return "";
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageName(hProc, 0, sb, ref size))
                return sb.ToString(0, size);
            return "";
        }
        catch { return ""; }
        finally
        {
            if (hProc != IntPtr.Zero) CloseHandle(hProc);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
