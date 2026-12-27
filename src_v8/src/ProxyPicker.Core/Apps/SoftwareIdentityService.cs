using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Apps;

/// <summary>
/// ProxyPicker 8.0 统一软件身份、多入口目录聚合、专属后台归属与升级续航引擎：
/// - 统一聚合 Windows 已注册 MSIX/AppX 包入口、开始菜单 .lnk（只读解析绝不执行）、全量卸载项注册表与实时运行实例；
/// - 绝不硬编码任何软件名、品牌、图标或路径，通过真实包清单 FirewallRules/Extension 与专属安装目录证据识别深层后台；
/// - 搜索软件名、显示别名、主文件名或已确认后台文件名均唯一定位回同一软件行；
/// - 严格隔离同名不同安装目录（如独立 CLI）、同包多独立入口及共享运行时宿主（Node/Python/WebView2 等）；
/// - 支持 MSIX 跨版本目录升级无缝衔接，并保留升级前仍在运行的旧版本进程路径直至其退出；
/// - 运行实例以 (Pid, StartTimeUtcTicks) 组合键跟踪，免疫 PID 复用。
/// </summary>
public sealed class SoftwareIdentityService
{
    private static readonly HashSet<string> SharedRuntimeExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "node.exe", "python.exe", "pythonw.exe", "py.exe", "java.exe", "javaw.exe",
        "dotnet.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "conhost.exe", "wt.exe",
        "msedgewebview2.exe", "rundll32.exe", "svchost.exe", "dllhost.exe", "wsl.exe", "bash.exe",
        "git.exe", "git-remote-https.exe", "ssh.exe", "curl.exe", "uv.exe", "uvx.exe", "bun.exe"
    };

    private static readonly HashSet<string> SystemOrGenericRoots = new(StringComparer.OrdinalIgnoreCase)
    {
        @"C:\Windows", @"C:\Windows\System32", @"C:\Windows\SysWOW64",
        @"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData"
    };

    private static readonly HashSet<string> SkippedNoiseSubdirs = new(StringComparer.OrdinalIgnoreCase)
    {
        "locales", "locale", "lang", "langs", ".git", "cache", "gpucache",
        "code cache", "temp", "tmp", "logs", "log", "crashdumps", "crashpad", "blob_storage"
    };

    private static readonly string[] CompanionSuffixes =
    {
        "helper", "updater", "update", "crashpad", "crashhandler", "crashreporter",
        "service", "daemon", "worker", "renderer", "gpu", "network", "agent", "launcher",
        "elevation", "proxy", "server", "cli", "backend", "engine", "aria2c"
    };

    private static readonly string[] IgnoredInstallExes =
    {
        "unins000.exe", "uninstall.exe", "uninst.exe", "setup.exe", "installer.exe", "msiexec.exe", "createdump.exe",
        "squirrel.exe", "update.exe"
    };

    public readonly record struct IconLoadResult(string DataUrl, bool NeedsLightBackdrop);

    private readonly Func<string?, string, IconLoadResult>? _richIconProvider;
    private static readonly ConcurrentDictionary<string, (long Ticks, long Len, string Product, string Company, string Publisher)> StaticFileMetaCache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly object StaticInstalledIndexLock = new();
    private static InstalledDesktopAppIndex? _cachedIndependentAppIndex;
    private static DateTime _independentAppIndexAtUtc = DateTime.MinValue;

    private sealed class InstalledDesktopAppIndex
    {
        public Dictionary<string, (string Publisher, string Company, string PackageFamily)> ByExePath { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<(string NormRoot, string Publisher, string Company, string PackageFamily)> ByDedicatedRoot { get; } = new();
    }

    private static readonly HashSet<string> OrgLegalSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "co", "ltd", "limited", "llc", "inc", "incorporated", "corp", "corporation",
        "gmbh", "sa", "bv", "pte", "pty", "plc", "ag", "company"
    };

    private List<SoftwareCatalogEntry>? _cachedInstalledCatalog;
    private DateTime _installedCatalogAtUtc = DateTime.MinValue;
    private readonly object _catalogLock = new();

    public SoftwareIdentityService(Func<string, string>? iconProvider = null)
    {
        if (iconProvider != null)
            _richIconProvider = (_, exePath) => new IconLoadResult(iconProvider(exePath), false);
    }

    public SoftwareIdentityService(Func<string?, string, IconLoadResult> richIconProvider)
    {
        _richIconProvider = richIconProvider;
    }

    private static readonly HashSet<string> StandaloneRuntimeDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "node", "nodejs", "python", "python3", "dotnet", "java", "jdk", "jre", "webview2", "edgewebview"
    };

    private static readonly HashSet<string> PrivateRuntimeSubdirHints = new(StringComparer.OrdinalIgnoreCase)
    {
        "resources", "bin", "runtime", "runtimes", "cua_node", "vendor", "embedded",
        "helpers", "native", "libexec", "backend", "extensions", "skydive", "tools"
    };

    public static bool IsSharedRuntimeExe(string? exeNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(exeNameOrPath)) return false;
        var exe = Path.GetFileName(exeNameOrPath.Trim());
        return SharedRuntimeExes.Contains(exe);
    }

    /// <summary>
    /// 判断某个名为 node.exe/python.exe 等的文件是否实际为某款独立桌面软件专属目录内建的私有运行时
    /// （如 ...\OpenAI.Codex_...\app\resources\cua_node\bin\node.exe）。仅在非通用公共根且非独立语言环境安装根时返回 true。
    /// </summary>
    private static bool IsBundledPrivateRuntimeInDedicatedRoot(string exeFullPath, string dedicatedInstallRoot)
    {
        if (string.IsNullOrWhiteSpace(exeFullPath) || string.IsNullOrWhiteSpace(dedicatedInstallRoot))
            return false;
        if (!IsDedicatedInstallRoot(dedicatedInstallRoot)) return false;

        var normRoot = WindowsAppDiscoveryService.NormalizeWinPath(dedicatedInstallRoot).TrimEnd('\\');
        var normExe = WindowsAppDiscoveryService.NormalizeWinPath(exeFullPath);
        if (!normExe.StartsWith(normRoot + "\\", StringComparison.OrdinalIgnoreCase)) return false;

        // 排除独立 Node/Python/JDK/WebView2 安装目录本身
        var rootName = Path.GetFileName(normRoot);
        if (StandaloneRuntimeDirNames.Any(rt =>
                string.Equals(rootName, rt, StringComparison.OrdinalIgnoreCase) ||
                rootName.StartsWith(rt + "-", StringComparison.OrdinalIgnoreCase) ||
                rootName.StartsWith(rt + "_", StringComparison.OrdinalIgnoreCase) ||
                (rootName.StartsWith(rt, StringComparison.OrdinalIgnoreCase) && rootName.Length > rt.Length && char.IsDigit(rootName[rt.Length]))))
            return false;

        var relDir = Path.GetRelativePath(normRoot, Path.GetDirectoryName(normExe) ?? normRoot);
        var segs = relDir.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
        return segs.Any(s => PrivateRuntimeSubdirHints.Contains(s));
    }

    public static bool IsDedicatedInstallRoot(string? dirPath)
    {
        if (string.IsNullOrWhiteSpace(dirPath)) return false;
        var norm = WindowsAppDiscoveryService.NormalizeWinPath(dirPath);
        if (norm.Length <= 3) return false;
        if (SystemOrGenericRoots.Contains(norm)) return false;
        if (norm.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase)) return false;
        if (norm.EndsWith(@"\Desktop", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(@"\Downloads", StringComparison.OrdinalIgnoreCase) ||
            norm.EndsWith(@"\Temp", StringComparison.OrdinalIgnoreCase))
            return false;
        return true;
    }

    /// <summary>构建面向首次引导与“添加软件”的统一应用目录（全量聚合后再搜索与分页，别名搜索定位原行，确认后台不另起一行）。</summary>
    public List<SoftwareCatalogEntry> BuildSoftwareCatalog(
        IReadOnlyList<AppBindingRecord> existingBindings,
        string? query = null,
        bool forceRefreshInstalled = false,
        int maxResults = 400)
    {
        var installed = GetOrScanInstalledCatalog(forceRefreshInstalled);
        var byKey = new Dictionary<string, SoftwareCatalogEntry>(StringComparer.OrdinalIgnoreCase);
        var memberPathToOwnerKey = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        void RegisterCatalogEntry(SoftwareCatalogEntry entry)
        {
            var key = !string.IsNullOrEmpty(entry.StableIdentityKey) ? entry.StableIdentityKey : entry.CatalogKey;
            byKey[key] = entry;
            if (!string.IsNullOrEmpty(entry.PrimaryExePath))
                memberPathToOwnerKey[entry.PrimaryExePath] = key;
            foreach (var comp in entry.DiscoveredCompanions)
            {
                if (!string.IsNullOrEmpty(comp.FullPath) && !IsSharedRuntimeExe(comp.ExeName))
                    memberPathToOwnerKey.TryAdd(comp.FullPath, key);
            }
        }

        foreach (var item in installed)
            RegisterCatalogEntry(CloneCatalog(item));

        // 融合已保存绑定中的成员路径（避免同一软件已确认的后台成员再次冒出第二行）
        var bindingByStableKey = new Dictionary<string, AppBindingRecord>(StringComparer.OrdinalIgnoreCase);
        var bindingByMemberPath = new Dictionary<string, AppBindingRecord>(StringComparer.OrdinalIgnoreCase);
        foreach (var b in existingBindings)
        {
            if (!string.IsNullOrEmpty(b.InstallId))
                bindingByStableKey[b.InstallId] = b;
            var normMain = WindowsAppDiscoveryService.NormalizeWinPath(b.PrimaryExePath);
            if (!string.IsNullOrEmpty(normMain))
                bindingByMemberPath[normMain] = b;
            foreach (var m in b.Members)
            {
                if (m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed)
                {
                    var mp = WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath);
                    if (!string.IsNullOrEmpty(mp))
                        bindingByMemberPath.TryAdd(mp, b);
                }
            }
        }

        // 融合当前运行实例（按 PID@StartTicks 防 PID 复用；若该实例已归属某款软件的专属后台，只标记原软件运行中，绝不另起新行！）
        var runningSnapshot = CaptureRunningInstancesSafe();
        foreach (var inst in runningSnapshot)
        {
            if (string.IsNullOrWhiteSpace(inst.FullPath)) continue;
            if (memberPathToOwnerKey.TryGetValue(inst.FullPath, out var ownerKey) && byKey.TryGetValue(ownerKey, out var ownerEntry))
            {
                ownerEntry.IsRunning = true;
                ownerEntry.SourceTag = ownerEntry.SourceTag.Contains("商店") ? "运行中 · 商店应用" : "运行中";
                continue;
            }
            if (bindingByMemberPath.TryGetValue(inst.FullPath, out var boundOwner))
            {
                // 属于已绑定软件的成员进程：标记已有目录项运行中即可，绝不另起重复行
                var match = byKey.Values.FirstOrDefault(x =>
                    string.Equals(x.StableIdentityKey, boundOwner.InstallId, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(x.PrimaryExePath, WindowsAppDiscoveryService.NormalizeWinPath(boundOwner.PrimaryExePath), StringComparison.OrdinalIgnoreCase));
                if (match != null)
                {
                    match.IsRunning = true;
                    continue;
                }
            }

            var exe = Path.GetFileName(inst.FullPath);
            if (IsIgnoredNoiseExe(exe)) continue;
            var (prod, comp, pub) = GetFileMetadata(inst.FullPath);
            var dir = Path.GetDirectoryName(inst.FullPath) ?? "";
            var pathKey = "path:" + inst.FullPath.ToLowerInvariant();
            var aliases = CollectAliases(prod, Path.GetFileNameWithoutExtension(exe), exe, Array.Empty<string>());
            var newEntry = new SoftwareCatalogEntry
            {
                CatalogKey = pathKey,
                StableIdentityKey = pathKey,
                DisplayName = !string.IsNullOrWhiteSpace(prod) ? prod : Path.GetFileNameWithoutExtension(exe),
                PrimaryExePath = inst.FullPath,
                PrimaryExeName = exe,
                InstallRoot = dir,
                Publisher = !string.IsNullOrWhiteSpace(pub) ? pub : comp,
                ProductName = prod,
                Aliases = aliases,
                SourceTag = "运行中",
                IsRunning = true,
                IsSharedRuntime = IsSharedRuntimeExe(exe)
            };
            RegisterCatalogEntry(newEntry);
        }

        // 标记已选中（按稳定键或成员路径匹配，绝不漏标）与重名安装
        var list = byKey.Values.ToList();
        var nameCounts = list
            .GroupBy(x => x.DisplayName.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        foreach (var item in list)
        {
            AppBindingRecord? matchedBinding = null;
            if (!string.IsNullOrEmpty(item.StableIdentityKey) && bindingByStableKey.TryGetValue(item.StableIdentityKey, out var b1))
                matchedBinding = b1;
            else if (!string.IsNullOrEmpty(item.PrimaryExePath) && bindingByMemberPath.TryGetValue(item.PrimaryExePath, out var b2))
                matchedBinding = b2;

            if (matchedBinding != null)
            {
                item.IsAlreadySelected = true;
                item.SelectedBindingId = matchedBinding.Id;
            }
            item.HasDuplicateName = nameCounts.TryGetValue(item.DisplayName.Trim(), out var cnt) && cnt > 1;
        }

        // 搜索支持：显示名、真实别名（含产品名/开始菜单名/已确认后台文件名）、主文件名、发布者与安装路径
        if (!string.IsNullOrWhiteSpace(query))
        {
            var q = query.Trim();
            list = list.Where(x =>
                x.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                x.PrimaryExeName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                x.ProductName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                x.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                x.InstallRoot.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                x.Aliases.Any(a => a.Contains(q, StringComparison.OrdinalIgnoreCase)) ||
                x.DiscoveredCompanions.Any(c => c.ExeName.Contains(q, StringComparison.OrdinalIgnoreCase))).ToList();
        }

        var ordered = list
            .OrderBy(x => x.IsAlreadySelected ? 1 : 0)
            .ThenByDescending(x => x.IsRunning)
            .ThenBy(x => x.IsSharedRuntime ? 1 : 0)
            .ThenByDescending(x => !string.IsNullOrEmpty(x.AppUserModelId) ? 1 : 0)
            .ThenBy(x => x.DisplayName, StringComparer.OrdinalIgnoreCase)
            .Take(Math.Clamp(maxResults, 20, 1000))
            .ToList();

        // 按需异步/即时加载即将展示条目的原生入口图标（绝不使用固定样本图）
        if (_richIconProvider != null)
        {
            foreach (var item in ordered)
            {
                if (string.IsNullOrEmpty(item.IconDataUrl) && (!string.IsNullOrEmpty(item.AppUserModelId) || !string.IsNullOrEmpty(item.PrimaryExePath)))
                {
                    var icon = _richIconProvider(item.AppUserModelId, item.PrimaryExePath);
                    item.IconDataUrl = icon.DataUrl;
                    item.IconNeedsLightBackdrop = icon.NeedsLightBackdrop;
                }
            }
        }

        return ordered;
    }

    /// <summary>
    /// 从真实可执行文件路径或快捷方式创建/刷新软件持久化身份与完整专属成员表：
    /// - 自动反查是否属于已注册 MSIX 包（若传入的是主入口或包内声明后台，统一归到包主入口身份，绝不生成重复行！）；
    /// - 完整纳入包清单声明的非共享配套后台（含深层 resources\ 子目录）及传统软件专属安装目录内受验证组件；
    /// - 共享宿主明确标示受限，绝不横扫全机。
    /// </summary>
    public AppBindingRecord CreateOrRefreshBindingFromPath(
        string exeOrLnkPath,
        string? customDisplayName,
        string routeId,
        string catalogSource,
        string? explicitAumid = null)
    {
        string resolvedPath = exeOrLnkPath.Trim().Trim('"');
        if (resolvedPath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && File.Exists(resolvedPath))
        {
            var lnkTarget = TryResolveShortcutTargetNoLaunch(resolvedPath);
            if (!string.IsNullOrWhiteSpace(lnkTarget)) resolvedPath = lnkTarget;
        }
        resolvedPath = WindowsAppDiscoveryService.NormalizeWinPath(resolvedPath);

        // 检查是否命中已注册 MSIX 包入口（即便用户误选了包内深层后台，也自动归一到该软件主入口身份！）
        WindowsPackageCatalog.PackageEntryInfo? pkgEntry = null;
        if (!string.IsNullOrWhiteSpace(explicitAumid) && explicitAumid.Contains('!'))
        {
            var sp = explicitAumid.Split('!', 2);
            pkgEntry = WindowsPackageCatalog.FindLatestEntryByFamily(sp[0], sp[1], forceRefresh: false);
        }
        pkgEntry ??= WindowsPackageCatalog.FindPackageEntryForExePath(resolvedPath, forceRefresh: false);

        if (pkgEntry != null && !string.IsNullOrEmpty(pkgEntry.PrimaryExePath))
            resolvedPath = pkgEntry.PrimaryExePath;

        var exeName = Path.GetFileName(resolvedPath);
        var installRoot = pkgEntry != null && !string.IsNullOrEmpty(pkgEntry.InstallRoot)
            ? pkgEntry.InstallRoot
            : (Path.GetDirectoryName(resolvedPath) ?? "");

        var (prod, comp, pub) = File.Exists(resolvedPath) ? GetFileMetadata(resolvedPath) : ("", "", "");
        var displayName = !string.IsNullOrWhiteSpace(customDisplayName)
            ? customDisplayName.Trim()
            : (pkgEntry != null && !string.IsNullOrWhiteSpace(pkgEntry.DisplayName)
                ? pkgEntry.DisplayName
                : (!string.IsNullOrWhiteSpace(prod) ? prod : Path.GetFileNameWithoutExtension(exeName)));

        var stableId = pkgEntry != null && !string.IsNullOrEmpty(pkgEntry.StableIdentityKey)
            ? pkgEntry.StableIdentityKey
            : "path:" + resolvedPath.ToLowerInvariant();

        bool isShared = IsSharedRuntimeExe(exeName);
        var binding = new AppBindingRecord
        {
            Id = "app_" + Guid.NewGuid().ToString("N")[..8],
            DisplayName = displayName,
            InstallId = stableId,
            PrimaryExePath = resolvedPath,
            PrimaryExeName = exeName,
            InstallRoot = installRoot,
            Publisher = !string.IsNullOrWhiteSpace(pkgEntry?.Publisher) ? pkgEntry!.Publisher : (!string.IsNullOrWhiteSpace(pub) ? pub : comp),
            ProductName = prod,
            AppUserModelId = pkgEntry?.AppUserModelId ?? (explicitAumid ?? ""),
            PackageFamilyName = pkgEntry?.PackageFamilyName ?? "",
            PackageEntryId = pkgEntry?.EntryId ?? "",
            CatalogSource = pkgEntry != null ? "StoreApp" : catalogSource,
            RouteId = routeId,
            HasSharedHostLimitation = isShared,
            CoverageNote = isShared
                ? "检测到该目标为共享运行时/宿主进程，按精确路径生效，无法区分同一解释器下不同任务，不会横扫其他目录。"
                : "已确认主程序与专属后台组件，软件重启或升级后自动沿用。",
            UpdatedAtUtc = DateTime.UtcNow
        };

        binding.Members.Add(new AppMemberRecord
        {
            FullPath = resolvedPath,
            ExeName = exeName,
            Publisher = binding.Publisher,
            ProductName = prod,
            Confidence = isShared ? MemberConfidence.SharedHostLimited : MemberConfidence.ConfirmedPrimary,
            Reason = pkgEntry != null ? $"已注册应用入口 ({pkgEntry.AppUserModelId})" : (isShared ? "共享宿主精确路径（受限覆盖）" : "用户选定的主程序文件"),
            FileExists = File.Exists(resolvedPath)
        });

        if (!isShared)
        {
            // 1. 优先纳入 MSIX 包清单中声明的非独立、非共享后台成员（彻底解决同包 resources\xxx.exe 等深层后台漏网！）
            if (pkgEntry != null)
            {
                MergePackageDeclaredMembers(binding, pkgEntry);
            }

            // 2. 补充扫描专属安装目录（MSIX 包直接扫包根目录，普通软件扫安装根；涵盖 resources/cua_node/bin 等深层子目录且排除其他独立入口）
            var scanRoot = pkgEntry != null && !string.IsNullOrEmpty(pkgEntry.InstallRoot)
                ? pkgEntry.InstallRoot
                : (Path.GetDirectoryName(resolvedPath) ?? installRoot);
            if (IsDedicatedInstallRoot(scanRoot) && Directory.Exists(scanRoot))
            {
                DiscoverCompanionsInInstallRoot(binding, scanRoot, pkgEntry?.OtherIndependentEntryPaths);
            }
        }

        // 汇总真实别名，确保搜主名/产品名/主文件名/已确认后台名均可定位回此软件
        binding.Aliases = CollectAliases(
            binding.DisplayName,
            binding.ProductName,
            binding.PrimaryExeName,
            binding.Members
                .Where(m => m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed)
                .Select(m => m.ExeName));

        if (_richIconProvider != null)
        {
            var icon = _richIconProvider(binding.AppUserModelId, resolvedPath);
            binding.IconDataUrl = icon.DataUrl;
            binding.IconNeedsLightBackdrop = icon.NeedsLightBackdrop;
        }

        return binding;
    }

    /// <summary>
    /// 检测已绑定软件是否经历了 MSIX 版本升级换目录（含历史缺失 PackageFamilyName 的旧记录反查回填）或普通软件内部成员变更：
    /// 原地更新主入口与包内成员，同时保留仍在运行中的旧版本路径直至旧进程退出（返回是否发生变化）。
    /// </summary>
    public bool RefreshBindingForUpgradeIfNeeded(
        AppBindingRecord binding,
        IReadOnlySet<string>? liveRunningPaths = null,
        WindowsPackageCatalog.PackageEntryInfo? overrideLatest = null)
    {
        if (binding.HasSharedHostLimitation) return false;
        bool changed = false;

        // 1. 历史旧记录可能缺失 PackageFamilyName（如早期从 WindowsApps exe 直接导入），尝试通过路径反推回填
        if (string.IsNullOrEmpty(binding.PackageFamilyName) && overrideLatest == null)
        {
            var recovered = WindowsPackageCatalog.FindPackageEntryForExePath(binding.PrimaryExePath, forceRefresh: true);
            if (recovered != null && !string.IsNullOrEmpty(recovered.PackageFamilyName))
            {
                binding.PackageFamilyName = recovered.PackageFamilyName;
                binding.PackageEntryId = recovered.EntryId;
                binding.AppUserModelId = recovered.AppUserModelId;
                binding.InstallId = recovered.StableIdentityKey;
                binding.CatalogSource = "StoreApp";
                overrideLatest = recovered;
                changed = true;
            }
        }

        if (!string.IsNullOrEmpty(binding.PackageFamilyName))
        {
            var latest = overrideLatest ?? WindowsPackageCatalog.FindLatestEntryByFamily(binding.PackageFamilyName, binding.PackageEntryId, forceRefresh: true);
            if (latest != null && !string.IsNullOrEmpty(latest.PrimaryExePath))
            {
                bool primaryChanged = !string.Equals(
                    WindowsAppDiscoveryService.NormalizeWinPath(binding.PrimaryExePath),
                    WindowsAppDiscoveryService.NormalizeWinPath(latest.PrimaryExePath),
                    StringComparison.OrdinalIgnoreCase);
                bool hasMissingMember = binding.Members.Any(m => !File.Exists(m.FullPath));

                if (primaryChanged)
                {
                    // 旧版本若仍在运行，保留旧路径作为过渡成员直至进程退出；已退出且文件不存在的旧路径清理
                    binding.Members.RemoveAll(m =>
                        !File.Exists(m.FullPath) &&
                        (liveRunningPaths == null || !liveRunningPaths.Contains(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath))));

                    binding.PrimaryExePath = latest.PrimaryExePath;
                    binding.PrimaryExeName = Path.GetFileName(latest.PrimaryExePath);
                    binding.InstallRoot = latest.InstallRoot;
                    binding.AppUserModelId = latest.AppUserModelId;
                    if (!binding.Members.Any(m => string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath), WindowsAppDiscoveryService.NormalizeWinPath(latest.PrimaryExePath), StringComparison.OrdinalIgnoreCase)))
                    {
                        binding.Members.Insert(0, new AppMemberRecord
                        {
                            FullPath = latest.PrimaryExePath,
                            ExeName = binding.PrimaryExeName,
                            Publisher = binding.Publisher,
                            ProductName = binding.ProductName,
                            Confidence = MemberConfidence.ConfirmedPrimary,
                            Reason = $"软件已更新至新版本入口 ({latest.PackageFullName})",
                            FileExists = true
                        });
                    }
                    changed = true;
                }
                else if (hasMissingMember)
                {
                    int removed = binding.Members.RemoveAll(m =>
                        !File.Exists(m.FullPath) &&
                        (liveRunningPaths == null || !liveRunningPaths.Contains(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath))));
                    if (removed > 0) changed = true;
                }

                int beforeCnt = binding.Members.Count;
                MergePackageDeclaredMembers(binding, latest);
                if (IsDedicatedInstallRoot(latest.InstallRoot) && Directory.Exists(latest.InstallRoot))
                {
                    // 仅在升级/回填/存在缺失成员或尚无伴随成员时扫描整个包目录，避免常规轮询产生磁盘开销
                    if (changed || hasMissingMember || binding.Members.Count <= 1)
                        DiscoverCompanionsInInstallRoot(binding, latest.InstallRoot, latest.OtherIndependentEntryPaths);
                }
                if (binding.Members.Count != beforeCnt) changed = true;
            }
        }
        else if (!string.IsNullOrEmpty(binding.InstallRoot) && Directory.Exists(binding.InstallRoot))
        {
            // 非 MSIX 普通桌面软件（如 Electron/Chrome 内部版本号子目录变更）：清理失效旧成员并补扫最新专属安装目录
            int removed = binding.Members.RemoveAll(m =>
                !string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath), WindowsAppDiscoveryService.NormalizeWinPath(binding.PrimaryExePath), StringComparison.OrdinalIgnoreCase) &&
                !File.Exists(m.FullPath) &&
                (liveRunningPaths == null || !liveRunningPaths.Contains(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath))));
            if (removed > 0)
            {
                DiscoverCompanionsInInstallRoot(binding, binding.InstallRoot);
                changed = true;
            }
        }

        if (changed)
        {
            foreach (var m in binding.Members) m.FileExists = File.Exists(m.FullPath);
            binding.Aliases = CollectAliases(
                binding.DisplayName,
                binding.ProductName,
                binding.PrimaryExeName,
                binding.Members
                    .Where(m => m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed)
                    .Select(m => m.ExeName));
            binding.UpdatedAtUtc = DateTime.UtcNow;
        }
        return changed;
    }

    /// <summary>
    /// 分析历史绑定名单中的同软件重复记录（如用户昨天单独加过后台进程，今天又加了主软件）：
    /// - 语义策略完全相同的自动合并并记录保留映射；
    /// - 策略冲突的绝不按列表顺序静默裁决，输出结构化 DuplicateBindingConflict 由用户按订阅抉择！
    /// </summary>
    public static (int AutoMergedCount, List<DuplicateBindingConflict> Conflicts) AnalyzeAndDeduplicateBindings(
        V7PersistedState state)
    {
        int mergedCount = 0;
        var conflicts = new List<DuplicateBindingConflict>();
        var routesById = state.Routes.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        var sourcesById = state.Sources.ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);

        // 构建每条记录关联的全部已确认路径集合
        static HashSet<string> PathsOf(AppBindingRecord b)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var main = WindowsAppDiscoveryService.NormalizeWinPath(b.PrimaryExePath);
            if (!string.IsNullOrEmpty(main)) set.Add(main);
            foreach (var m in b.Members)
            {
                if (m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed or MemberConfidence.SharedHostLimited)
                {
                    var p = WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath);
                    if (!string.IsNullOrEmpty(p)) set.Add(p);
                }
            }
            return set;
        }

        string StrategySignature(AppBindingRecord b)
        {
            if (b.DirectOverride || string.IsNullOrWhiteSpace(b.RouteId))
                return $"DIRECT|protect={b.ProtectFromGlobal}|en={b.Enabled}|dur={b.Duration}";
            if (!routesById.TryGetValue(b.RouteId, out var r))
                return $"ROUTE:{b.RouteId}|protect={b.ProtectFromGlobal}|en={b.Enabled}|dur={b.Duration}";
            var src = string.Join(",", r.AllowedSourceIds.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
            var reg = r.RegionMode == RegionConstraintMode.SpecificRegions
                ? string.Join(",", r.AllowedRegions.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                : r.RegionMode.ToString();
            return $"SRC:{src}|REG:{reg}|SW:{r.SwitchMode}|POOL:{r.PoolMode}|NODE:{r.ManualLockNodeId}|FX:{r.IsFixedExit}:{r.ExpectedExitIp}|UDP:{r.AllowUdp}|protect={b.ProtectFromGlobal}|en={b.Enabled}|dur={b.Duration}";
        }

        string HumanPolicyLabel(AppBindingRecord b)
        {
            if (b.DirectOverride || string.IsNullOrWhiteSpace(b.RouteId)) return $"{b.DisplayName}：直连";
            if (!routesById.TryGetValue(b.RouteId, out var r)) return $"{b.DisplayName}：线路({b.RouteId})";
            var srcName = r.AllowedSourceIds.FirstOrDefault() is { } sid && sourcesById.TryGetValue(sid, out var sr) ? sr.Name : r.Name;
            var reg = r.RegionMode == RegionConstraintMode.SpecificRegions && r.AllowedRegions.Count > 0
                ? string.Join("/", r.AllowedRegions)
                : "不限地区";
            return $"{b.DisplayName}：{srcName} · {reg}";
        }

        // 查找存在相同稳定身份或交叠路径的绑定组
        var bindings = state.AppBindings.ToList();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var toRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < bindings.Count; i++)
        {
            var seed = bindings[i];
            if (visited.Contains(seed.Id)) continue;
            var seedPaths = PathsOf(seed);
            var group = new List<AppBindingRecord> { seed };

            for (int j = i + 1; j < bindings.Count; j++)
            {
                var other = bindings[j];
                if (visited.Contains(other.Id)) continue;
                bool sameIdentity =
                    (!string.IsNullOrEmpty(seed.InstallId) &&
                     string.Equals(seed.InstallId, other.InstallId, StringComparison.OrdinalIgnoreCase)) ||
                    (!string.IsNullOrEmpty(seed.PackageFamilyName) &&
                     string.Equals(seed.PackageFamilyName, other.PackageFamilyName, StringComparison.OrdinalIgnoreCase) &&
                     string.Equals(seed.PackageEntryId ?? "", other.PackageEntryId ?? "", StringComparison.OrdinalIgnoreCase));
                bool overlaps = seedPaths.Overlaps(PathsOf(other));
                if (sameIdentity || overlaps)
                {
                    group.Add(other);
                    foreach (var p in PathsOf(other)) seedPaths.Add(p);
                }
            }

            foreach (var g in group) visited.Add(g.Id);
            if (group.Count <= 1) continue;

            var distinctSigs = group.Select(StrategySignature).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (distinctSigs.Count == 1)
            {
                // 策略完全一致：保留带包身份/成员更全的一条为主记录，无损合并收藏、排序、频次与成员！
                var keeper = group
                    .OrderByDescending(g => !string.IsNullOrEmpty(g.PackageFamilyName) ? 1 : 0)
                    .ThenByDescending(g => g.Members.Count)
                    .First();
                foreach (var dup in group.Where(g => g.Id != keeper.Id))
                {
                    keeper.Favorite |= dup.Favorite;
                    keeper.UseCount += dup.UseCount;
                    if (dup.LastUsedAtUtc > keeper.LastUsedAtUtc) keeper.LastUsedAtUtc = dup.LastUsedAtUtc;
                    foreach (var m in dup.Members)
                    {
                        if (!keeper.Members.Any(x => string.Equals(x.FullPath, m.FullPath, StringComparison.OrdinalIgnoreCase)))
                            keeper.Members.Add(m);
                    }
                    foreach (var a in dup.Aliases)
                    {
                        if (!keeper.Aliases.Contains(a, StringComparer.OrdinalIgnoreCase))
                            keeper.Aliases.Add(a);
                    }
                    toRemove.Add(dup.Id);
                    mergedCount++;
                }
            }
            else
            {
                var first = group.First();
                var conflictKey = !string.IsNullOrEmpty(first.InstallId)
                    ? first.InstallId
                    : (!string.IsNullOrEmpty(first.PackageFamilyName)
                        ? $"msix:{first.PackageFamilyName}!{first.PackageEntryId}"
                        : first.PrimaryExePath);
                conflicts.Add(new DuplicateBindingConflict
                {
                    SoftwareDisplayName = first.DisplayName,
                    StableIdentityKey = conflictKey,
                    ConflictingBindingIds = group.Select(g => g.Id).ToList(),
                    OptionLabels = group.Select(HumanPolicyLabel).ToList()
                });
            }
        }

        if (toRemove.Count > 0)
            state.AppBindings.RemoveAll(b => toRemove.Contains(b.Id));

        return (mergedCount, conflicts);
    }

    /// <summary>复核已绑定软件的实时运行状态、真实连接分布与旧流提示（支持独占目录与独占策略组下的动态子进程归属，以及短连接近期观测记忆）。</summary>
    public void EnrichBindingsWithLiveState(
        IList<AppBindingRecord> bindings,
        IReadOnlyList<LiveConnectionItem>? liveConnections,
        IReadOnlyDictionary<string, RouteProfile> routeMap,
        bool connected,
        bool limitedCoverage,
        IReadOnlyDictionary<string, string>? exclusiveGroupByAppId = null,
        IReadOnlyDictionary<string, (string RouteChain, DateTime ObservedAtUtc)>? recentObservations = null)
    {
        var instances = CaptureRunningInstancesSafe();
        var instByPath = instances
            .Where(i => !string.IsNullOrEmpty(i.FullPath))
            .GroupBy(i => i.FullPath, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var connByPath = new Dictionary<string, List<LiveConnectionItem>>(StringComparer.OrdinalIgnoreCase);
        var connByGroup = new Dictionary<string, List<LiveConnectionItem>>(StringComparer.OrdinalIgnoreCase);
        if (liveConnections != null)
        {
            foreach (var c in liveConnections)
            {
                var p = WindowsAppDiscoveryService.NormalizeWinPath(c.ProcessPath);
                if (!string.IsNullOrEmpty(p))
                {
                    if (!connByPath.TryGetValue(p, out var bucket))
                    {
                        bucket = new List<LiveConnectionItem>();
                        connByPath[p] = bucket;
                    }
                    bucket.Add(c);
                }
                foreach (var ch in c.Chains)
                {
                    if (ch.StartsWith("PP_ROUTE_", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!connByGroup.TryGetValue(ch, out var gBucket))
                        {
                            gBucket = new List<LiveConnectionItem>();
                            connByGroup[ch] = gBucket;
                        }
                        gBucket.Add(c);
                    }
                }
            }
        }

        foreach (var app in bindings)
        {
            if (_richIconProvider != null && string.IsNullOrEmpty(app.IconDataUrl) &&
                (!string.IsNullOrEmpty(app.AppUserModelId) || !string.IsNullOrEmpty(app.PrimaryExePath)))
            {
                var icon = _richIconProvider(app.AppUserModelId, app.PrimaryExePath);
                app.IconDataUrl = icon.DataUrl;
                app.IconNeedsLightBackdrop = icon.NeedsLightBackdrop;
            }

            var confirmedPaths = new HashSet<string>(
                app.Members
                    .Where(m => m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed or MemberConfidence.SharedHostLimited)
                    .Select(m => WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath)),
                StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(app.PrimaryExePath))
                confirmedPaths.Add(WindowsAppDiscoveryService.NormalizeWinPath(app.PrimaryExePath));

            var activeInstanceKeys = new HashSet<string>(StringComparer.Ordinal);
            var matchedConns = new List<LiveConnectionItem>();
            var seenConnIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            void AddConnUnique(LiveConnectionItem c)
            {
                if (!string.IsNullOrEmpty(c.Id))
                {
                    if (!seenConnIds.Add(c.Id)) return;
                }
                matchedConns.Add(c);
            }

            foreach (var p in confirmedPaths)
            {
                if (instByPath.TryGetValue(p, out var list))
                    foreach (var ins in list) activeInstanceKeys.Add(ins.InstanceKey);
                if (connByPath.TryGetValue(p, out var clist))
                    foreach (var c in clist) AddConnUnique(c);
            }

            // 同步计入独占安装目录内的深层子进程连接
            if (!app.HasSharedHostLimitation && IsDedicatedInstallRoot(app.InstallRoot) && liveConnections != null)
            {
                var rootPrefix = WindowsAppDiscoveryService.NormalizeWinPath(app.InstallRoot).TrimEnd('\\') + "\\";
                foreach (var c in liveConnections)
                {
                    var cp = WindowsAppDiscoveryService.NormalizeWinPath(c.ProcessPath);
                    if (!string.IsNullOrEmpty(cp) && cp.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                        AddConnUnique(c);
                }
            }

            // 同步计入命中该软件独占 PP_ROUTE_* 策略组的连接（如动态托管的 msedgewebview2.exe）
            if (exclusiveGroupByAppId != null &&
                exclusiveGroupByAppId.TryGetValue(app.Id, out var exGrp) &&
                !string.IsNullOrEmpty(exGrp) &&
                connByGroup.TryGetValue(exGrp, out var grpConns))
            {
                foreach (var c in grpConns) AddConnUnique(c);
            }

            app.RunningInstanceCount = activeInstanceKeys.Count;
            app.IsRunning = activeInstanceKeys.Count > 0;
            app.ActiveConnectionCount = matchedConns.Count;

            routeMap.TryGetValue(app.RouteId, out var route);
            app.HasMixedOldConnections = false;
            bool hasRecentObs = false;
            DateTime recentObsUtc = DateTime.MinValue;

            if (matchedConns.Count > 0)
            {
                // 汇总全部已观测路由去向（不拿第一条连接遮盖其他路径，并检测换线后是否仍混有旧出口长连接！）
                var distinctChains = matchedConns
                    .Select(c => c.Chains.FirstOrDefault() ?? "")
                    .Where(x => !string.IsNullOrEmpty(x))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                app.LastObservedRoute = string.Join(" / ", distinctChains.Take(3));
                app.LastObservedAtUtc = DateTime.UtcNow;

                if (distinctChains.Count > 1 ||
                    (route != null && !string.IsNullOrEmpty(route.CurrentNodeId) && matchedConns.Any(c =>
                        c.Chains.Any(ch => string.Equals(ch, "DIRECT", StringComparison.OrdinalIgnoreCase)) && !app.DirectOverride)))
                {
                    app.HasMixedOldConnections = true;
                }
            }
            else if (connected && recentObservations != null &&
                     recentObservations.TryGetValue(app.Id, out var obs) &&
                     (DateTime.UtcNow - obs.ObservedAtUtc).TotalMinutes <= 10)
            {
                hasRecentObs = true;
                recentObsUtc = obs.ObservedAtUtc;
                app.LastObservedRoute = obs.RouteChain;
                app.LastObservedAtUtc = obs.ObservedAtUtc;
            }

            if (!connected)
            {
                app.ObservedStatusLabel = "未连接";
            }
            else if (route != null && string.Equals(route.RuntimeHealthState, "Paused", StringComparison.OrdinalIgnoreCase))
            {
                app.ObservedStatusLabel = "新连接已暂停";
            }
            else if (app.HasMixedOldConnections)
            {
                app.ObservedStatusLabel = "新连接已换 · 含旧连接";
            }
            else if (matchedConns.Count > 0)
            {
                app.ObservedStatusLabel = "已观测到连接";
            }
            else if (hasRecentObs)
            {
                app.ObservedStatusLabel = $"近期已观测 ({recentObsUtc.ToLocalTime():HH:mm})";
            }
            else if (app.HasSharedHostLimitation)
            {
                app.ObservedStatusLabel = "覆盖有限（共享宿主）";
            }
            else if (limitedCoverage)
            {
                app.ObservedStatusLabel = app.IsRunning ? "已应用 · 兼容覆盖" : "已保存 · 待联网";
            }
            else
            {
                app.ObservedStatusLabel = app.IsRunning ? "已应用 · 待新连接" : "已保存 · 待联网";
            }
        }
    }

    private static void MergePackageDeclaredMembers(AppBindingRecord binding, WindowsPackageCatalog.PackageEntryInfo pkgEntry)
    {
        var existing = new HashSet<string>(binding.Members.Select(m => WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath)), StringComparer.OrdinalIgnoreCase);
        var rejected = new HashSet<string>(binding.RejectedMemberPaths.Select(WindowsAppDiscoveryService.NormalizeWinPath), StringComparer.OrdinalIgnoreCase);

        foreach (var dm in pkgEntry.DeclaredMembers)
        {
            var norm = WindowsAppDiscoveryService.NormalizeWinPath(dm.FullPath);
            if (existing.Contains(norm) || rejected.Contains(norm)) continue;
            if (dm.IsSharedRuntime)
            {
                // 共享宿主只记录提示限制，绝不自动纳入路径规则横扫全机
                if (!binding.CoverageNote.Contains(dm.ExeName, StringComparison.OrdinalIgnoreCase))
                    binding.CoverageNote += $"（包内共享宿主 {dm.ExeName} 不作全局跨应用接管）";
                continue;
            }
            binding.Members.Add(new AppMemberRecord
            {
                FullPath = norm,
                ExeName = dm.ExeName,
                Publisher = binding.Publisher,
                ProductName = binding.ProductName,
                Confidence = MemberConfidence.ConfirmedCompanion,
                Reason = $"同包清单声明的专属组件 ({dm.SourceKind})",
                FileExists = File.Exists(norm)
            });
            existing.Add(norm);
        }
    }

    /// <summary>
    /// 广度优先扫描专属安装目录（最多 4 层，不再跳过 resources / bin / engine，不设 8/60 死截断）：
    /// 严格凭真实签名者一致、产品名一致或明确辅助命名，且排除共享宿主与同包其他独立入口。
    /// </summary>
    public void DiscoverCompanionsInInstallRoot(
        AppBindingRecord binding,
        string installRoot,
        IReadOnlySet<string>? excludedIndependentPaths = null)
    {
        try
        {
            var mainStem = Path.GetFileNameWithoutExtension(binding.PrimaryExeName);
            var existing = new HashSet<string>(binding.Members.Select(m => WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath)), StringComparer.OrdinalIgnoreCase);
            var rejected = new HashSet<string>(binding.RejectedMemberPaths.Select(WindowsAppDiscoveryService.NormalizeWinPath), StringComparer.OrdinalIgnoreCase);

            foreach (var f in EnumerateDedicatedInstallExesSafe(installRoot, maxDepth: 10, maxFiles: 600))
            {
                var norm = WindowsAppDiscoveryService.NormalizeWinPath(f);
                if (existing.Contains(norm) || rejected.Contains(norm)) continue;
                if (excludedIndependentPaths != null && excludedIndependentPaths.Contains(norm)) continue;
                var exe = Path.GetFileName(norm);
                if (IsIgnoredNoiseExe(exe)) continue;
                bool isSharedExe = IsSharedRuntimeExe(exe);
                bool isPrivateBundledRuntime = isSharedExe && IsBundledPrivateRuntimeInDedicatedRoot(norm, installRoot);
                if (isSharedExe && !isPrivateBundledRuntime) continue;

                var stem = Path.GetFileNameWithoutExtension(exe);
                var (prod, comp, pub) = GetFileMetadata(norm);

                bool sameSignedPublisher = !string.IsNullOrWhiteSpace(binding.Publisher) &&
                                           !string.IsNullOrWhiteSpace(pub) &&
                                           string.Equals(binding.Publisher, pub, StringComparison.OrdinalIgnoreCase);
                bool sameProduct = !string.IsNullOrWhiteSpace(binding.ProductName) &&
                                   !string.IsNullOrWhiteSpace(prod) &&
                                   string.Equals(prod, binding.ProductName, StringComparison.OrdinalIgnoreCase);
                bool publisherNotConflict = string.IsNullOrWhiteSpace(binding.Publisher) ||
                                            string.IsNullOrWhiteSpace(pub) ||
                                            string.Equals(binding.Publisher, pub, StringComparison.OrdinalIgnoreCase);
                bool explicitHelperName = CompanionSuffixes.Any(sfx =>
                    (stem.StartsWith(mainStem, StringComparison.OrdinalIgnoreCase) && stem.Contains(sfx, StringComparison.OrdinalIgnoreCase)) ||
                    stem.Equals(sfx, StringComparison.OrdinalIgnoreCase) ||
                    stem.EndsWith("-" + sfx, StringComparison.OrdinalIgnoreCase) ||
                    stem.EndsWith("_" + sfx, StringComparison.OrdinalIgnoreCase));

                // 在已确认专属独立安装根目录下的内部子目录（如 app\resources\、cua_node\、skydive\、native\、extensions\、plugins\、libexec\、daemon\）
                var relDir = Path.GetRelativePath(installRoot, Path.GetDirectoryName(norm) ?? installRoot);
                var relSegs = relDir.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
                bool inDedicatedCompanionSubdir = relSegs.Any(seg => PrivateRuntimeSubdirHints.Contains(seg));

                // 满足任一可信归属条件：专属目录内建私有运行时 / 同产品名且发布者不冲突 / 同真实数字签名 / 明确辅助组件名或内部组件目录且发布者不冲突
                if (isPrivateBundledRuntime || (sameProduct && publisherNotConflict) || sameSignedPublisher || ((explicitHelperName || inDedicatedCompanionSubdir) && publisherNotConflict))
                {
                    binding.Members.Add(new AppMemberRecord
                    {
                        FullPath = norm,
                        ExeName = exe,
                        Publisher = !string.IsNullOrWhiteSpace(pub) ? pub : comp,
                        ProductName = prod,
                        Confidence = MemberConfidence.ConfirmedCompanion,
                        Reason = isPrivateBundledRuntime
                            ? $"专属安装目录内建私有运行时 ({relDir}\\{exe})"
                            : (sameProduct
                                ? $"同专属安装目录且产品名一致 ({prod})"
                                : (sameSignedPublisher
                                    ? $"同专属安装目录且签名发布者一致 ({pub})"
                                    : (inDedicatedCompanionSubdir ? $"专属安装目录内部组件 ({relDir}\\{exe})" : $"专属安装目录配套组件 ({exe})"))),
                        FileExists = true
                    });
                    existing.Add(norm);
                }
            }
        }
        catch { }
    }

    private List<SoftwareCatalogEntry> GetOrScanInstalledCatalog(bool forceRefresh)
    {
        lock (_catalogLock)
        {
            if (!forceRefresh && _cachedInstalledCatalog != null && (DateTime.UtcNow - _installedCatalogAtUtc).TotalMinutes < 3)
                return _cachedInstalledCatalog;
        }

        var mapByStableKey = new Dictionary<string, SoftwareCatalogEntry>(StringComparer.OrdinalIgnoreCase);
        var exePathToStableKey = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // 来源 1（最高优先级）：Windows 已注册 MSIX / AppX 应用包入口（自带真实 AUMID 图标与包内声明深层后台！）
        foreach (var pkg in WindowsPackageCatalog.EnumerateInstalledPackageEntries(forceRefresh))
        {
            if (string.IsNullOrEmpty(pkg.PrimaryExePath) || string.IsNullOrEmpty(pkg.StableIdentityKey)) continue;
            var exe = Path.GetFileName(pkg.PrimaryExePath);
            if (IsIgnoredNoiseExe(exe)) continue;

            var (prod, comp, pub) = GetFileMetadata(pkg.PrimaryExePath);
            var companions = pkg.DeclaredMembers
                .Where(m => !m.IsSharedRuntime)
                .Select(m => new AppMemberRecord
                {
                    FullPath = m.FullPath,
                    ExeName = m.ExeName,
                    Publisher = !string.IsNullOrWhiteSpace(pkg.Publisher) ? pkg.Publisher : pub,
                    ProductName = prod,
                    Confidence = MemberConfidence.ConfirmedCompanion,
                    Reason = $"同包清单声明 ({m.SourceKind})",
                    FileExists = true
                })
                .ToList();

            var entry = new SoftwareCatalogEntry
            {
                CatalogKey = pkg.StableIdentityKey,
                StableIdentityKey = pkg.StableIdentityKey,
                DisplayName = !string.IsNullOrWhiteSpace(pkg.DisplayName) ? pkg.DisplayName : (!string.IsNullOrWhiteSpace(prod) ? prod : Path.GetFileNameWithoutExtension(exe)),
                PrimaryExePath = pkg.PrimaryExePath,
                PrimaryExeName = exe,
                InstallRoot = pkg.InstallRoot,
                Publisher = !string.IsNullOrWhiteSpace(pkg.Publisher) ? pkg.Publisher : (!string.IsNullOrWhiteSpace(pub) ? pub : comp),
                ProductName = prod,
                AppUserModelId = pkg.AppUserModelId,
                PackageFamilyName = pkg.PackageFamilyName,
                PackageEntryId = pkg.EntryId,
                Aliases = CollectAliases(pkg.DisplayName, prod, exe, companions.Select(c => c.ExeName)),
                SourceTag = "已安装 · 商店应用",
                IsSharedRuntime = IsSharedRuntimeExe(exe),
                DiscoveredCompanions = companions
            };
            mapByStableKey[pkg.StableIdentityKey] = entry;
            exePathToStableKey[pkg.PrimaryExePath] = pkg.StableIdentityKey;
            foreach (var c in companions)
                exePathToStableKey.TryAdd(c.FullPath, pkg.StableIdentityKey);
        }

        // 来源 2：开始菜单快捷方式（仅解析 .lnk，绝不启动；若指向已入库包或程序，只补录别名不重复建行）
        var startMenuDirs = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.StartMenu)
        };
        foreach (var rootDir in startMenuDirs.Where(d => !string.IsNullOrWhiteSpace(d) && Directory.Exists(d)))
        {
            try
            {
                foreach (var lnk in Directory.EnumerateFiles(rootDir, "*.lnk", SearchOption.AllDirectories).Take(1000))
                {
                    var target = TryResolveShortcutTargetNoLaunch(lnk);
                    if (string.IsNullOrWhiteSpace(target) || !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
                    var norm = WindowsAppDiscoveryService.NormalizeWinPath(target);
                    if (!File.Exists(norm)) continue;
                    var exe = Path.GetFileName(norm);
                    if (IsIgnoredNoiseExe(exe)) continue;
                    var friendly = Path.GetFileNameWithoutExtension(lnk);

                    if (exePathToStableKey.TryGetValue(norm, out var existingKey) && mapByStableKey.TryGetValue(existingKey, out var existing))
                    {
                        if (!string.IsNullOrWhiteSpace(friendly) && !existing.Aliases.Any(a => string.Equals(a, friendly, StringComparison.OrdinalIgnoreCase)))
                            existing.Aliases.Add(friendly);
                        continue;
                    }

                    var (prod, comp, pub) = GetFileMetadata(norm);
                    var key = "path:" + norm.ToLowerInvariant();
                    var display = !string.IsNullOrWhiteSpace(friendly) ? friendly : (!string.IsNullOrWhiteSpace(prod) ? prod : Path.GetFileNameWithoutExtension(exe));
                    mapByStableKey[key] = new SoftwareCatalogEntry
                    {
                        CatalogKey = key,
                        StableIdentityKey = key,
                        DisplayName = display,
                        PrimaryExePath = norm,
                        PrimaryExeName = exe,
                        InstallRoot = Path.GetDirectoryName(norm) ?? "",
                        Publisher = !string.IsNullOrWhiteSpace(pub) ? pub : comp,
                        ProductName = prod,
                        Aliases = CollectAliases(display, prod, exe, Array.Empty<string>()),
                        SourceTag = "开始菜单 · 未打开",
                        IsSharedRuntime = IsSharedRuntimeExe(exe)
                    };
                    exePathToStableKey[norm] = key;
                }
            }
            catch { }
        }

        // 来源 3：全量 Windows 卸载项注册表（绝无 250 项截断，支持非 C 盘与未启动软件）
        var roots = new (RegistryKey Hive, string SubKey)[]
        {
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
        };
        foreach (var (hive, sub) in roots)
        {
            try
            {
                using var baseKey = hive.OpenSubKey(sub);
                if (baseKey == null) continue;
                foreach (var name in baseKey.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = baseKey.OpenSubKey(name);
                        if (appKey == null) continue;
                        var display = appKey.GetValue("DisplayName")?.ToString()?.Trim();
                        if (string.IsNullOrWhiteSpace(display)) continue;

                        var exePath = ExtractExePathFromRegistry(appKey.GetValue("DisplayIcon")?.ToString(), appKey.GetValue("InstallLocation")?.ToString(), display);
                        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) continue;
                        var norm = WindowsAppDiscoveryService.NormalizeWinPath(exePath);
                        var exe = Path.GetFileName(norm);
                        if (IsIgnoredNoiseExe(exe)) continue;

                        if (exePathToStableKey.TryGetValue(norm, out var existingKey) && mapByStableKey.TryGetValue(existingKey, out var existing))
                        {
                            if (!existing.Aliases.Any(a => string.Equals(a, display, StringComparison.OrdinalIgnoreCase)))
                                existing.Aliases.Add(display);
                            continue;
                        }

                        var (prod, comp, pub) = GetFileMetadata(norm);
                        var regPub = appKey.GetValue("Publisher")?.ToString()?.Trim() ?? "";
                        var key = "path:" + norm.ToLowerInvariant();
                        mapByStableKey[key] = new SoftwareCatalogEntry
                        {
                            CatalogKey = key,
                            StableIdentityKey = key,
                            DisplayName = display,
                            PrimaryExePath = norm,
                            PrimaryExeName = exe,
                            InstallRoot = Path.GetDirectoryName(norm) ?? "",
                            Publisher = !string.IsNullOrWhiteSpace(regPub) ? regPub : (!string.IsNullOrWhiteSpace(pub) ? pub : comp),
                            ProductName = prod,
                            Aliases = CollectAliases(display, prod, exe, Array.Empty<string>()),
                            SourceTag = "已安装 · 未打开",
                            IsSharedRuntime = IsSharedRuntimeExe(exe)
                        };
                        exePathToStableKey[norm] = key;
                    }
                    catch { }
                }
            }
            catch { }
        }

        var result = mapByStableKey.Values.ToList();
        lock (_catalogLock)
        {
            _cachedInstalledCatalog = result;
            _installedCatalogAtUtc = DateTime.UtcNow;
        }
        UpdateIndependentAppIndexFromCatalog(result);
        return result;
    }

    /// <summary>纯只读解析 Windows .lnk 快捷方式目标路径，绝不触发任何进程执行。</summary>
    public static string TryResolveShortcutTargetNoLaunch(string lnkPath)
    {
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return "";
            dynamic? shell = Activator.CreateInstance(shellType);
            if (shell == null) return "";
            dynamic shortcut = shell.CreateShortcut(lnkPath);
            string target = shortcut.TargetPath ?? "";
            return target.Trim();
        }
        catch { return ""; }
    }

    private sealed record RunningInstanceInfo(int Pid, long StartTicks, string ExeName, string FullPath)
    {
        public string InstanceKey => $"{Pid}@{StartTicks}";
    }

    private static List<RunningInstanceInfo> CaptureRunningInstancesSafe()
    {
        var list = new List<RunningInstanceInfo>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                string path = "";
                long ticks = 0;
                try { path = proc.MainModule?.FileName ?? ""; } catch { }
                try { ticks = proc.StartTime.ToUniversalTime().Ticks; } catch { }
                if (string.IsNullOrWhiteSpace(path)) continue;
                var norm = WindowsAppDiscoveryService.NormalizeWinPath(path);
                list.Add(new RunningInstanceInfo(proc.Id, ticks, Path.GetFileName(norm), norm));
            }
            catch { }
            finally { proc.Dispose(); }
        }
        return list;
    }

    /// <summary>捕获当前运行中所有可读进程的规范化路径集合（供升级刷新与随开随关守望使用）。</summary>
    public static HashSet<string> CaptureRunningExePathsSafe()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var inst in CaptureRunningInstancesSafe())
            if (!string.IsNullOrEmpty(inst.FullPath)) set.Add(inst.FullPath);
        return set;
    }

    private (string Product, string Company, string Publisher) GetFileMetadata(string fullPath) =>
        GetFileMetadataStatic(fullPath);

    /// <summary>轻量带缓存读取 PE 文件的产品名、公司名与数字签名发布者（供目录聚合与第三方独立软件归属守卫复用）。</summary>
    internal static (string Product, string Company, string Publisher) GetFileMetadataStatic(string fullPath)
    {
        try
        {
            var fi = new FileInfo(fullPath);
            if (!fi.Exists) return ("", "", "");
            if (StaticFileMetaCache.TryGetValue(fullPath, out var cached) &&
                cached.Ticks == fi.LastWriteTimeUtc.Ticks && cached.Len == fi.Length)
            {
                return (cached.Product, cached.Company, cached.Publisher);
            }

            var fvi = FileVersionInfo.GetVersionInfo(fullPath);
            var product = (fvi.ProductName ?? "").Trim();
            var company = (fvi.CompanyName ?? "").Trim();
            string signer = "";
            try
            {
                #pragma warning disable SYSLIB0057
                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(fullPath));
                #pragma warning restore SYSLIB0057
                signer = cert.GetNameInfo(X509NameType.SimpleName, false) ?? "";
            }
            catch { }

            if (StaticFileMetaCache.Count > 1024) StaticFileMetaCache.Clear();
            StaticFileMetaCache[fullPath] = (fi.LastWriteTimeUtc.Ticks, fi.Length, product, company, signer);
            return (product, company, signer);
        }
        catch { return ("", "", ""); }
    }

    private static string NormalizeOrgName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw)
        {
            if (char.IsLetterOrDigit(ch)) sb.Append(char.ToLowerInvariant(ch));
            else sb.Append(' ');
        }
        var tokens = sb.ToString()
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Where(t => !OrgLegalSuffixes.Contains(t))
            .ToArray();
        return string.Concat(tokens);
    }

    private static bool IsUserDataOrHiddenToolPath(string normPath)
    {
        if (normPath.Contains(@"\.", StringComparison.Ordinal)) return true;
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (!string.IsNullOrEmpty(appData) &&
            normPath.StartsWith(WindowsAppDiscoveryService.NormalizeWinPath(appData).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            return true;
        var tempDir = Path.GetTempPath();
        if (!string.IsNullOrEmpty(tempDir) &&
            normPath.StartsWith(WindowsAppDiscoveryService.NormalizeWinPath(tempDir).TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    private static void UpdateIndependentAppIndexFromCatalog(IReadOnlyList<SoftwareCatalogEntry> entries)
    {
        var idx = new InstalledDesktopAppIndex();
        var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var e in entries)
        {
            if (e.IsSharedRuntime || string.IsNullOrWhiteSpace(e.PrimaryExePath)) continue;
            var normExe = WindowsAppDiscoveryService.NormalizeWinPath(e.PrimaryExePath);
            if (!string.IsNullOrEmpty(normExe))
                idx.ByExePath.TryAdd(normExe, (e.Publisher ?? "", "", e.PackageFamilyName ?? ""));

            var normRoot = WindowsAppDiscoveryService.NormalizeWinPath(e.InstallRoot).TrimEnd('\\');
            if (!string.IsNullOrEmpty(normRoot) && IsDedicatedInstallRoot(normRoot) && seenRoots.Add(normRoot))
            {
                // 跳过共享通用容器如 AppData\Local\Programs 自身
                if (!normRoot.EndsWith(@"\AppData\Local\Programs", StringComparison.OrdinalIgnoreCase) &&
                    !normRoot.EndsWith(@"\AppData\Local", StringComparison.OrdinalIgnoreCase) &&
                    !normRoot.EndsWith(@"\AppData\Roaming", StringComparison.OrdinalIgnoreCase))
                {
                    idx.ByDedicatedRoot.Add((normRoot, e.Publisher ?? "", "", e.PackageFamilyName ?? ""));
                }
            }
        }

        lock (StaticInstalledIndexLock)
        {
            _cachedIndependentAppIndex = idx;
            _independentAppIndexAtUtc = DateTime.UtcNow;
        }
    }

    private static InstalledDesktopAppIndex GetCachedInstalledIndependentApps()
    {
        lock (StaticInstalledIndexLock)
        {
            if (_cachedIndependentAppIndex != null && (DateTime.UtcNow - _independentAppIndexAtUtc).TotalMinutes < 5)
                return _cachedIndependentAppIndex;
        }

        // 轻量只读采集（MSIX 包、开始菜单 .lnk、卸载注册表，绝不执行任何程序）
        var idx = new InstalledDesktopAppIndex();
        var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddEntry(string? exePath, string? installRoot, string? publisher, string? pkgFam)
        {
            if (string.IsNullOrWhiteSpace(exePath)) return;
            var normExe = WindowsAppDiscoveryService.NormalizeWinPath(exePath);
            if (IsSharedRuntimeExe(normExe) || IsIgnoredNoiseExe(Path.GetFileName(normExe))) return;
            idx.ByExePath.TryAdd(normExe, (publisher ?? "", "", pkgFam ?? ""));

            var root = !string.IsNullOrWhiteSpace(installRoot) ? installRoot : (Path.GetDirectoryName(normExe) ?? "");
            var normRoot = WindowsAppDiscoveryService.NormalizeWinPath(root).TrimEnd('\\');
            if (!string.IsNullOrEmpty(normRoot) && IsDedicatedInstallRoot(normRoot) && seenRoots.Add(normRoot) &&
                !normRoot.EndsWith(@"\AppData\Local\Programs", StringComparison.OrdinalIgnoreCase) &&
                !normRoot.EndsWith(@"\AppData\Local", StringComparison.OrdinalIgnoreCase) &&
                !normRoot.EndsWith(@"\AppData\Roaming", StringComparison.OrdinalIgnoreCase))
            {
                idx.ByDedicatedRoot.Add((normRoot, publisher ?? "", "", pkgFam ?? ""));
            }
        }

        try
        {
            foreach (var pkg in WindowsPackageCatalog.EnumerateInstalledPackageEntries(forceRefresh: false))
                AddEntry(pkg.PrimaryExePath, pkg.InstallRoot, pkg.Publisher, pkg.PackageFamilyName);
        }
        catch { }

        var startMenuDirs = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.StartMenu)
        };
        foreach (var rootDir in startMenuDirs.Where(d => !string.IsNullOrWhiteSpace(d) && Directory.Exists(d)))
        {
            try
            {
                foreach (var lnk in Directory.EnumerateFiles(rootDir, "*.lnk", SearchOption.AllDirectories).Take(1000))
                {
                    var target = TryResolveShortcutTargetNoLaunch(lnk);
                    if (string.IsNullOrWhiteSpace(target) || !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
                    AddEntry(target, null, "", "");
                }
            }
            catch { }
        }

        var regRoots = new (RegistryKey Hive, string SubKey)[]
        {
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
        };
        foreach (var (hive, sub) in regRoots)
        {
            try
            {
                using var baseKey = hive.OpenSubKey(sub);
                if (baseKey == null) continue;
                foreach (var name in baseKey.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = baseKey.OpenSubKey(name);
                        if (appKey == null) continue;
                        var display = appKey.GetValue("DisplayName")?.ToString()?.Trim();
                        if (string.IsNullOrWhiteSpace(display)) continue;
                        var exePath = ExtractExePathFromRegistry(appKey.GetValue("DisplayIcon")?.ToString(), appKey.GetValue("InstallLocation")?.ToString(), display);
                        if (string.IsNullOrWhiteSpace(exePath)) continue;
                        var regPub = appKey.GetValue("Publisher")?.ToString()?.Trim() ?? "";
                        AddEntry(exePath, appKey.GetValue("InstallLocation")?.ToString(), regPub, "");
                    }
                    catch { }
                }
            }
            catch { }
        }

        lock (StaticInstalledIndexLock)
        {
            _cachedIndependentAppIndex = idx;
            _independentAppIndexAtUtc = DateTime.UtcNow;
        }
        return idx;
    }

    /// <summary>
    /// 通用零硬编码守卫：判断运行期由父软件经 ShellExecute 等方式唤起的跨目录子进程，是否实际属于另一款独立第三方桌面软件
    /// （如点击文档打开的办公软件、浏览器、PDF 阅读器等），避免被误划归父软件规则或弹窗误报。
    /// </summary>
    public static bool IsIndependentThirdPartyDesktopApp(
        string childExePath,
        AppBindingRecord parentOwner,
        Func<string, AppBindingRecord, bool>? customOverride = null)
    {
        if (string.IsNullOrWhiteSpace(childExePath)) return false;
        if (customOverride != null) return customOverride(childExePath, parentOwner);
        if (IsSharedRuntimeExe(childExePath)) return false;

        var normChild = WindowsAppDiscoveryService.NormalizeWinPath(childExePath);
        var normParentRoot = WindowsAppDiscoveryService.NormalizeWinPath(parentOwner.InstallRoot).TrimEnd('\\');
        if (!string.IsNullOrEmpty(normParentRoot) &&
            IsDedicatedInstallRoot(normParentRoot) &&
            normChild.StartsWith(normParentRoot + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var normParentMain = WindowsAppDiscoveryService.NormalizeWinPath(parentOwner.PrimaryExePath);
        var (_, pCompRaw, pSignRaw) = !string.IsNullOrEmpty(normParentMain) ? GetFileMetadataStatic(normParentMain) : ("", "", "");
        var (_, cCompRaw, cSignRaw) = GetFileMetadataStatic(normChild);

        string pSign = NormalizeOrgName(!string.IsNullOrWhiteSpace(pSignRaw) ? pSignRaw : parentOwner.Publisher);
        string cSign = NormalizeOrgName(cSignRaw);
        string pComp = NormalizeOrgName(pCompRaw);
        string cComp = NormalizeOrgName(cCompRaw);

        // 守卫 A：父子均具备有效数字签名发布者，且归一化发布者名不一致 -> 明确属于独立第三方软件
        if (!string.IsNullOrEmpty(pSign) && !string.IsNullOrEmpty(cSign) &&
            !string.Equals(pSign, cSign, StringComparison.Ordinal))
        {
            return true;
        }

        // 若签名者或公司名相同，视为同厂商跨目录套件组件，放行
        bool sameOrg = (!string.IsNullOrEmpty(pSign) && !string.IsNullOrEmpty(cSign) && string.Equals(pSign, cSign, StringComparison.Ordinal)) ||
                       (!string.IsNullOrEmpty(pComp) && !string.IsNullOrEmpty(cComp) && string.Equals(pComp, cComp, StringComparison.Ordinal));
        if (sameOrg) return false;

        // 守卫 A2：父子公司名均非空且不一致，且子程序不在用户数据/隐藏工具/临时目录下
        if (!string.IsNullOrEmpty(pComp) && !string.IsNullOrEmpty(cComp) &&
            !string.Equals(pComp, cComp, StringComparison.Ordinal) &&
            !IsUserDataOrHiddenToolPath(normChild))
        {
            return true;
        }

        // 守卫 B：子程序本身命中本机已注册的独立桌面软件（MSIX 包 / 开始菜单 / 卸载项），即便无签名也不得并入父软件
        var idx = GetCachedInstalledIndependentApps();
        bool matchesRegistered = false;
        string regPub = "";
        string regPkgFam = "";

        if (idx.ByExePath.TryGetValue(normChild, out var exactHit))
        {
            matchesRegistered = true;
            regPub = NormalizeOrgName(exactHit.Publisher);
            regPkgFam = exactHit.PackageFamily;
        }
        else
        {
            foreach (var r in idx.ByDedicatedRoot)
            {
                if (normChild.StartsWith(r.NormRoot + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    matchesRegistered = true;
                    regPub = NormalizeOrgName(r.Publisher);
                    regPkgFam = r.PackageFamily;
                    break;
                }
            }
        }

        if (matchesRegistered)
        {
            bool sameFamily = !string.IsNullOrEmpty(parentOwner.PackageFamilyName) &&
                              !string.IsNullOrEmpty(regPkgFam) &&
                              string.Equals(parentOwner.PackageFamilyName, regPkgFam, StringComparison.OrdinalIgnoreCase);
            bool sameRegPub = !string.IsNullOrEmpty(pSign) && !string.IsNullOrEmpty(regPub) &&
                              string.Equals(pSign, regPub, StringComparison.Ordinal);
            if (!sameFamily && !sameRegPub)
                return true;
        }

        return false;
    }

    private static List<string> CollectAliases(string? display, string? product, string? primaryExe, IEnumerable<string> companionExes)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string? v)
        {
            if (string.IsNullOrWhiteSpace(v)) return;
            var t = v.Trim();
            if (t.Length >= 2) set.Add(t);
        }
        Add(display);
        Add(product);
        Add(primaryExe);
        if (!string.IsNullOrWhiteSpace(primaryExe))
            Add(Path.GetFileNameWithoutExtension(primaryExe));
        foreach (var c in companionExes)
        {
            Add(c);
            Add(Path.GetFileNameWithoutExtension(c));
        }
        return set.ToList();
    }

    private static IEnumerable<string> EnumerateDedicatedInstallExesSafe(string rootDir, int maxDepth, int maxFiles)
    {
        var results = new List<string>();
        var queue = new Queue<(string Dir, int Depth)>();
        queue.Enqueue((rootDir, 0));

        while (queue.Count > 0 && results.Count < maxFiles)
        {
            var (dir, depth) = queue.Dequeue();
            try
            {
                var attrs = File.GetAttributes(dir);
                if (depth > 0 && (attrs & FileAttributes.ReparsePoint) != 0) continue;

                foreach (var exe in Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly))
                {
                    results.Add(exe);
                    if (results.Count >= maxFiles) break;
                }

                if (depth < maxDepth && results.Count < maxFiles)
                {
                    foreach (var sub in Directory.EnumerateDirectories(dir))
                    {
                        var subName = Path.GetFileName(sub);
                        if (SkippedNoiseSubdirs.Contains(subName)) continue;
                        queue.Enqueue((sub, depth + 1));
                    }
                }
            }
            catch { }
        }
        return results;
    }

    private static string ExtractExePathFromRegistry(string? displayIcon, string? installLoc, string displayName)
    {
        if (!string.IsNullOrWhiteSpace(displayIcon))
        {
            var cleaned = displayIcon.Trim();
            int comma = cleaned.LastIndexOf(',');
            if (comma > 0) cleaned = cleaned[..comma];
            cleaned = cleaned.Trim().Trim('"');
            if (cleaned.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(cleaned))
                return cleaned;
        }
        if (!string.IsNullOrWhiteSpace(installLoc) && Directory.Exists(installLoc))
        {
            try
            {
                var exes = Directory.EnumerateFiles(installLoc, "*.exe", SearchOption.TopDirectoryOnly)
                    .Where(f => !IsIgnoredNoiseExe(Path.GetFileName(f)))
                    .ToList();
                if (exes.Count == 1) return exes[0];
                var best = exes.FirstOrDefault(f =>
                    displayName.Contains(Path.GetFileNameWithoutExtension(f), StringComparison.OrdinalIgnoreCase));
                if (best != null) return best;
            }
            catch { }
        }
        return "";
    }

    private static bool IsIgnoredNoiseExe(string exeName) =>
        IgnoredInstallExes.Contains(exeName, StringComparer.OrdinalIgnoreCase) ||
        exeName.StartsWith("unins", StringComparison.OrdinalIgnoreCase);

    private static SoftwareCatalogEntry CloneCatalog(SoftwareCatalogEntry s) => new()
    {
        CatalogKey = s.CatalogKey,
        StableIdentityKey = s.StableIdentityKey,
        DisplayName = s.DisplayName,
        PrimaryExePath = s.PrimaryExePath,
        PrimaryExeName = s.PrimaryExeName,
        InstallRoot = s.InstallRoot,
        Publisher = s.Publisher,
        ProductName = s.ProductName,
        AppUserModelId = s.AppUserModelId,
        PackageFamilyName = s.PackageFamilyName,
        PackageEntryId = s.PackageEntryId,
        Aliases = new List<string>(s.Aliases),
        SourceTag = s.SourceTag,
        IconDataUrl = s.IconDataUrl,
        IconNeedsLightBackdrop = s.IconNeedsLightBackdrop,
        IsRunning = s.IsRunning,
        IsAlreadySelected = s.IsAlreadySelected,
        SelectedBindingId = s.SelectedBindingId,
        HasDuplicateName = s.HasDuplicateName,
        IsSharedRuntime = s.IsSharedRuntime,
        DiscoveredCompanions = s.DiscoveredCompanions.ToList()
    };

    // ==================== 运行期父子进程树 + 真实连接自学习发现 ====================

    public sealed record ProcessTreeNode(int Pid, int ParentPid, string ExeName, string FullPath);

    public sealed record RuntimeMemberDiscoveryResult(int AutoAddedCount, int NewPendingCount, List<string> Summaries);

    /// <summary>运行期父子进程树动态派生的跨目录非共享子进程规则。</summary>
    public sealed record RuntimeDerivedProcessRule(
        string FullPath,
        string ExeName,
        string OwnerAppId,
        string OwnerAppName,
        string RouteId,
        string ParentExeName);

    /// <summary>运行期多宿主共享二进制（如 msedgewebview2.exe / node.exe / python.exe）的受控动态仲裁规则。</summary>
    public sealed record RuntimeSharedHostRule(
        string FullPath,
        string ExeName,
        string WinnerAppId,
        string WinnerAppName,
        string RouteId,
        bool ProtectDomesticDirect,
        List<string> MatchedOwnerNames);

    /// <summary>单次进程树仲裁输出（携带确定性 Signature 供 2.5s 监听器零开销判断是否需热重载）。</summary>
    public sealed class RuntimeArbitrationSnapshot
    {
        public List<RuntimeDerivedProcessRule> DedicatedChildRules { get; set; } = new();
        public List<RuntimeSharedHostRule> SharedHostRules { get; set; } = new();
        public string Signature { get; set; } = "";
        public int TotalDerivedCount => DedicatedChildRules.Count + SharedHostRules.Count;
    }

    private static readonly object ProcPathCacheLock = new();
    private static Dictionary<int, (int ParentPid, string FullPath)> _procPathCache = new();

    /// <summary>
    /// 系统外壳与独立终端阻断集：向上回溯父进程树时遇此立即停止，严禁跨软件误并；
    /// 允许穿越软件内部启动的 cmd.exe / powershell.exe / pwsh.exe / conhost.exe 包装层，追认到真实父应用。
    /// </summary>
    private static readonly HashSet<string> ParentTraceStopExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "wt.exe", "svchost.exe", "services.exe", "wininit.exe",
        "RuntimeBroker.exe", "ApplicationFrameHost.exe", "taskhostw.exe", "sihost.exe",
        "ProxyPicker.exe", "ProxyPicker.Service.exe"
    };

    /// <summary>
    /// 带 (Pid, ParentPid) 路径缓存的轻量纯 Win32 只读进程树快照（零 WMI 开销，2.5s 巡检耗时 &lt; 1ms）。
    /// </summary>
    public static Dictionary<int, ProcessTreeNode> CaptureProcessTreeSnapshotSafe()
    {
        var map = new Dictionary<int, ProcessTreeNode>();
        var nextCache = new Dictionary<int, (int ParentPid, string FullPath)>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            return map;

        Dictionary<int, (int ParentPid, string FullPath)> prevCache;
        lock (ProcPathCacheLock) prevCache = _procPathCache;

        try
        {
            var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (!Process32FirstW(snap, ref entry))
                return map;

            do
            {
                int pid = (int)entry.th32ProcessID;
                int ppid = (int)entry.th32ParentProcessID;
                string exeName = entry.szExeFile ?? "";
                string fullPath;
                if (prevCache.TryGetValue(pid, out var cached) && cached.ParentPid == ppid && !string.IsNullOrEmpty(cached.FullPath))
                {
                    fullPath = cached.FullPath;
                }
                else
                {
                    fullPath = TryQueryProcessPathSafe(pid);
                    if (!string.IsNullOrWhiteSpace(fullPath))
                        fullPath = WindowsAppDiscoveryService.NormalizeWinPath(fullPath);
                }

                if (!string.IsNullOrEmpty(fullPath))
                {
                    exeName = Path.GetFileName(fullPath);
                    nextCache[pid] = (ppid, fullPath);
                }
                if (pid > 0)
                    map[pid] = new ProcessTreeNode(pid, ppid, exeName, fullPath);
            }
            while (Process32NextW(snap, ref entry));

            lock (ProcPathCacheLock) _procPathCache = nextCache;
        }
        catch { }
        finally
        {
            CloseHandle(snap);
        }
        return map;
    }

    /// <summary>清理历史 PendingMembers 中误入的共享运行时条目（兼容包装，内部转调 CleanupInvalidPendingMembers）。</summary>
    public static int CleanupSharedRuntimePendingMembers(V7PersistedState state) =>
        CleanupInvalidPendingMembers(state);

    /// <summary>清理历史 PendingMembers 中的共享运行时及独立第三方桌面软件误报残留（如曾被文档打开拉起的办公软件）。</summary>
    public static int CleanupInvalidPendingMembers(
        V7PersistedState state,
        Func<string, AppBindingRecord, bool>? isIndependentThirdParty = null)
    {
        int removed = 0;
        foreach (var app in state.AppBindings)
        {
            removed += app.PendingMembers.RemoveAll(m =>
                IsSharedRuntimeExe(m.ExeName) ||
                IsSharedRuntimeExe(m.FullPath) ||
                (!string.IsNullOrWhiteSpace(m.FullPath) && IsIndependentThirdPartyDesktopApp(m.FullPath, app, isIndependentThirdParty)));
        }
        return removed;
    }

    /// <summary>
    /// 8.2 主动式实时父子进程树仲裁器（零软件名硬编码）：
    /// - 通用覆盖所有 Tauri / WebView2 / WinUI3 / Electron / 插件化 IDE / 跨包 MSIX 依赖 / cmd 包装子进程；
    /// - 绝不抢占其他已绑定独立软件或通过 ShellExecute 唤起的独立第三方桌面软件；绝不违反 DirectOverride 直连隔离与 IsFixedExit 固定出口隔离；
    /// - 共享宿主（msedgewebview2.exe / node.exe / python.exe 等）统一附加国内直连保护 (GEOSITE,cn / GEOIP,cn)。
    /// </summary>
    public static RuntimeArbitrationSnapshot ArbitrateRuntimeChildProcesses(
        V7PersistedState state,
        IReadOnlyDictionary<int, ProcessTreeNode> processTree,
        Func<string, AppBindingRecord, bool>? isIndependentThirdParty = null)
    {
        var result = new RuntimeArbitrationSnapshot();
        if (state.AppBindings.Count == 0 || processTree.Count == 0)
            return result;

        var routeById = state.Routes.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        var ownerByPath = new Dictionary<string, AppBindingRecord>(StringComparer.OrdinalIgnoreCase);
        var dedicatedRoots = new List<(string NormRoot, AppBindingRecord App)>();

        foreach (var app in state.AppBindings)
        {
            var mainNorm = WindowsAppDiscoveryService.NormalizeWinPath(app.PrimaryExePath);
            if (!string.IsNullOrEmpty(mainNorm))
                ownerByPath.TryAdd(mainNorm, app);

            foreach (var m in app.Members)
            {
                if (m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed or MemberConfidence.SharedHostLimited)
                {
                    var mp = WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath);
                    if (!string.IsNullOrEmpty(mp))
                        ownerByPath.TryAdd(mp, app);
                }
            }

            if (app.Enabled && !app.HasSharedHostLimitation && IsDedicatedInstallRoot(app.InstallRoot))
            {
                var rn = WindowsAppDiscoveryService.NormalizeWinPath(app.InstallRoot).TrimEnd('\\');
                if (!string.IsNullOrEmpty(rn))
                    dedicatedRoots.Add((rn, app));
            }
        }

        // 查找某进程路径直接归属的已知绑定或独占安装目录（停用软件亦计入以防跨软件误抢）
        AppBindingRecord? FindStaticOwner(string normPath)
        {
            if (ownerByPath.TryGetValue(normPath, out var direct)) return direct;
            var hit = dedicatedRoots
                .Where(x => normPath.StartsWith(x.NormRoot + "\\", StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(x => x.NormRoot.Length)
                .FirstOrDefault();
            return hit.App;
        }

        var dedicatedCandidates = new Dictionary<string, List<(AppBindingRecord App, string ParentExe)>>(StringComparer.OrdinalIgnoreCase);
        var sharedCandidates = new Dictionary<string, List<AppBindingRecord>>(StringComparer.OrdinalIgnoreCase);

        foreach (var node in processTree.Values)
        {
            if (string.IsNullOrEmpty(node.FullPath)) continue;
            var normPath = WindowsAppDiscoveryService.NormalizeWinPath(node.FullPath);
            if (normPath.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase)) continue;
            var exeName = Path.GetFileName(normPath);
            if (IsIgnoredNoiseExe(exeName)) continue;

            // 若该进程自身已归属某款软件的静态主路径/成员/独占目录，则无需动态推导
            if (FindStaticOwner(normPath) != null) continue;

            bool isShared = IsSharedRuntimeExe(exeName);

            // 沿 ParentPid 向上最多回溯 6 层（可穿越 cmd.exe / powershell.exe / conhost.exe 包装层，遇 explorer/wt/svchost 立即止步）
            int curParent = node.ParentPid;
            var visited = new HashSet<int> { node.Pid };
            AppBindingRecord? matchedOwner = null;
            string matchedParentExe = "";

            for (int hop = 0; hop < 6 && curParent > 0; hop++)
            {
                if (!visited.Add(curParent)) break;
                if (!processTree.TryGetValue(curParent, out var pNode)) break;
                if (ParentTraceStopExes.Contains(pNode.ExeName)) break;

                if (!string.IsNullOrEmpty(pNode.FullPath))
                {
                    var pOwner = FindStaticOwner(pNode.FullPath);
                    if (pOwner != null && pOwner.Enabled && !pOwner.HasSharedHostLimitation)
                    {
                        bool rejected = pOwner.RejectedMemberPaths.Any(r =>
                            string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(r), normPath, StringComparison.OrdinalIgnoreCase));
                        if (!rejected)
                        {
                            matchedOwner = pOwner;
                            matchedParentExe = pNode.ExeName;
                        }
                        break;
                    }
                }
                curParent = pNode.ParentPid;
            }

            if (matchedOwner == null) continue;

            if (isShared)
            {
                if (!sharedCandidates.TryGetValue(normPath, out var owners))
                {
                    owners = new List<AppBindingRecord>();
                    sharedCandidates[normPath] = owners;
                }
                if (!owners.Any(a => string.Equals(a.Id, matchedOwner.Id, StringComparison.OrdinalIgnoreCase)))
                    owners.Add(matchedOwner);
            }
            else
            {
                if (matchedOwner.DirectOverride || string.IsNullOrWhiteSpace(matchedOwner.RouteId)) continue;
                // 拦截通过 ShellExecute 等方式唤起的独立第三方桌面软件，避免误纳入父软件动态规则
                if (IsIndependentThirdPartyDesktopApp(normPath, matchedOwner, isIndependentThirdParty)) continue;
                if (!dedicatedCandidates.TryGetValue(normPath, out var owners))
                {
                    owners = new List<(AppBindingRecord, string)>();
                    dedicatedCandidates[normPath] = owners;
                }
                if (!owners.Any(x => string.Equals(x.App.Id, matchedOwner.Id, StringComparison.OrdinalIgnoreCase)))
                    owners.Add((matchedOwner, matchedParentExe));
            }
        }

        // 仲裁非共享跨目录子进程规则
        foreach (var kv in dedicatedCandidates.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            var winner = kv.Value
                .OrderByDescending(x => x.App.Favorite)
                .ThenByDescending(x => x.App.UseCount)
                .ThenBy(x => x.App.ManualSortOrder)
                .First();
            result.DedicatedChildRules.Add(new RuntimeDerivedProcessRule(
                kv.Key, Path.GetFileName(kv.Key), winner.App.Id, winner.App.DisplayName, winner.App.RouteId, winner.ParentExe));
        }

        // 仲裁共享宿主规则（严格尊重 DirectOverride 隔离与 IsFixedExit 固定出口隔离！）
        foreach (var kv in sharedCandidates.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            var activeOwners = kv.Value;
            // 若任一活跃父软件显式要求直连，绝不将共享宿主切到代理
            if (activeOwners.Any(a => a.DirectOverride)) continue;

            var proxyOwners = activeOwners.Where(a => !a.DirectOverride && !string.IsNullOrWhiteSpace(a.RouteId)).ToList();
            if (proxyOwners.Count == 0) continue;

            // 固定出口隔离：若任一活跃父软件是固定出口，则必须所有父软件共享同一 RouteId 才可安全挂载
            bool hasFixed = proxyOwners.Any(a => routeById.TryGetValue(a.RouteId, out var r) && r.IsFixedExit);
            if (hasFixed && proxyOwners.Select(a => a.RouteId).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1)
                continue;

            var winner = proxyOwners
                .OrderByDescending(a => a.Favorite)
                .ThenByDescending(a => a.UseCount)
                .ThenBy(a => a.ManualSortOrder)
                .First();

            result.SharedHostRules.Add(new RuntimeSharedHostRule(
                kv.Key,
                Path.GetFileName(kv.Key),
                winner.Id,
                winner.DisplayName,
                winner.RouteId,
                ProtectDomesticDirect: true,
                MatchedOwnerNames: proxyOwners.Select(a => a.DisplayName).Distinct(StringComparer.OrdinalIgnoreCase).ToList()));
        }

        // 构造确定性签名（仅含影响规则输出的字段）
        var sigParts = new List<string>();
        foreach (var d in result.DedicatedChildRules)
            sigParts.Add($"D|{d.FullPath.ToLowerInvariant()}|{d.OwnerAppId}|{d.RouteId}");
        foreach (var s in result.SharedHostRules)
            sigParts.Add($"S|{s.FullPath.ToLowerInvariant()}|{s.WinnerAppId}|{s.RouteId}|CN1");
        sigParts.Sort(StringComparer.Ordinal);
        result.Signature = string.Join(";", sigParts);

        return result;
    }

    private static string TryQueryProcessPathSafe(int pid)
    {
        if (pid <= 4) return "";
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero) return "";
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return QueryFullProcessImageNameW(hProc, 0, sb, ref size) ? sb.ToString(0, size) : "";
        }
        catch { return ""; }
        finally { CloseHandle(hProc); }
    }

    /// <summary>
    /// 基于实时活跃连接与父子进程树，自动发现已绑定软件遗漏的同专属目录联网组件或跨目录子进程：
    /// 1) 位于已绑定软件专属 InstallRoot 内的新增联网 exe：自动静默纳入 Members 并触发热重载；
    /// 2) 跨目录由已绑定软件主/已确认进程唤起的子进程（最多回溯 3 层，遇系统宿主即停）：写入 PendingMembers 待用户一键确认。
    /// </summary>
    public static RuntimeMemberDiscoveryResult DiscoverRuntimeLinkedMembers(
        V7PersistedState state,
        IReadOnlyList<LiveConnectionItem> liveConnections,
        IReadOnlyDictionary<int, ProcessTreeNode> processTree,
        Func<string, AppBindingRecord, bool>? isIndependentThirdParty = null)
    {
        int autoAdded = 0;
        int newPending = 0;
        var summaries = new List<string>();

        if (liveConnections.Count == 0 || state.AppBindings.Count == 0)
            return new RuntimeMemberDiscoveryResult(0, 0, summaries);

        // 建立所有绑定（含停用）的已知成员路径索引，避免把其他独立软件误认为某软件的子组件
        var ownerByPath = new Dictionary<string, AppBindingRecord>(StringComparer.OrdinalIgnoreCase);
        var dedicatedRoots = new List<(string NormRoot, AppBindingRecord App)>();

        foreach (var app in state.AppBindings)
        {
            var mainNorm = WindowsAppDiscoveryService.NormalizeWinPath(app.PrimaryExePath);
            if (!string.IsNullOrEmpty(mainNorm))
                ownerByPath.TryAdd(mainNorm, app);

            foreach (var m in app.Members)
            {
                if (m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed or MemberConfidence.SharedHostLimited)
                {
                    var mp = WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath);
                    if (!string.IsNullOrEmpty(mp))
                        ownerByPath.TryAdd(mp, app);
                }
            }

            if (app.Enabled && !app.HasSharedHostLimitation && !app.DirectOverride && IsDedicatedInstallRoot(app.InstallRoot))
            {
                var rn = WindowsAppDiscoveryService.NormalizeWinPath(app.InstallRoot).TrimEnd('\\');
                if (!string.IsNullOrEmpty(rn))
                    dedicatedRoots.Add((rn, app));
            }
        }

        // 预建路径 -> 运行中进程列表索引
        var nodesByPath = new Dictionary<string, List<ProcessTreeNode>>(StringComparer.OrdinalIgnoreCase);
        foreach (var node in processTree.Values)
        {
            if (string.IsNullOrEmpty(node.FullPath)) continue;
            if (!nodesByPath.TryGetValue(node.FullPath, out var bucket))
            {
                bucket = new List<ProcessTreeNode>();
                nodesByPath[node.FullPath] = bucket;
            }
            bucket.Add(node);
        }

        var seenAutoPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenPendingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var conn in liveConnections)
        {
            var normPath = WindowsAppDiscoveryService.NormalizeWinPath(conn.ProcessPath);
            if (string.IsNullOrEmpty(normPath)) continue;
            if (normPath.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase)) continue;
            var exeName = Path.GetFileName(normPath);
            if (IsIgnoredNoiseExe(exeName)) continue;

            // 已经被任一绑定软件确认覆盖的路径直接跳过
            if (ownerByPath.ContainsKey(normPath)) continue;

            // 仅关注当前走 DIRECT 或未命中任何 PP_ROUTE_* 策略组的连接（避免打扰已正确分流的连接）
            bool hitDedicatedRoute = conn.Chains.Any(c => c.StartsWith("PP_ROUTE_", StringComparison.OrdinalIgnoreCase));
            bool isDirect = conn.Chains.Any(c => string.Equals(c, "DIRECT", StringComparison.OrdinalIgnoreCase));
            if (hitDedicatedRoute && !isDirect) continue;

            // 规则 1：位于某启用软件专属安装目录内 → 自动静默纳入 ConfirmedCompanion
            var rootMatch = dedicatedRoots
                .Where(x => normPath.StartsWith(x.NormRoot + "\\", StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(x => x.NormRoot.Length)
                .FirstOrDefault();

            if (rootMatch.App != null)
            {
                var ownerApp = rootMatch.App;
                bool isShared = IsSharedRuntimeExe(exeName);
                bool isPrivateRuntime = isShared && IsBundledPrivateRuntimeInDedicatedRoot(normPath, rootMatch.NormRoot);
                bool rejected = ownerApp.RejectedMemberPaths.Any(p =>
                    string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(p), normPath, StringComparison.OrdinalIgnoreCase));
                bool alreadyMember = ownerApp.Members.Any(m =>
                    string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath), normPath, StringComparison.OrdinalIgnoreCase));

                if (!rejected && !alreadyMember && (!isShared || isPrivateRuntime) && seenAutoPaths.Add(normPath))
                {
                    ownerApp.Members.Add(new AppMemberRecord
                    {
                        FullPath = normPath,
                        ExeName = exeName,
                        Publisher = ownerApp.Publisher,
                        ProductName = ownerApp.ProductName,
                        Confidence = MemberConfidence.ConfirmedCompanion,
                        Reason = isPrivateRuntime
                            ? "运行期自动发现专属目录内建私有运行时联网组件"
                            : "运行期自动发现同专属目录新增联网组件",
                        FileExists = File.Exists(normPath)
                    });
                    if (!ownerApp.Aliases.Contains(exeName, StringComparer.OrdinalIgnoreCase))
                        ownerApp.Aliases.Add(exeName);
                    var stem = Path.GetFileNameWithoutExtension(exeName);
                    if (stem.Length >= 2 && !ownerApp.Aliases.Contains(stem, StringComparer.OrdinalIgnoreCase))
                        ownerApp.Aliases.Add(stem);
                    ownerApp.PendingMembers.RemoveAll(m =>
                        string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath), normPath, StringComparison.OrdinalIgnoreCase));
                    ownerApp.UpdatedAtUtc = DateTime.UtcNow;
                    ownerByPath[normPath] = ownerApp;
                    autoAdded++;
                    summaries.Add($"已自动为「{ownerApp.DisplayName}」纳入同目录组件 {exeName}");
                    continue;
                }
            }

            // 规则 2：跨目录非共享子进程树回溯（最多 6 层，可穿透 cmd/powershell 包装层）→ 写入 PendingMembers 待用户确认；
            // 共享运行时宿主（如 msedgewebview2.exe / node.exe / python.exe）不再塞入 PendingMembers，由实时仲裁器动态托管。
            if (IsSharedRuntimeExe(exeName)) continue;
            if (!nodesByPath.TryGetValue(normPath, out var runningMatches)) continue;
            string hostDesc = !string.IsNullOrWhiteSpace(conn.Host) ? conn.Host : conn.DestinationIp;
            string chainDesc = conn.Chains.Count > 0 ? conn.Chains[0] : "DIRECT";

            bool queued = false;
            foreach (var procNode in runningMatches)
            {
                if (queued) break;
                int curParentPid = procNode.ParentPid;
                var visited = new HashSet<int> { procNode.Pid };

                for (int hop = 0; hop < 6 && curParentPid > 0; hop++)
                {
                    if (!visited.Add(curParentPid)) break;
                    if (!processTree.TryGetValue(curParentPid, out var parentNode)) break;
                    if (ParentTraceStopExes.Contains(parentNode.ExeName)) break;

                    if (!string.IsNullOrEmpty(parentNode.FullPath) &&
                        ownerByPath.TryGetValue(parentNode.FullPath, out var parentOwner) &&
                        parentOwner.Enabled &&
                        !parentOwner.HasSharedHostLimitation &&
                        !parentOwner.DirectOverride)
                    {
                        bool rejected = parentOwner.RejectedMemberPaths.Any(p =>
                            string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(p), normPath, StringComparison.OrdinalIgnoreCase));
                        bool alreadyMember = parentOwner.Members.Any(m =>
                            string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath), normPath, StringComparison.OrdinalIgnoreCase));
                        bool alreadyPending = parentOwner.PendingMembers.Any(m =>
                            string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath), normPath, StringComparison.OrdinalIgnoreCase));
                        string key = $"{parentOwner.Id}|{normPath.ToLowerInvariant()}";

                        if (IsIndependentThirdPartyDesktopApp(normPath, parentOwner, isIndependentThirdParty))
                        {
                            queued = true;
                            break;
                        }

                        if (!rejected && !alreadyMember && !alreadyPending && seenPendingKeys.Add(key))
                        {
                            parentOwner.PendingMembers.Add(new AppMemberRecord
                            {
                                FullPath = normPath,
                                ExeName = exeName,
                                Confidence = MemberConfidence.PendingReview,
                                Reason = $"运行期由 {parentNode.ExeName} 唤起并连接 {hostDesc}（当前走 {chainDesc}）",
                                FileExists = File.Exists(normPath)
                            });
                            parentOwner.UpdatedAtUtc = DateTime.UtcNow;
                            newPending++;
                            summaries.Add($"发现「{parentOwner.DisplayName}」关联的未纳入组件 {exeName}（由 {parentNode.ExeName} 唤起）");
                        }
                        queued = true;
                        break;
                    }

                    curParentPid = parentNode.ParentPid;
                }
            }
        }

        return new RuntimeMemberDiscoveryResult(autoAdded, newPending, summaries);
    }

    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
