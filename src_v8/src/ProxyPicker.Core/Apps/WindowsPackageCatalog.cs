using System.Runtime.InteropServices;
using System.Xml.Linq;
using Microsoft.Win32;

namespace ProxyPicker.Core.Apps;

/// <summary>
/// Windows 已注册 MSIX / AppX 应用包与 shell:AppsFolder 入口的通用只读元数据适配器：
/// - 绝不硬编码任何品牌、应用名、图标或路径；
/// - 仅以只读方式读取注册表 AppModel 仓库、包内 AppxManifest.xml 与 Shell AppsFolder 友好名，绝不启动任何程序；
/// - 严格校验本地固定盘路径，拒绝目录穿越 (..) 与符号链接/重解析点 (ReparsePoint)；
/// - 精确区分：
///   1) 同包多个独立 <Application> 入口（彼此独立，绝不错误合并）；
///   2) 同包清单声明的专属非独立后台可执行文件（如位于任意深层子目录包括 resources\ 下的配套进程）；
///   3) 共享运行时宿主（node.exe / python.exe / msedgewebview2.exe 等，明确标示受限，绝不跨软件横扫）。
/// </summary>
public static class WindowsPackageCatalog
{
    public sealed class PackageEntryInfo
    {
        public string PackageFamilyName { get; set; } = "";
        public string PackageFullName { get; set; } = "";
        public string EntryId { get; set; } = "";
        public string AppUserModelId => string.IsNullOrEmpty(PackageFamilyName) || string.IsNullOrEmpty(EntryId)
            ? ""
            : $"{PackageFamilyName}!{EntryId}";
        public string StableIdentityKey => !string.IsNullOrEmpty(AppUserModelId)
            ? $"msix:{AppUserModelId.ToLowerInvariant()}"
            : "";
        public string DisplayName { get; set; } = "";
        public string Publisher { get; set; } = "";
        public string InstallRoot { get; set; } = "";
        public string PrimaryExePath { get; set; } = "";
        /// <summary>同包内除当前入口外的所有其他独立 <Application> 入口路径（绝不自动并入本入口）。</summary>
        public HashSet<string> OtherIndependentEntryPaths { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>同包清单 FirewallRules / 扩展中明确声明、经本地安全核验的非独立配套程序路径。</summary>
        public List<DeclaredPackageMember> DeclaredMembers { get; set; } = new();
    }

    public sealed class DeclaredPackageMember
    {
        public string FullPath { get; set; } = "";
        public string ExeName { get; set; } = "";
        public string SourceKind { get; set; } = ""; // ManifestFirewallRule | ManifestExtension | ManifestComServer
        public bool IsSharedRuntime { get; set; }
    }

    public sealed class ShellAppEntry
    {
        public string Name { get; set; } = "";
        public string AppUserModelId { get; set; } = "";
        public bool IsPackageAumid => AppUserModelId.Contains('!') && !AppUserModelId.Contains('\\');
    }

    private static readonly object CacheLock = new();
    private static List<PackageEntryInfo>? _cachedPackages;
    private static Dictionary<string, string>? _cachedShellDisplayNames;
    private static DateTime _cacheAtUtc = DateTime.MinValue;

    /// <summary>只读枚举当前用户已注册的本地 MSIX/AppX 桌面应用入口（带 2 分钟内存缓存，支持强制刷新）。</summary>
    public static List<PackageEntryInfo> EnumerateInstalledPackageEntries(bool forceRefresh = false)
    {
        lock (CacheLock)
        {
            if (!forceRefresh && _cachedPackages != null && (DateTime.UtcNow - _cacheAtUtc).TotalMinutes < 2)
                return _cachedPackages;
        }

        var shellNames = EnumerateShellAppsFolderNames();
        var results = new List<PackageEntryInfo>();
        var seenAumid = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 读取当前用户与系统已注册 AppModel 包安装位置（纯只读注册表，无 PowerShell 启动开销）
        var pkgRoots = new List<(string FullName, string InstallDir)>();
        CollectAppModelPackagesFromRegistry(Registry.CurrentUser, @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages", pkgRoots);
        CollectAppModelPackagesFromRegistry(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModel\StateRepository\Cache\Package\Data", pkgRoots);

        // 去重并优先保留最新目录存在项
        var dedupPkg = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (fullName, dir) in pkgRoots)
        {
            if (string.IsNullOrWhiteSpace(fullName) || string.IsNullOrWhiteSpace(dir)) continue;
            if (!Directory.Exists(dir)) continue;
            dedupPkg[fullName] = dir;
        }

        foreach (var (fullName, installDir) in dedupPkg)
        {
            try
            {
                var manifestPath = Path.Combine(installDir, "AppxManifest.xml");
                if (!File.Exists(manifestPath)) continue;
                var entries = ParsePackageManifestSafe(fullName, installDir, manifestPath, shellNames);
                foreach (var e in entries)
                {
                    if (!string.IsNullOrEmpty(e.AppUserModelId) && seenAumid.Add(e.AppUserModelId))
                        results.Add(e);
                }
            }
            catch { }
        }

        lock (CacheLock)
        {
            _cachedPackages = results;
            _cachedShellDisplayNames = shellNames;
            _cacheAtUtc = DateTime.UtcNow;
        }
        return results;
    }

    /// <summary>
    /// 从历史 WindowsApps 路径反推 MSIX 包家族名（如 ...\WindowsApps\OpenAI.Codex_26.1215.8310.0_x64__2p2nqsd0c76g0\... -> OpenAI.Codex_2p2nqsd0c76g0），
    /// 零硬编码，适用于所有 Microsoft Store / MSIX 软件升级换目录后自动找回最新注册版本。
    /// </summary>
    public static bool TryExtractPackageFamilyFromWindowsAppsPath(
        string? fullPath,
        out string packageFamilyName,
        out string packageRootDir)
    {
        packageFamilyName = "";
        packageRootDir = "";
        if (string.IsNullOrWhiteSpace(fullPath)) return false;

        var norm = WindowsAppDiscoveryService.NormalizeWinPath(fullPath);
        const string marker = @"\WindowsApps\";
        int idx = norm.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return false;

        int segStart = idx + marker.Length;
        int segEnd = norm.IndexOf('\\', segStart);
        string pkgFolder = segEnd > segStart ? norm[segStart..segEnd] : norm[segStart..];
        if (string.IsNullOrWhiteSpace(pkgFolder)) return false;

        var parts = pkgFolder.Split('_');
        if (parts.Length < 5) return false;

        // PackageFullName 格式：<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>
        // 兼容 <Name> 本身含下划线的情况：从左向右寻找第一个四段数字版本号作为分隔点
        int verIdx = -1;
        for (int i = 1; i <= parts.Length - 4; i++)
        {
            if (IsFourPartVersion(parts[i])) { verIdx = i; break; }
        }
        if (verIdx < 1) return false;

        string name = string.Join('_', parts[..verIdx]);
        string pubId = parts[^1];
        if (string.IsNullOrWhiteSpace(name) || pubId.Length < 8 || !pubId.All(char.IsLetterOrDigit))
            return false;

        packageFamilyName = $"{name}_{pubId}";
        packageRootDir = norm[..(segStart + pkgFolder.Length)];
        return true;
    }

    private static bool IsFourPartVersion(string segment)
    {
        var nums = segment.Split('.');
        if (nums.Length != 4) return false;
        foreach (var n in nums)
            if (n.Length == 0 || !n.All(char.IsDigit)) return false;
        return true;
    }

    /// <summary>通过任意已规范化的 exe 路径反查其所属的 MSIX 注册包入口（不依赖提前扫描，升级换版本目录亦可重查）。</summary>
    public static PackageEntryInfo? FindPackageEntryForExePath(string normalizedExePath, bool forceRefresh = false)
    {
        if (string.IsNullOrWhiteSpace(normalizedExePath)) return null;
        var norm = WindowsAppDiscoveryService.NormalizeWinPath(normalizedExePath);
        var all = EnumerateInstalledPackageEntries(forceRefresh);

        // 1. 优先精确命中主入口路径
        var direct = all.FirstOrDefault(p => string.Equals(p.PrimaryExePath, norm, StringComparison.OrdinalIgnoreCase));
        if (direct != null) return direct;

        // 2. 其次命中某唯一包入口声明的专属成员路径（如深层后台 resources\xxx.exe）
        var owners = all.Where(p => p.DeclaredMembers.Any(m =>
            !m.IsSharedRuntime && string.Equals(m.FullPath, norm, StringComparison.OrdinalIgnoreCase))).ToList();
        if (owners.Count == 1) return owners[0];

        // 3. 再次检查是否位于只有一个入口的包安装根目录内（非独立入口）
        var inRoot = all.Where(p =>
            !string.IsNullOrEmpty(p.InstallRoot) &&
            norm.StartsWith(p.InstallRoot.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase) &&
            !p.OtherIndependentEntryPaths.Contains(norm)).ToList();
        if (inRoot.Count == 1) return inRoot[0];

        // 4. 若旧版目录已因自动升级被移除，从历史 WindowsApps 路径反推 PackageFamilyName 并匹配当前最新已注册入口
        if (TryExtractPackageFamilyFromWindowsAppsPath(norm, out var famName, out _))
        {
            var famMatches = all.Where(p => string.Equals(p.PackageFamilyName, famName, StringComparison.OrdinalIgnoreCase)).ToList();
            if (famMatches.Count == 1) return famMatches[0];
            if (famMatches.Count > 1)
            {
                var exeName = Path.GetFileName(norm);
                var sameExe = famMatches.FirstOrDefault(p =>
                    string.Equals(Path.GetFileName(p.PrimaryExePath), exeName, StringComparison.OrdinalIgnoreCase) ||
                    p.DeclaredMembers.Any(m => string.Equals(m.ExeName, exeName, StringComparison.OrdinalIgnoreCase)));
                if (sameExe != null) return sameExe;
            }
        }

        return null;
    }

    /// <summary>按稳定 PackageFamilyName + EntryId 查找当前最新安装版本（用于软件 MSIX 升级换目录后自动无缝刷新）。</summary>
    public static PackageEntryInfo? FindLatestEntryByFamily(string packageFamilyName, string entryId, bool forceRefresh = true)
    {
        if (string.IsNullOrWhiteSpace(packageFamilyName)) return null;
        var all = EnumerateInstalledPackageEntries(forceRefresh);
        return all.FirstOrDefault(p =>
            string.Equals(p.PackageFamilyName, packageFamilyName, StringComparison.OrdinalIgnoreCase) &&
            (string.IsNullOrEmpty(entryId) || string.Equals(p.EntryId, entryId, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>纯只读解析 AppxManifest.xml，提取所有独立入口、防火墙网络声明与扩展可执行成员。</summary>
    public static List<PackageEntryInfo> ParsePackageManifestSafe(
        string packageFullName,
        string installLocation,
        string manifestPath,
        IReadOnlyDictionary<string, string>? shellNames = null)
    {
        var list = new List<PackageEntryInfo>();
        if (!IsSafeFixedDriveRoot(installLocation, out var cleanRoot)) return list;

        XDocument doc;
        try { doc = XDocument.Load(manifestPath, LoadOptions.None); }
        catch { return list; }

        var rootEl = doc.Root;
        if (rootEl == null) return list;

        // 跳过框架包（Framework=true，如 VCLibs / WinAppRuntime）和纯资源包
        var props = rootEl.Elements().FirstOrDefault(e => e.Name.LocalName == "Properties");
        var isFramework = props?.Elements().FirstOrDefault(e => e.Name.LocalName == "Framework")?.Value?.Trim();
        if (string.Equals(isFramework, "true", StringComparison.OrdinalIgnoreCase)) return list;

        var identity = rootEl.Elements().FirstOrDefault(e => e.Name.LocalName == "Identity");
        var pkgName = identity?.Attribute("Name")?.Value?.Trim() ?? "";
        var pkgPublisherDisplay = props?.Elements().FirstOrDefault(e => e.Name.LocalName == "PublisherDisplayName")?.Value?.Trim() ?? "";
        var pkgDisplayName = props?.Elements().FirstOrDefault(e => e.Name.LocalName == "DisplayName")?.Value?.Trim() ?? "";

        var familyName = DerivePackageFamilyName(packageFullName, pkgName);
        if (string.IsNullOrEmpty(familyName)) return list;

        // 1. 收集包内全部 <Application Id="..." Executable="..."> 入口
        var appNodes = rootEl.Descendants().Where(e => e.Name.LocalName == "Application").ToList();
        var validEntries = new List<(string EntryId, string ExePath, string DisplayName)>();

        foreach (var appNode in appNodes)
        {
            var entryId = appNode.Attribute("Id")?.Value?.Trim() ?? "";
            var rawExe = appNode.Attribute("Executable")?.Value?.Trim() ?? "";
            if (string.IsNullOrEmpty(entryId) || string.IsNullOrEmpty(rawExe)) continue;
            if (!TryResolveVerifiedLocalExePath(cleanRoot, rawExe, out var exePath)) continue;

            var visual = appNode.Elements().FirstOrDefault(e => e.Name.LocalName == "VisualElements");
            var appListEntry = visual?.Attribute("AppListEntry")?.Value?.Trim() ?? "";
            if (string.Equals(appListEntry, "none", StringComparison.OrdinalIgnoreCase)) continue;

            var visName = visual?.Attribute("DisplayName")?.Value?.Trim() ?? "";
            var aumid = $"{familyName}!{entryId}";
            string resolvedName = "";
            if (shellNames != null && shellNames.TryGetValue(aumid, out var sn) && !string.IsNullOrWhiteSpace(sn))
                resolvedName = sn;
            else if (!string.IsNullOrWhiteSpace(visName) && !visName.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
                resolvedName = visName;
            else if (!string.IsNullOrWhiteSpace(pkgDisplayName) && !pkgDisplayName.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
                resolvedName = pkgDisplayName;
            else
                resolvedName = Path.GetFileNameWithoutExtension(exePath);

            validEntries.Add((entryId, exePath, resolvedName));
        }

        if (validEntries.Count == 0) return list;

        // 2. 收集包内所有网络防火墙声明 (FirewallRules) 与应用内服务/扩展声明的可执行文件（不硬编码任何文件名！）
        var declared = new Dictionary<string, DeclaredPackageMember>(StringComparer.OrdinalIgnoreCase);
        void AddDeclared(string? rawRel, string sourceKind)
        {
            if (string.IsNullOrWhiteSpace(rawRel)) return;
            if (!TryResolveVerifiedLocalExePath(cleanRoot, rawRel, out var full)) return;
            if (declared.ContainsKey(full)) return;
            var exeName = Path.GetFileName(full);
            // 位于当前应用包 InstallRoot 内部的子可执行文件（如 app\resources\cua_node\bin\node.exe）属于包内私有运行时，
            // 不会影响其他软件；仅包外系统共享宿主才标为 IsSharedRuntime = true。
            bool isInsideOwnPackage = full.StartsWith(cleanRoot, StringComparison.OrdinalIgnoreCase);
            declared[full] = new DeclaredPackageMember
            {
                FullPath = full,
                ExeName = exeName,
                SourceKind = sourceKind,
                IsSharedRuntime = !isInsideOwnPackage && SoftwareIdentityService.IsSharedRuntimeExe(exeName)
            };
        }

        foreach (var el in rootEl.Descendants())
        {
            var local = el.Name.LocalName;
            if (local == "FirewallRules" || local == "Rule")
            {
                AddDeclared(el.Attribute("Executable")?.Value, "ManifestFirewallRule");
            }
            else if (local is "Extension" or "OutOfProcessServer" or "ExeServer" or "DesktopExtension" or "FullTrustProcess")
            {
                AddDeclared(el.Attribute("Executable")?.Value, "ManifestExtension");
                var pathEl = el.Elements().FirstOrDefault(c => c.Name.LocalName == "Path");
                if (pathEl != null) AddDeclared(pathEl.Value, "ManifestComServer");
            }
        }

        var allIndependentPaths = new HashSet<string>(validEntries.Select(v => v.ExePath), StringComparer.OrdinalIgnoreCase);

        foreach (var (entryId, exePath, displayName) in validEntries)
        {
            var others = new HashSet<string>(allIndependentPaths.Where(p => !string.Equals(p, exePath, StringComparison.OrdinalIgnoreCase)), StringComparer.OrdinalIgnoreCase);

            // 若同包存在多个独立应用入口，仅在明确单一入口或该声明成员与主入口同目录树且非其他独立入口时挂靠
            var entryMembers = new List<DeclaredPackageMember>();
            foreach (var dm in declared.Values)
            {
                if (string.Equals(dm.FullPath, exePath, StringComparison.OrdinalIgnoreCase)) continue;
                if (others.Contains(dm.FullPath)) continue;

                // 单入口包：包内声明的非共享后台组件直接归属该唯一应用入口；
                // 多入口包：仅归属与当前入口位于同一子目录子树（且不在其他入口子目录内）的组件，防跨产品误并！
                if (validEntries.Count == 1)
                {
                    entryMembers.Add(dm);
                }
                else
                {
                    var mainDir = (Path.GetDirectoryName(exePath) ?? cleanRoot).TrimEnd('\\') + "\\";
                    if (dm.FullPath.StartsWith(mainDir, StringComparison.OrdinalIgnoreCase))
                        entryMembers.Add(dm);
                }
            }

            list.Add(new PackageEntryInfo
            {
                PackageFamilyName = familyName,
                PackageFullName = packageFullName,
                EntryId = entryId,
                DisplayName = displayName,
                Publisher = !pkgPublisherDisplay.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase) ? pkgPublisherDisplay : "",
                InstallRoot = cleanRoot.TrimEnd('\\'),
                PrimaryExePath = exePath,
                OtherIndependentEntryPaths = others,
                DeclaredMembers = entryMembers
            });
        }

        return list;
    }

    /// <summary>
    /// 校验包内相对路径为安全的本地固定盘 .exe 文件：
    /// 拒绝绝对路径、URL、目录穿越 (..)、及路径链上任意符号链接/重解析点 (ReparsePoint)。
    /// </summary>
    public static bool TryResolveVerifiedLocalExePath(string cleanRootWithSlash, string rawRelative, out string fullPath)
    {
        fullPath = "";
        if (string.IsNullOrWhiteSpace(rawRelative)) return false;
        var rel = rawRelative.Trim().Trim('"');
        if (rel.StartsWith('\\') || rel.StartsWith('/') || rel.Contains(':') ||
            rel.Split('\\', '/').Any(seg => seg == ".."))
            return false;

        try
        {
            var combined = Path.GetFullPath(Path.Combine(cleanRootWithSlash, rel));
            if (!combined.StartsWith(cleanRootWithSlash, StringComparison.OrdinalIgnoreCase)) return false;
            if (!combined.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
            if (!File.Exists(combined)) return false;

            // 沿路径逐级核验不存在符号链接/目录联接
            var cursor = cleanRootWithSlash.TrimEnd('\\');
            foreach (var part in combined[cleanRootWithSlash.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                cursor = Path.Combine(cursor, part);
                var attrs = File.GetAttributes(cursor);
                if ((attrs & FileAttributes.ReparsePoint) != 0) return false;
            }

            fullPath = WindowsAppDiscoveryService.NormalizeWinPath(combined);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsSafeFixedDriveRoot(string dir, out string cleanRootWithSlash)
    {
        cleanRootWithSlash = "";
        try
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return false;
            var full = Path.GetFullPath(dir).TrimEnd('\\') + "\\";
            if (full.Length < 4 || full[1] != ':') return false;
            var di = new DriveInfo(full[..1]);
            if (di.DriveType != DriveType.Fixed) return false;
            cleanRootWithSlash = full;
            return true;
        }
        catch { return false; }
    }

    private static string DerivePackageFamilyName(string packageFullName, string manifestIdentityName)
    {
        // PackageFullName 格式：<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>
        // PackageFamilyName 格式：<Name>_<PublisherId>
        if (string.IsNullOrWhiteSpace(packageFullName)) return "";
        var parts = packageFullName.Split('_');
        if (parts.Length >= 5)
        {
            var name = !string.IsNullOrWhiteSpace(manifestIdentityName) ? manifestIdentityName : parts[0];
            var pubId = parts[^1];
            if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(pubId))
                return $"{name}_{pubId}";
        }
        return "";
    }

    private static void CollectAppModelPackagesFromRegistry(RegistryKey hive, string subKeyPath, List<(string FullName, string InstallDir)> output)
    {
        try
        {
            using var key = hive.OpenSubKey(subKeyPath);
            if (key == null) return;
            foreach (var name in key.GetSubKeyNames())
            {
                try
                {
                    using var pk = key.OpenSubKey(name);
                    if (pk == null) continue;
                    var fullName = pk.GetValue("PackageFullName")?.ToString() ?? name;
                    var root = pk.GetValue("PackageRootFolder")?.ToString()
                               ?? pk.GetValue("InstalledLocation")?.ToString()
                               ?? "";
                    if (!string.IsNullOrWhiteSpace(root))
                        output.Add((fullName, root));
                }
                catch { }
            }
        }
        catch { }
    }

    /// <summary>
    /// 通过 Windows Shell COM 只读枚举 shell:AppsFolder，获取所有已注册入口的真实本地化显示名称与 AUMID。
    /// 无需启动 PowerShell 子进程，耗时通常 &lt; 40ms。
    /// </summary>
    public static Dictionary<string, string> EnumerateShellAppsFolderNames()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            // 使用 Windows Shell KnownFolder FOLDERID_AppsFolder ({1e87508d-89c2-42f0-8a7e-645a0f50ca58})
            Guid appsFolderGuid = new("1e87508d-89c2-42f0-8a7e-645a0f50ca58");
            Guid shellItem2Iid = typeof(IShellItem2).GUID;
            int hr = SHGetKnownFolderItem(ref appsFolderGuid, 0, IntPtr.Zero, ref shellItem2Iid, out var folderItem);
            if (hr < 0 || folderItem == null) return map;

            try
            {
                Guid bhidEnum = new("94f60519-2850-4924-aa5a-d15e84868039"); // BHID_EnumItems
                Guid enumIid = typeof(IEnumShellItems).GUID;
                if (folderItem.BindToHandler(IntPtr.Zero, ref bhidEnum, ref enumIid, out var enumerator) < 0 || enumerator == null)
                    return map;

                try
                {
                    var pkeyAppUserModelId = new PropertyKey(new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), 5);
                    while (enumerator.Next(1, out var child, out var fetched) == 0 && fetched == 1 && child != null)
                    {
                        try
                        {
                            if (child is IShellItem2 item2)
                            {
                                string displayName = "";
                                if (item2.GetDisplayName(SIGDN.NORMALDISPLAY, out var pName) == 0 && pName != IntPtr.Zero)
                                {
                                    displayName = Marshal.PtrToStringUni(pName) ?? "";
                                    Marshal.FreeCoTaskMem(pName);
                                }
                                string aumid = "";
                                if (item2.GetString(ref pkeyAppUserModelId, out var pAumid) == 0 && pAumid != IntPtr.Zero)
                                {
                                    aumid = Marshal.PtrToStringUni(pAumid) ?? "";
                                    Marshal.FreeCoTaskMem(pAumid);
                                }
                                if (!string.IsNullOrWhiteSpace(aumid) && !string.IsNullOrWhiteSpace(displayName))
                                    map[aumid.Trim()] = displayName.Trim();
                            }
                        }
                        catch { }
                        finally { Marshal.FinalReleaseComObject(child); }
                    }
                }
                finally { Marshal.FinalReleaseComObject(enumerator); }
            }
            finally { Marshal.FinalReleaseComObject(folderItem); }
        }
        catch { }
        return map;
    }

    // ==================== Shell COM 只读互操作定义 ====================

    private enum SIGDN : uint { NORMALDISPLAY = 0x00000000 }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct PropertyKey
    {
        public Guid fmtid;
        public uint pid;
        public PropertyKey(Guid g, uint p) { fmtid = g; pid = p; }
    }

    [DllImport("shell32.dll", ExactSpelling = true)]
    private static extern int SHGetKnownFolderItem(
        ref Guid rfid,
        uint flags,
        IntPtr hToken,
        ref Guid riid,
        [MarshalAs(UnmanagedType.Interface)] out IShellItem2 ppv);

    [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        [PreserveSig] int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, [MarshalAs(UnmanagedType.Interface)] out IEnumShellItems ppv);
        [PreserveSig] int GetParent(out IShellItem ppsi);
        [PreserveSig] int GetDisplayName(SIGDN sigdnName, out IntPtr ppszName);
        [PreserveSig] int GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        [PreserveSig] int Compare(IShellItem psi, uint hint, out int piOrder);
    }

    [ComImport, Guid("7e9fb0d3-919f-4307-ab2e-9b1860310c93"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem2
    {
        [PreserveSig] int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, [MarshalAs(UnmanagedType.Interface)] out IEnumShellItems ppv);
        [PreserveSig] int GetParent(out IShellItem ppsi);
        [PreserveSig] int GetDisplayName(SIGDN sigdnName, out IntPtr ppszName);
        [PreserveSig] int GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        [PreserveSig] int Compare(IShellItem psi, uint hint, out int piOrder);
        [PreserveSig] int GetPropertyStore(int flags, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetPropertyStoreWithCreateObject(int flags, IntPtr punkCreateObject, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetPropertyStoreForKeys(IntPtr rgKeys, uint cKeys, int flags, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetPropertyDescriptionList(ref PropertyKey keyType, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int Update(IntPtr pbc);
        [PreserveSig] int GetProperty(ref PropertyKey key, out IntPtr ppropvar);
        [PreserveSig] int GetCLSID(ref PropertyKey key, out Guid pclsid);
        [PreserveSig] int GetFileTime(ref PropertyKey key, out long pft);
        [PreserveSig] int GetInt32(ref PropertyKey key, out int pi);
        [PreserveSig] int GetString(ref PropertyKey key, out IntPtr ppsz);
        [PreserveSig] int GetUInt32(ref PropertyKey key, out uint pui);
        [PreserveSig] int GetUInt64(ref PropertyKey key, out ulong pull);
        [PreserveSig] int GetBool(ref PropertyKey key, out int pf);
    }

    [ComImport, Guid("70629033-e363-4a28-a567-0db78006e6d7"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IEnumShellItems
    {
        [PreserveSig] int Next(uint celt, [MarshalAs(UnmanagedType.Interface)] out IShellItem rgelt, out uint pceltFetched);
        [PreserveSig] int Skip(uint celt);
        [PreserveSig] int Reset();
        [PreserveSig] int Clone(out IEnumShellItems ppenum);
    }
}
