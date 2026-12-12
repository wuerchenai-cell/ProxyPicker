using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using Microsoft.Win32;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;

namespace ProxyPicker.Platform.Windows
{
    /// <summary>
    /// 跨电脑、零盘符硬编码、零 COM/WScript 依赖的通用 Windows 桌面软件发现器：
    /// 1) 纯二进制 [MS-SHLLINK] 规范解析开始菜单与桌面 .lnk（直接获得中文/本地化软件名与真实任意盘安装路径）；
    /// 2) 扫描 HKCU / HKLM / WOW6432Node 三大 Uninstall 注册表根（提取 DisplayName + DisplayIcon / InstallLocation）；
    /// 3) 读取可执行文件 PE 版本元数据（FileVersionInfo.ProductName / FileDescription）并按路径缓存。
    /// </summary>
    public static class WindowsAppDiscovery
    {
        static readonly string[] UninstallSubKeys =
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        };

        static readonly string[] ShortcutNoiseKeywords =
        {
            "卸载", "uninstall", "remove", "repair", "修复", "帮助", "help", "readme", "说明",
            "文档", "documentation", "website", "官网", "主页", "license", "许可", "release notes",
            "更新日志", "command prompt", "developer command", "powershell", "git bash", "git gui",
            "install driver", "驱动安装"
        };

        static readonly HashSet<string> GenericPeDescriptions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "electron", "chromium", "node.js", "application", "bootstrap", "launcher", "installer", "setup", "updater", "helper"
        };

        static readonly object PeCacheGate = new object();
        static readonly Dictionary<string, string> PeNameCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>通用扫描本机已安装的桌面软件（快捷方式 + 注册表 Uninstall + 常见局部目录兜底）。</summary>
        public static Dictionary<string, InstalledAppDescriptor> ScanAllInstalledApps(Action<string> diagLog = null)
        {
            var map = new Dictionary<string, InstalledAppDescriptor>(StringComparer.OrdinalIgnoreCase);

            // 1. 最高优先：开始菜单 + 桌面快捷方式（用户肉眼最认识的中文/本地化软件名称与真实入口！）
            ScanShortcutDirectories(map, diagLog);

            // 2. 第二源：Windows 卸载注册表三大根（覆盖无快捷方式或自定义盘符安装的软件）
            ScanUninstallRegistry(Registry.CurrentUser, UninstallSubKeys[0], map, diagLog);
            ScanUninstallRegistry(Registry.LocalMachine, UninstallSubKeys[0], map, diagLog);
            ScanUninstallRegistry(Registry.LocalMachine, UninstallSubKeys[1], map, diagLog);

            // 3. 第三源：扫描 %LOCALAPPDATA%\Programs 下 1 层主程序与通用 Microsoft Store (MSIX) 应用
            ScanLocalProgramsAndStore(map, diagLog);

            return map;
        }

        /// <summary>按进程名跨盘查找已安装可执行文件完整路径（不经代理载体过滤，专供定位非 C 盘安装的 Clash Verge / FlClash 等客户端）。</summary>
        public static string TryFindInstalledExePath(string targetExeName)
        {
            string normTarget = ProcessTreeRouter.NormalizeExe(targetExeName);
            if (string.IsNullOrEmpty(normTarget)) return "";

            var dirs = new List<string>();
            AddIfNotEmpty(dirs, Environment.GetFolderPath(Environment.SpecialFolder.StartMenu));
            AddIfNotEmpty(dirs, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu));
            AddIfNotEmpty(dirs, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            AddIfNotEmpty(dirs, Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory));

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var dir in dirs)
            {
                if (!seen.Add(dir) || !Directory.Exists(dir)) continue;
                foreach (var lnk in EnumerateFilesSafe(dir, "*.lnk", maxDepth: 4))
                {
                    string tp, args;
                    if (!TryParseShortcutTarget(lnk, out tp, out args)) continue;
                    tp = ResolveEffectiveExeFromShortcut(tp, args);
                    if (!string.IsNullOrEmpty(tp) &&
                        ProcessTreeRouter.NormalizeExe(tp).Equals(normTarget, StringComparison.OrdinalIgnoreCase) &&
                        File.Exists(tp))
                        return tp;
                }
            }

            foreach (var pair in new[]
            {
                Tuple.Create(Registry.CurrentUser, UninstallSubKeys[0]),
                Tuple.Create(Registry.LocalMachine, UninstallSubKeys[0]),
                Tuple.Create(Registry.LocalMachine, UninstallSubKeys[1])
            })
            {
                try
                {
                    using (var baseKey = pair.Item1.OpenSubKey(pair.Item2, false))
                    {
                        if (baseKey == null) continue;
                        foreach (var name in baseKey.GetSubKeyNames())
                        {
                            try
                            {
                                using (var sk = baseKey.OpenSubKey(name, false))
                                {
                                    if (sk == null) continue;
                                    string fromIcon = ExtractExePathFromIconString(sk.GetValue("DisplayIcon") as string);
                                    if (!string.IsNullOrEmpty(fromIcon) &&
                                        ProcessTreeRouter.NormalizeExe(fromIcon).Equals(normTarget, StringComparison.OrdinalIgnoreCase) &&
                                        File.Exists(fromIcon))
                                        return fromIcon;

                                    string loc = (sk.GetValue("InstallLocation") as string ?? "").Trim().Trim('"');
                                    if (!string.IsNullOrEmpty(loc))
                                    {
                                        string cand = Path.Combine(loc, normTarget);
                                        if (File.Exists(cand)) return cand;
                                    }
                                }
                            }
                            catch (System.Security.SecurityException) { }
                        }
                    }
                }
                catch (System.Security.SecurityException) { }
            }
            return "";
        }

        /// <summary>按路径缓存读取 PE 文件产品名/描述（用于运行中绿色软件无快捷方式/无注册表时的通用友好名称）。</summary>
        public static string TryGetPeFriendlyName(string exeFullPath)
        {
            if (string.IsNullOrWhiteSpace(exeFullPath)) return "";
            string clean = exeFullPath.Trim().Trim('"');
            lock (PeCacheGate)
            {
                string cached;
                if (PeNameCache.TryGetValue(clean, out cached)) return cached;
            }

            string resolved = "";
            try
            {
                if (File.Exists(clean))
                {
                    var vi = FileVersionInfo.GetVersionInfo(clean);
                    string desc = SanitizeDisplayName(vi.FileDescription);
                    string prod = SanitizeDisplayName(vi.ProductName);
                    if (!string.IsNullOrEmpty(desc) && !GenericPeDescriptions.Contains(desc) && desc.Length <= 42)
                        resolved = desc;
                    else if (!string.IsNullOrEmpty(prod) && !GenericPeDescriptions.Contains(prod) && prod.Length <= 42)
                        resolved = prod;
                }
            }
            catch (IOException) { resolved = ""; }
            catch (UnauthorizedAccessException) { resolved = ""; }
            catch (ArgumentException) { resolved = ""; }

            lock (PeCacheGate)
            {
                if (PeNameCache.Count > 1024) PeNameCache.Clear();
                PeNameCache[clean] = resolved;
            }
            return resolved;
        }

        static void ScanShortcutDirectories(Dictionary<string, InstalledAppDescriptor> map, Action<string> diagLog)
        {
            var dirs = new List<string>();
            AddIfNotEmpty(dirs, Environment.GetFolderPath(Environment.SpecialFolder.StartMenu));
            AddIfNotEmpty(dirs, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu));
            AddIfNotEmpty(dirs, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            AddIfNotEmpty(dirs, Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory));

            var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var dir in dirs)
            {
                if (!seenDirs.Add(dir) || !Directory.Exists(dir)) continue;
                try
                {
                    foreach (var lnkPath in EnumerateFilesSafe(dir, "*.lnk", maxDepth: 4))
                    {
                        string lnkTitle = SanitizeDisplayName(Path.GetFileNameWithoutExtension(lnkPath));
                        if (string.IsNullOrEmpty(lnkTitle) || IsNoiseShortcutTitle(lnkTitle)) continue;

                        string targetPath, args;
                        if (!TryParseShortcutTarget(lnkPath, out targetPath, out args)) continue;
                        targetPath = ResolveEffectiveExeFromShortcut(targetPath, args);
                        if (string.IsNullOrEmpty(targetPath) || !targetPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
                        if (!File.Exists(targetPath)) continue;

                        string normExe = ProcessTreeRouter.NormalizeExe(targetPath);
                        if (AppCatalog.IsSystemOrNoiseExe(normExe, targetPath)) continue;

                        RegisterDescriptor(map, normExe, targetPath, lnkTitle, preferDisplayName: true);
                    }
                }
                catch (IOException ex)
                {
                    diagLog?.Invoke("ScanShortcutDirectories(" + dir + ") IO error: " + ex.Message);
                }
            }
        }

        static void ScanUninstallRegistry(RegistryKey root, string subKeyPath, Dictionary<string, InstalledAppDescriptor> map, Action<string> diagLog)
        {
            try
            {
                using (var baseKey = root.OpenSubKey(subKeyPath, false))
                {
                    if (baseKey == null) return;
                    foreach (var name in baseKey.GetSubKeyNames())
                    {
                        try
                        {
                            using (var sk = baseKey.OpenSubKey(name, false))
                            {
                                if (sk == null) continue;
                                object sysComp = sk.GetValue("SystemComponent");
                                if (sysComp is int scInt && scInt == 1) continue;
                                if (!string.IsNullOrWhiteSpace(sk.GetValue("ParentKeyName") as string)) continue;

                                string rawDisplay = sk.GetValue("DisplayName") as string;
                                string displayName = CleanUninstallDisplayName(rawDisplay);
                                if (string.IsNullOrEmpty(displayName) || IsNoiseShortcutTitle(displayName)) continue;

                                string exePath = ResolveExeFromUninstallEntry(
                                    sk.GetValue("DisplayIcon") as string,
                                    sk.GetValue("InstallLocation") as string,
                                    displayName);
                                if (string.IsNullOrEmpty(exePath)) continue;

                                string normExe = ProcessTreeRouter.NormalizeExe(exePath);
                                if (AppCatalog.IsSystemOrNoiseExe(normExe, exePath)) continue;

                                RegisterDescriptor(map, normExe, exePath, displayName, preferDisplayName: false);
                            }
                        }
                        catch (System.Security.SecurityException) { /* 受保护注册表项跳过 */ }
                    }
                }
            }
            catch (Exception ex)
            {
                diagLog?.Invoke("ScanUninstallRegistry(" + subKeyPath + ") error: " + ex.Message);
            }
        }

        static void ScanLocalProgramsAndStore(Dictionary<string, InstalledAppDescriptor> map, Action<string> diagLog)
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string localPrograms = Path.Combine(local, "Programs");
            if (Directory.Exists(localPrograms))
            {
                try
                {
                    int checkedDirs = 0;
                    foreach (var sub in Directory.EnumerateDirectories(localPrograms))
                    {
                        if (++checkedDirs > 50) break;
                        try
                        {
                            foreach (var exe in Directory.EnumerateFiles(sub, "*.exe", SearchOption.TopDirectoryOnly))
                            {
                                string norm = ProcessTreeRouter.NormalizeExe(exe);
                                if (AppCatalog.IsSystemOrNoiseExe(norm, exe)) continue;
                                string peName = TryGetPeFriendlyName(exe);
                                RegisterDescriptor(map, norm, exe, peName, preferDisplayName: false);
                            }
                        }
                        catch (UnauthorizedAccessException) { }
                    }
                }
                catch (IOException ex) { diagLog?.Invoke("ScanLocalPrograms IO error: " + ex.Message); }
            }

            // 通用 Microsoft Store / MSIX 商店应用发现（普通用户权限直接读取 AppModel 注册表 + AppxManifest.xml，零单软件特化！）
            ScanUserMsixPackages(map, diagLog);
        }

        static void ScanUserMsixPackages(Dictionary<string, InstalledAppDescriptor> map, Action<string> diagLog)
        {
            const string pkgSubKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
            try
            {
                using (var baseKey = Registry.CurrentUser.OpenSubKey(pkgSubKey, false))
                {
                    if (baseKey == null) return;
                    foreach (var pkgName in baseKey.GetSubKeyNames())
                    {
                        if (string.IsNullOrWhiteSpace(pkgName)) continue;
                        // 过滤操作系统自带内建包、框架包与纯驱动包，聚焦用户主动安装的第三方商店桌面软件
                        if (pkgName.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase) ||
                            pkgName.StartsWith("MicrosoftWindows.", StringComparison.OrdinalIgnoreCase) ||
                            pkgName.StartsWith("Windows.", StringComparison.OrdinalIgnoreCase) ||
                            pkgName.StartsWith("NVIDIACorp.", StringComparison.OrdinalIgnoreCase) ||
                            pkgName.StartsWith("AdvancedMicroDevicesInc", StringComparison.OrdinalIgnoreCase) ||
                            pkgName.StartsWith("RealtekSemiconductorCorp.", StringComparison.OrdinalIgnoreCase) ||
                            pkgName.StartsWith("IntelCorp.", StringComparison.OrdinalIgnoreCase) ||
                            pkgName.IndexOf("Runtime", StringComparison.OrdinalIgnoreCase) >= 0)
                            continue;

                        try
                        {
                            using (var sk = baseKey.OpenSubKey(pkgName, false))
                            {
                                if (sk == null) continue;
                                string rootFolder = (sk.GetValue("PackageRootFolder") as string ?? "").Trim();
                                if (string.IsNullOrEmpty(rootFolder) || !Directory.Exists(rootFolder)) continue;

                                string manifestPath = Path.Combine(rootFolder, "AppxManifest.xml");
                                if (!File.Exists(manifestPath)) continue;

                                string relExe, manifestDisplay;
                                if (!TryReadMsixMainAppFromManifest(manifestPath, out relExe, out manifestDisplay))
                                    continue;

                                string fullExe = Path.Combine(rootFolder, relExe.Replace('/', '\\').TrimStart('\\'));
                                if (!fullExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(fullExe))
                                    continue;

                                string normExe = ProcessTreeRouter.NormalizeExe(fullExe);
                                if (AppCatalog.IsSystemOrNoiseExe(normExe, fullExe) || IsInstallerOrUninstallerExe(fullExe))
                                    continue;

                                string regDisplay = CleanMsixDisplayName(sk.GetValue("DisplayName") as string);
                                string displayName = !string.IsNullOrEmpty(regDisplay)
                                    ? regDisplay
                                    : (!string.IsNullOrEmpty(manifestDisplay) ? manifestDisplay : TryGetPeFriendlyName(fullExe));
                                RegisterDescriptor(map, normExe, fullExe, displayName, preferDisplayName: false);
                            }
                        }
                        catch (System.Security.SecurityException) { }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                    }
                }
            }
            catch (Exception ex)
            {
                diagLog?.Invoke("ScanUserMsixPackages error: " + ex.Message);
            }
        }

        static bool TryReadMsixMainAppFromManifest(string manifestPath, out string relExe, out string displayName)
        {
            relExe = "";
            displayName = "";
            try
            {
                var doc = new System.Xml.XmlDocument { XmlResolver = null };
                var settings = new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null };
                using (var fs = new FileStream(manifestPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var xr = System.Xml.XmlReader.Create(fs, settings))
                {
                    doc.Load(xr);
                }

                // 严格按标准 XML DOM 遍历每个 <Application> 入口：
                // 跳过 AppListEntry="none" 的纯后台入口，不被 <Extension Executable="...service.exe"> 干扰
                var appNodes = doc.GetElementsByTagName("Application");
                foreach (System.Xml.XmlNode node in appNodes)
                {
                    var elem = node as System.Xml.XmlElement;
                    if (elem == null) continue;
                    string exeAttr = (elem.GetAttribute("Executable") ?? "").Trim();
                    if (string.IsNullOrEmpty(exeAttr) || !exeAttr.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        continue;

                    bool hiddenEntry = false;
                    string visualName = "";
                    foreach (System.Xml.XmlNode child in elem.ChildNodes)
                    {
                        var ce = child as System.Xml.XmlElement;
                        if (ce == null) continue;
                        if (ce.LocalName.Equals("VisualElements", StringComparison.OrdinalIgnoreCase))
                        {
                            string entry = (ce.GetAttribute("AppListEntry") ?? "").Trim();
                            if (entry.Equals("none", StringComparison.OrdinalIgnoreCase))
                                hiddenEntry = true;
                            string dn = CleanMsixDisplayName(ce.GetAttribute("DisplayName"));
                            if (!string.IsNullOrEmpty(dn)) visualName = dn;
                        }
                    }
                    if (hiddenEntry) continue;

                    relExe = exeAttr;
                    displayName = visualName;
                    return true;
                }
                return false;
            }
            catch (System.Xml.XmlException) { return false; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        static string CleanMsixDisplayName(string raw)
        {
            string s = SanitizeDisplayName(raw);
            if (string.IsNullOrEmpty(s)) return "";
            // 排除未展开的资源引用（如 ms-resource:AppDisplayName / @{Pkg?...}）
            if (s.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase) || s.StartsWith("@{", StringComparison.Ordinal))
                return "";
            return s;
        }

        static void RegisterDescriptor(
            Dictionary<string, InstalledAppDescriptor> map,
            string normExe,
            string exePath,
            string displayName,
            bool preferDisplayName)
        {
            if (string.IsNullOrWhiteSpace(normExe) || string.IsNullOrWhiteSpace(exePath)) return;
            string cleanName = SanitizeDisplayName(displayName);
            InstalledAppDescriptor existing;
            if (!map.TryGetValue(normExe, out existing))
            {
                existing = new InstalledAppDescriptor
                {
                    Exe = normExe,
                    FullPath = exePath,
                    DisplayName = cleanName
                };
                if (!string.IsNullOrEmpty(cleanName)) existing.Aliases.Add(cleanName);
                map[normExe] = existing;
                return;
            }

            if (string.IsNullOrEmpty(existing.FullPath))
                existing.FullPath = exePath;

            if (!string.IsNullOrEmpty(cleanName))
            {
                if (!existing.Aliases.Contains(cleanName, StringComparer.OrdinalIgnoreCase))
                    existing.Aliases.Add(cleanName);
                if (string.IsNullOrEmpty(existing.DisplayName) ||
                    (preferDisplayName && HasNonAscii(cleanName) && !HasNonAscii(existing.DisplayName)))
                {
                    existing.DisplayName = cleanName;
                }
            }
        }

        static string ResolveExeFromUninstallEntry(string displayIcon, string installLocation, string displayName)
        {
            string fromIcon = ExtractExePathFromIconString(displayIcon);
            if (!string.IsNullOrEmpty(fromIcon) && File.Exists(fromIcon) && !IsInstallerOrUninstallerExe(fromIcon))
                return fromIcon;

            string dir = (installLocation ?? "").Trim().Trim('"');
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return "";
            if (ProcessTreeRouter.IsSystemDirectoryFile(dir + "\\a.exe")) return "";

            try
            {
                var exes = Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly)
                    .Where(f => !IsInstallerOrUninstallerExe(f) && !AppCatalog.IsSystemOrNoiseExe(ProcessTreeRouter.NormalizeExe(f), f))
                    .ToList();
                if (exes.Count == 1) return exes[0];
                if (exes.Count > 1)
                {
                    // 优先找文件名与 DisplayName 或目录名匹配的主程序
                    string dirName = Path.GetFileName(dir.TrimEnd('\\', '/')) ?? "";
                    string best = exes.FirstOrDefault(f =>
                    {
                        string stem = Path.GetFileNameWithoutExtension(f) ?? "";
                        return stem.Length >= 2 &&
                               (displayName.IndexOf(stem, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                dirName.IndexOf(stem, StringComparison.OrdinalIgnoreCase) >= 0);
                    });
                    if (!string.IsNullOrEmpty(best)) return best;
                }
            }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }
            return "";
        }

        static string ExtractExePathFromIconString(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string s = raw.Trim();
            if (s.StartsWith("\"", StringComparison.Ordinal))
            {
                int endQ = s.IndexOf('"', 1);
                if (endQ > 1) s = s.Substring(1, endQ - 1);
            }
            int comma = s.LastIndexOf(',');
            if (comma > 0)
            {
                string tail = s.Substring(comma + 1).Trim();
                int dummy;
                if (int.TryParse(tail, out dummy)) s = s.Substring(0, comma).Trim();
            }
            s = Environment.ExpandEnvironmentVariables(s.Trim().Trim('"'));
            return s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? s : "";
        }

        static string ResolveEffectiveExeFromShortcut(string targetPath, string args)
        {
            if (string.IsNullOrWhiteSpace(targetPath)) return "";
            string clean = Environment.ExpandEnvironmentVariables(targetPath.Trim().Trim('"'));
            string exeName = ProcessTreeRouter.NormalizeExe(clean);

            // 处理 Squirrel/Electron Update.exe --processStart Foo.exe 快捷方式，反解出真实业务主程序！
            if ((exeName == "update.exe" || exeName == "squirrel.exe") && !string.IsNullOrWhiteSpace(args))
            {
                int idx = args.IndexOf("--processStart", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    string rest = args.Substring(idx + 14).Trim().TrimStart('=').Trim();
                    string startedExe = ReadFirstToken(rest).Trim('"');
                    if (!string.IsNullOrEmpty(startedExe))
                    {
                        string parentDir = Path.GetDirectoryName(clean) ?? "";
                        string direct = Path.Combine(parentDir, startedExe);
                        if (File.Exists(direct)) return direct;
                        // 在 app-* 版本子目录中寻找最新目标主程序
                        if (Directory.Exists(parentDir))
                        {
                            try
                            {
                                var appSub = Directory.EnumerateDirectories(parentDir, "app-*")
                                    .OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase)
                                    .FirstOrDefault();
                                if (!string.IsNullOrEmpty(appSub))
                                {
                                    string subExe = Path.Combine(appSub, startedExe);
                                    if (File.Exists(subExe)) return subExe;
                                }
                            }
                            catch (IOException) { }
                        }
                    }
                }
            }

            if (IsInstallerOrUninstallerExe(clean)) return "";
            return clean;
        }

        /// <summary>
        /// 纯二进制 [MS-SHLLINK] Windows 快捷方式（.lnk）解析器：
        /// 零 COM / WScript.Shell 依赖，不受组策略脚本禁用影响，微秒级提取 TargetPath 与 Arguments。
        /// </summary>
        public static bool TryParseShortcutTarget(string lnkFilePath, out string targetPath, out string arguments)
        {
            targetPath = "";
            arguments = "";
            try
            {
                if (string.IsNullOrWhiteSpace(lnkFilePath) || !File.Exists(lnkFilePath)) return false;
                byte[] data = File.ReadAllBytes(lnkFilePath);
                return TryParseShortcutBytes(data, Path.GetDirectoryName(lnkFilePath) ?? "", out targetPath, out arguments);
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        public static bool TryParseShortcutBytes(byte[] data, string lnkDirectory, out string targetPath, out string arguments)
        {
            targetPath = "";
            arguments = "";
            if (data == null || data.Length < 0x4C) return false;

            // HeaderSize 必须为 0x0000004C
            uint headerSize = BitConverter.ToUInt32(data, 0);
            if (headerSize != 0x4C) return false;

            uint linkFlags = BitConverter.ToUInt32(data, 0x14);
            bool hasTargetIdList = (linkFlags & 0x01) != 0;
            bool hasLinkInfo = (linkFlags & 0x02) != 0;
            bool hasName = (linkFlags & 0x04) != 0;
            bool hasRelativePath = (linkFlags & 0x08) != 0;
            bool hasWorkingDir = (linkFlags & 0x10) != 0;
            bool hasArguments = (linkFlags & 0x20) != 0;
            bool isUnicode = (linkFlags & 0x80) != 0;

            int offset = 0x4C;

            // 1. 跳过 LinkTargetIDList
            if (hasTargetIdList)
            {
                if (offset + 2 > data.Length) return false;
                ushort idListSize = BitConverter.ToUInt16(data, offset);
                offset += 2 + idListSize;
            }

            // 2. 解析 LinkInfo（优先读 Unicode 路径，再退 ANSI 路径）
            if (hasLinkInfo && offset + 4 <= data.Length)
            {
                int linkInfoStart = offset;
                uint linkInfoSize = BitConverter.ToUInt32(data, linkInfoStart);
                if (linkInfoSize >= 0x1C && linkInfoStart + linkInfoSize <= data.Length)
                {
                    uint linkInfoHeaderSize = BitConverter.ToUInt32(data, linkInfoStart + 4);
                    uint linkInfoFlags = BitConverter.ToUInt32(data, linkInfoStart + 8);
                    bool volumeIdAndLocalBasePath = (linkInfoFlags & 0x01) != 0;
                    if (volumeIdAndLocalBasePath)
                    {
                        string localBase = "";
                        string commonSuffix = "";
                        if (linkInfoHeaderSize >= 0x24 && linkInfoStart + 0x24 <= data.Length)
                        {
                            uint uniBaseOff = BitConverter.ToUInt32(data, linkInfoStart + 0x1C);
                            uint uniSuffixOff = BitConverter.ToUInt32(data, linkInfoStart + 0x20);
                            if (uniBaseOff > 0 && linkInfoStart + uniBaseOff < linkInfoStart + linkInfoSize)
                                localBase = ReadNullTerminatedUnicode(data, linkInfoStart + (int)uniBaseOff, linkInfoStart + (int)linkInfoSize);
                            if (uniSuffixOff > 0 && linkInfoStart + uniSuffixOff < linkInfoStart + linkInfoSize)
                                commonSuffix = ReadNullTerminatedUnicode(data, linkInfoStart + (int)uniSuffixOff, linkInfoStart + (int)linkInfoSize);
                        }
                        if (string.IsNullOrEmpty(localBase))
                        {
                            uint ansiBaseOff = BitConverter.ToUInt32(data, linkInfoStart + 0x10);
                            uint ansiSuffixOff = BitConverter.ToUInt32(data, linkInfoStart + 0x18);
                            if (ansiBaseOff > 0 && linkInfoStart + ansiBaseOff < linkInfoStart + linkInfoSize)
                                localBase = ReadNullTerminatedAnsi(data, linkInfoStart + (int)ansiBaseOff, linkInfoStart + (int)linkInfoSize);
                            if (ansiSuffixOff > 0 && linkInfoStart + ansiSuffixOff < linkInfoStart + linkInfoSize)
                                commonSuffix = ReadNullTerminatedAnsi(data, linkInfoStart + (int)ansiSuffixOff, linkInfoStart + (int)linkInfoSize);
                        }
                        if (!string.IsNullOrEmpty(localBase))
                            targetPath = string.IsNullOrEmpty(commonSuffix) ? localBase : (localBase + commonSuffix);
                    }
                    offset = linkInfoStart + (int)linkInfoSize;
                }
            }

            // 3. 解析 StringData（NAME / RELATIVE_PATH / WORKING_DIR / COMMAND_LINE_ARGUMENTS / ICON_LOCATION）
            bool hasIconLocation = (linkFlags & 0x40) != 0;
            string relPath = "";
            if (hasName) ReadCountedString(data, ref offset, isUnicode);
            if (hasRelativePath) relPath = ReadCountedString(data, ref offset, isUnicode);
            if (hasWorkingDir) ReadCountedString(data, ref offset, isUnicode);
            if (hasArguments) arguments = ReadCountedString(data, ref offset, isUnicode);
            if (hasIconLocation) ReadCountedString(data, ref offset, isUnicode);

            // 4. 兜底扫描 ExtraData 中的 EnvironmentVariableDataBlock (0xA0000001)，覆盖仅含 %LOCALAPPDATA% 等环境变量路径的 .lnk
            if (string.IsNullOrEmpty(targetPath))
            {
                int exOff = offset;
                while (exOff + 8 <= data.Length)
                {
                    uint blockSize = BitConverter.ToUInt32(data, exOff);
                    if (blockSize < 4 || exOff + blockSize > data.Length) break;
                    uint blockSig = BitConverter.ToUInt32(data, exOff + 4);
                    if (blockSig == 0xA0000001 && blockSize >= 0x314)
                    {
                        string envUni = ReadNullTerminatedUnicode(data, exOff + 8 + 260, exOff + (int)blockSize);
                        if (string.IsNullOrEmpty(envUni))
                            envUni = ReadNullTerminatedAnsi(data, exOff + 8, exOff + 8 + 260);
                        if (!string.IsNullOrEmpty(envUni))
                        {
                            targetPath = Environment.ExpandEnvironmentVariables(envUni);
                            break;
                        }
                    }
                    exOff += (int)blockSize;
                }
            }

            if (string.IsNullOrEmpty(targetPath) && !string.IsNullOrEmpty(relPath) && !string.IsNullOrEmpty(lnkDirectory))
            {
                try { targetPath = Path.GetFullPath(Path.Combine(lnkDirectory, relPath)); }
                catch (ArgumentException) { }
            }

            return !string.IsNullOrWhiteSpace(targetPath);
        }

        static string ReadCountedString(byte[] data, ref int offset, bool isUnicode)
        {
            if (offset + 2 > data.Length) return "";
            ushort charCount = BitConverter.ToUInt16(data, offset);
            offset += 2;
            int byteLen = isUnicode ? charCount * 2 : charCount;
            if (byteLen <= 0 || offset + byteLen > data.Length) return "";
            string s = isUnicode
                ? Encoding.Unicode.GetString(data, offset, byteLen)
                : Encoding.Default.GetString(data, offset, byteLen);
            offset += byteLen;
            return s;
        }

        static string ReadNullTerminatedUnicode(byte[] data, int start, int limit)
        {
            int end = start;
            while (end + 1 < limit && (data[end] != 0 || data[end + 1] != 0)) end += 2;
            return end > start ? Encoding.Unicode.GetString(data, start, end - start) : "";
        }

        static string ReadNullTerminatedAnsi(byte[] data, int start, int limit)
        {
            int end = start;
            while (end < limit && data[end] != 0) end++;
            return end > start ? Encoding.Default.GetString(data, start, end - start) : "";
        }

        static IEnumerable<string> EnumerateFilesSafe(string rootDir, string pattern, int maxDepth)
        {
            var stack = new Stack<Tuple<string, int>>();
            stack.Push(Tuple.Create(rootDir, 0));
            while (stack.Count > 0)
            {
                var cur = stack.Pop();
                string[] files = null;
                try { files = Directory.GetFiles(cur.Item1, pattern, SearchOption.TopDirectoryOnly); }
                catch (UnauthorizedAccessException) { continue; }
                catch (IOException) { continue; }

                foreach (var f in files) yield return f;
                if (cur.Item2 >= maxDepth) continue;

                string[] subDirs = null;
                try { subDirs = Directory.GetDirectories(cur.Item1); }
                catch (UnauthorizedAccessException) { continue; }
                catch (IOException) { continue; }
                foreach (var sub in subDirs) stack.Push(Tuple.Create(sub, cur.Item2 + 1));
            }
        }

        static bool IsNoiseShortcutTitle(string title)
        {
            foreach (var kw in ShortcutNoiseKeywords)
                if (title.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        static bool IsInstallerOrUninstallerExe(string path)
        {
            string exe = ProcessTreeRouter.NormalizeExe(path);
            return exe.StartsWith("unins", StringComparison.OrdinalIgnoreCase) ||
                   exe.IndexOf("uninstall", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   exe.StartsWith("dpinst", StringComparison.OrdinalIgnoreCase) ||
                   exe.Equals("setup.exe", StringComparison.OrdinalIgnoreCase) ||
                   exe.Equals("install.exe", StringComparison.OrdinalIgnoreCase) ||
                   exe.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase) ||
                   exe.Equals("officeclicktorun.exe", StringComparison.OrdinalIgnoreCase);
        }

        static string CleanUninstallDisplayName(string raw)
        {
            string s = SanitizeDisplayName(raw);
            if (string.IsNullOrEmpty(s)) return "";
            // 去掉末尾常见的 " (User)" 或纯版本号后缀（如 "OpenCode 2.0.32" → "OpenCode"）
            if (s.EndsWith("(User)", StringComparison.OrdinalIgnoreCase))
                s = s.Substring(0, s.Length - 6).Trim();
            int lastSpace = s.LastIndexOf(' ');
            if (lastSpace > 1)
            {
                string tail = s.Substring(lastSpace + 1);
                if (tail.Length >= 3 && char.IsDigit(tail[0]) && tail.Contains("."))
                    s = s.Substring(0, lastSpace).Trim();
            }
            return s;
        }

        static string SanitizeDisplayName(string s)
        {
            string t = (s ?? "").Trim();
            if (t.Length == 0) return "";
            return t.Replace("\r", "").Replace("\n", "").Trim();
        }

        static string ReadFirstToken(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            if (s[0] == '"')
            {
                int end = s.IndexOf('"', 1);
                return end > 1 ? s.Substring(1, end - 1) : s.Trim('"');
            }
            int sp = s.IndexOf(' ');
            return sp > 0 ? s.Substring(0, sp) : s;
        }

        static bool HasNonAscii(string s)
        {
            foreach (char c in s) if (c > 127) return true;
            return false;
        }

        static void AddIfNotEmpty(List<string> list, string dir)
        {
            if (!string.IsNullOrWhiteSpace(dir)) list.Add(dir);
        }
    }
}
