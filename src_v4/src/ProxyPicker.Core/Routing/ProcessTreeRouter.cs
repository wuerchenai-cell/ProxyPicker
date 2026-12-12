using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Routing
{
    public sealed class ProcessTreeExpansionResult
    {
        public List<AppRouteRule> ExpandedRules { get; set; } = new List<AppRouteRule>();
        public Dictionary<string, List<string>> NewlyLearnedExclusiveRuntimes { get; set; } = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        public List<SharedRuntimeWarning> SharedRuntimeWarnings { get; set; } = new List<SharedRuntimeWarning>();
        public HashSet<string> SharedRuntimePaths { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// v4.0 核心：基于 Windows 真实父子进程树（PID → PPID → Path）的精确分流与共享运行时冲突防线。
    /// - 专属隔离包/子目录（如 WindowsApps\OpenAI.CodexPrimaryRuntime_...\node.exe）：自动精确覆盖并记忆；
    /// - 全局共享运行时（如 Program Files\nodejs\node.exe）或当前被不同通道主应用并发共用的同一路径：
    ///   严禁强行写入规则抢占、严禁持久化独占、严禁误断对方长连接，返回明确 SharedRuntimeWarning 诚实提示界面。
    /// </summary>
    public static class ProcessTreeRouter
    {
        /// <summary>可向上穿透查找发起方业务应用的命令行/终端外壳进程（本身绝不作为专属后台组件）。</summary>
        static readonly HashSet<string> IntermediateShellExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "conhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "wt.exe", "openconsole.exe"
        };

        /// <summary>Windows 桌面/服务/会话引导边界进程：向上溯源碰到此类进程必须立刻停止，绝不把 MSIX/普通应用归属到 wininit.exe / services.exe！</summary>
        static readonly HashSet<string> OsSessionBoundaryExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe", "sihost.exe", "svchost.exe", "services.exe", "wininit.exe", "winlogon.exe",
            "smss.exe", "csrss.exe", "lsass.exe", "userinit.exe", "system", "registry", "idle",
            "applicationframehost.exe", "runtimebroker.exe", "backgroundtaskhost.exe", "taskhostw.exe",
            "dllhost.exe", "dwm.exe", "startmenuexperiencehost.exe", "searchhost.exe", "shellexperiencehost.exe",
            "rundll32.exe", "werfault.exe", "wermgr.exe", "consent.exe"
        };

        public static bool IsIntermediateShellExe(string exe) =>
            !string.IsNullOrWhiteSpace(exe) && IntermediateShellExes.Contains(NormalizeExe(exe));

        public static bool IsOsSessionBoundaryExe(string exe) =>
            !string.IsNullOrWhiteSpace(exe) && OsSessionBoundaryExes.Contains(NormalizeExe(exe));

        public static bool IsSharedShellOrBoundaryExe(string exe)
        {
            string n = NormalizeExe(exe);
            return !string.IsNullOrEmpty(n) && (IntermediateShellExes.Contains(n) || OsSessionBoundaryExes.Contains(n));
        }

        /// <summary>
        /// 判定连接目标是否为本地回环（127.0.0.0/8、::1、localhost）或局域网/链路本地/组播地址。
        /// 此类合法的本地直连（如 IDE 连接本机 language_server / MCP）绝不应被误判为外网旧出口泄漏或错路！
        /// </summary>
        public static bool IsLoopbackOrLanConnection(string host, string rulePayload = null)
        {
            if (!string.IsNullOrWhiteSpace(rulePayload))
            {
                string rp = rulePayload.Trim();
                if (rp.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("local", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("127.0.0.0/8", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("::1/128", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("10.0.0.0/8", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("172.16.0.0/12", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("192.168.0.0/16", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("169.254.0.0/16", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("fc00::/7", StringComparison.OrdinalIgnoreCase) ||
                    rp.Equals("fe80::/10", StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim();
            if (h.StartsWith("[", StringComparison.Ordinal))
            {
                int close = h.IndexOf(']');
                if (close > 1) h = h.Substring(1, close - 1);
            }
            else
            {
                int firstColon = h.IndexOf(':');
                int lastColon = h.LastIndexOf(':');
                if (firstColon > 0 && firstColon == lastColon)
                    h = h.Substring(0, firstColon);
            }
            h = h.Trim().TrimEnd('.');
            if (h.Length == 0) return false;

            if (h.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                h.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
                h.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                h.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ||
                h.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase))
                return true;

            IPAddress ip;
            if (!IPAddress.TryParse(h, out ip)) return false;
            return IsLoopbackOrLanIp(ip);
        }

        public static bool IsLoopbackOrLanConnection(LiveConnectionItem conn) =>
            conn != null && IsLoopbackOrLanConnection(conn.Host, conn.RulePayload);

        static bool IsLoopbackOrLanIp(IPAddress ip)
        {
            if (ip == null) return false;
            if (IPAddress.IsLoopback(ip)) return true;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();

            byte[] b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
            {
                if (b[0] == 127 || b[0] == 10 || b[0] == 0) return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] == 169 && b[1] == 254) return true;
                if (b[0] >= 224) return true; // 多播与广播
                return false;
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
            {
                if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal) return true;
                if ((b[0] & 0xFE) == 0xFC) return true; // fc00::/7 ULA
                return false;
            }
            return false;
        }

        static readonly HashSet<string> SharedSystemContainers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "windows", "system32", "syswow64", "program files", "program files (x86)", "programdata",
            "appdata", "local", "roaming", "programs", "windowsapps", "temp", "tmp", "desktop",
            "downloads", "documents", "users", "bin", "tools", "apps", "portable"
        };

        static readonly string[] GlobalSharedRuntimePathMarkers =
        {
            "\\nodejs\\", "\\nvm\\", "\\fnm\\", "\\volta\\", "\\scoop\\", "\\chocolatey\\",
            "\\programs\\python\\", "\\python3", "\\pyenv\\", "\\miniconda", "\\anaconda",
            "\\deno\\", "\\.bun\\", "\\.cargo\\bin\\", "\\go\\bin\\", "\\java\\", "\\jdk", "\\jre",
            "\\dotnet\\", "\\git\\usr\\bin\\", "\\git\\mingw64\\bin\\",
            "\\edgewebview\\", "\\webview2\\"
        };

        static readonly HashSet<string> BuiltinCompanionExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "chrome_proxy.exe", "chrome_pwa_launcher.exe", "elevated_tracing_service.exe",
            "elevation_service.exe", "notification_helper.exe", "identity_helper.exe",
            "os_update_handler.exe", "platform_experience_helper.exe", "msedge_proxy.exe",
            "pwahelper.exe", "update.exe", "updater.exe", "squirrel.exe", "crashpad_handler.exe",
            "unins000.exe", "uninstall.exe"
        };

        static readonly string[] CompanionSuffixTokens =
        {
            "launcher", "helper", "updater", "update", "service", "handler", "worker",
            "host", "proxy", "broker", "crashpad", "uninstall", "setup", "installer"
        };

        static readonly string[] InternalSubdirNames =
        {
            "app", "resources", "bin", "lib", "locales", "swiftshader", "extensions",
            "dependencies", "runtime", "node", "python", "data", "cache", "plugins", "modules"
        };

        public static string NormalizeExe(string raw)
        {
            string s = (raw ?? "").Trim().Trim('"', '\'');
            if (s.Length == 0) return "";
            try { s = Path.GetFileName(s); }
            catch (ArgumentException) { /* 保留原始输入字符串，避免非法路径字符打断归一化 */ }
            s = s.Trim().ToLowerInvariant();
            if (s.Length > 0 && !s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                s += ".exe";
            return s;
        }

        /// <summary>识别是否为软件版本号或内部运行子目录（如 7.2.2.1003、app-1.0.9、v2.0、office6、Application、bin 等）。</summary>
        public static bool IsVersionOrInternalSubdirName(string dirName)
        {
            if (string.IsNullOrWhiteSpace(dirName)) return false;
            string s = dirName.Trim();
            if (InternalSubdirNames.Contains(s, StringComparer.OrdinalIgnoreCase)) return true;
            if (s.Equals("application", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("office6", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("office16", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("win32", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("x64", StringComparison.OrdinalIgnoreCase))
                return true;
            if (s.StartsWith("app-", StringComparison.OrdinalIgnoreCase) && s.Length > 4 && char.IsDigit(s[4]))
                return true;
            if ((s[0] == 'v' || s[0] == 'V') && s.Length >= 3 && char.IsDigit(s[1]) && s.Contains("."))
                return true;
            // 纯数字版本号目录（如 7.2.2.1003 / 158.0.4370.45 / 26.212.1029.0006）
            if (char.IsDigit(s[0]) && s.Contains("."))
            {
                bool allVerChars = true;
                foreach (char c in s)
                {
                    if (!char.IsDigit(c) && c != '.' && c != '_' && c != '-') { allVerChars = false; break; }
                }
                if (allVerChars) return true;
            }
            return false;
        }

        /// <summary>
        /// 将同一软件启动器与版本号子目录（例如 D:\Quark\quark.exe 与 D:\Quark\7.2.2.1003\quark.exe）归一化到同一逻辑安装根目录，
        /// 避免多版本自升级软件在界面中被错误拆成多行；而不同独立目录的同名程序（如 D:\工作区A\codex.exe 与 D:\工作区B\codex.exe）仍返回不同根。
        /// </summary>
        public static string ResolveLogicalInstallRoot(string exeFullPath)
        {
            if (string.IsNullOrWhiteSpace(exeFullPath)) return "";
            string cleanPath = exeFullPath.Trim().Trim('"').Replace('/', '\\');
            string msixRoot;
            if (TryExtractWindowsAppsPackageRoot(cleanPath, out msixRoot))
                return msixRoot;

            string dir = "";
            try { dir = Path.GetDirectoryName(cleanPath) ?? ""; }
            catch (ArgumentException) { return ""; }
            if (string.IsNullOrWhiteSpace(dir)) return "";

            string candidate = NormalizeDirPath(dir);
            // 最多向上剥离 2 层版本号/内部子目录（如 ...\WPS Office\12.1.0.19302\office6\wps.exe -> ...\WPS Office）
            for (int hop = 0; hop < 2; hop++)
            {
                string leaf = Path.GetFileName(candidate) ?? "";
                if (!IsVersionOrInternalSubdirName(leaf)) break;
                string parent = NormalizeDirPath(Path.GetDirectoryName(candidate) ?? "");
                if (string.IsNullOrWhiteSpace(parent) || IsSharedContainerDir(parent)) break;
                candidate = parent;
            }
            return candidate;
        }

        public static string DirectoryRegexFor(string dirPath)
        {
            string clean = NormalizeDirPath(dirPath);
            if (string.IsNullOrEmpty(clean)) return "";
            return "(?i)^" + Regex.Escape(clean + "\\");
        }

        public static string ExactFileRegexFor(string filePath)
        {
            string clean = (filePath ?? "").Trim().Trim('"');
            if (string.IsNullOrEmpty(clean)) return "";
            return "(?i)^" + Regex.Escape(clean) + "$";
        }

        /// <summary>识别是否为系统级嵌入式 UI 渲染宿主组件（如 Edge WebView2）：此类组件用于 Tauri/WinUI 等绘制本地界面，绝不是用户可命令行独立启动的业务运行时。</summary>
        public static bool IsEmbeddedUiRendererPath(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath)) return false;
            string p = filePath.Trim().Trim('"').Replace('/', '\\');
            string exe = NormalizeExe(p);
            if (exe == "msedgewebview2.exe" || exe == "webview2.exe" || exe == "cefsubprocess.exe")
                return true;
            return p.IndexOf("\\edgewebview\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   p.IndexOf("\\webview2\\", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>判定共享路径上的另一归属方是否为真实的第三方业务冲突应用（排除自身、自指孤儿进程名、受保护代理载体与 OS 会话边界）。</summary>
        static bool IsValidBusinessConflictPeer(string otherOwner, string selfOwnerExe, string sharedExeName)
        {
            if (string.IsNullOrWhiteSpace(otherOwner)) return false;
            if (otherOwner.Equals(selfOwnerExe, StringComparison.OrdinalIgnoreCase)) return false;
            if (!string.IsNullOrEmpty(sharedExeName) && otherOwner.Equals(sharedExeName, StringComparison.OrdinalIgnoreCase)) return false;
            if (AppCatalog.IsProtectedCarrierExe(otherOwner)) return false;
            if (IsOsSessionBoundaryExe(otherOwner) || IsIntermediateShellExe(otherOwner)) return false;
            return true;
        }

        /// <summary>识别是否为系统/全局公共共享运行时路径（如 Program Files\nodejs\node.exe），此类路径严禁被单个应用独占。</summary>
        public static bool IsGlobalSharedRuntimePath(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath)) return false;
            string p = filePath.Trim().Trim('"').Replace('/', '\\');
            if (IsSystemDirectoryFile(p)) return true;
            // WindowsApps 下的专属应用运行时包（如 OpenAI.CodexPrimaryRuntime）归对应商店包独占，不属于全局共享运行时
            string pkg;
            if (TryExtractWindowsAppsPackageRoot(p, out pkg)) return false;
            foreach (var marker in GlobalSharedRuntimePathMarkers)
            {
                if (p.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }

        public static bool TryExtractWindowsAppsPackageRoot(string path, out string packageRoot)
        {
            packageRoot = "";
            if (string.IsNullOrWhiteSpace(path)) return false;
            string p = path.Trim().Trim('"').Replace('/', '\\');
            const string marker = "\\windowsapps\\";
            int idx = p.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return false;
            int pkgStart = idx + marker.Length;
            if (pkgStart >= p.Length) return false;
            int nextSlash = p.IndexOf('\\', pkgStart);
            string pkgName = nextSlash > pkgStart ? p.Substring(pkgStart, nextSlash - pkgStart) : p.Substring(pkgStart);
            if (string.IsNullOrWhiteSpace(pkgName) || pkgName.Equals("Deleted", StringComparison.OrdinalIgnoreCase))
                return false;
            packageRoot = p.Substring(0, pkgStart + pkgName.Length);
            return true;
        }

        public static ProcessTreeExpansionResult ExpandRulesWithProcessTree(
            IList<AppRouteRule> savedRules,
            IList<ProcessSnapshot> liveProcesses,
            IDictionary<string, string> knownAppPaths,
            IDictionary<string, List<string>> learnedRuntimePaths,
            Func<string, IEnumerable<string>> listDirExes = null)
        {
            var output = new ProcessTreeExpansionResult();
            if (savedRules == null || savedRules.Count == 0) return output;

            // 建立用户显式规则映射（含 Direct）
            var explicitChannelByExe = new Dictionary<string, RouteChannel>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in savedRules)
            {
                if (r != null && !r.IsPathRule && !string.IsNullOrWhiteSpace(r.Exe))
                    explicitChannelByExe[NormalizeExe(r.Exe)] = r.Channel;
            }

            // 统一调用单源 ProcessAttributionEngine 构建进程树归属图（OS Session/SID/MSIX 边界 + 实况共享路径）
            var graph = ProcessAttributionEngine.BuildGraph(liveProcesses, explicitChannelByExe);
            var procs = graph.Processes;
            var childrenByPpid = graph.ChildrenByPpid;
            var pathsByExe = graph.PathsByExe;
            var ownersByPath = graph.OwnersByFullPath;

            var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<AppRouteRule> addUnique = r =>
            {
                if (r == null) return;
                string key = r.IsPathRule ? ("P:" + r.PathRegex) : ("N:" + NormalizeExe(r.Exe));
                if (string.IsNullOrWhiteSpace(key) || key.Length <= 2) return;
                if (seenKeys.Add(key)) output.ExpandedRules.Add(r);
            };

            var activeRules = savedRules.Where(r => r != null &&
                (r.Channel != RouteChannel.Direct || !string.IsNullOrWhiteSpace(r.CustomPolicy)) &&
                !(r.IsPathRule ? AppCatalog.IsProtectedCarrierPathRule(r.PathRegex) : AppCatalog.IsProtectedCarrierExe(r.Exe))).ToList();
            foreach (var r in activeRules)
                addUnique(r.Clone());

            var warningKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<string, string, List<string>> addSharedWarning = (ownerExe, sharedPath, others) =>
            {
                output.SharedRuntimePaths.Add(sharedPath);
                string wk = ownerExe + "|" + sharedPath;
                if (!warningKeys.Add(wk)) return;
                string file = NormalizeExe(sharedPath);
                bool isUiRenderer = IsEmbeddedUiRendererPath(sharedPath);
                var cleanOthers = (others ?? new List<string>())
                    .Where(o => IsValidBusinessConflictPeer(o, ownerExe, file))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                string peerDesc = cleanOthers.Count > 0
                    ? ("与 " + string.Join("、", cleanOthers) + " 共用同一路径的 " + file)
                    : (isUiRenderer ? ("使用了系统共享界面组件 " + file) : ("使用了公共共享运行时 " + file));
                output.SharedRuntimeWarnings.Add(new SharedRuntimeWarning
                {
                    Kind = isUiRenderer ? SharedRuntimeKind.EmbeddedUiRenderer : SharedRuntimeKind.CliOrServiceRuntime,
                    OwnerExe = ownerExe,
                    SharedExePath = sharedPath,
                    ConflictingApps = cleanOthers,
                    Message = isUiRenderer
                        ? ("已跳过系统共享界面组件（" + ownerExe + " " + peerDesc + "，未强行代理或断开其他窗口）。")
                        : ("这两个任务共用联网进程，当前无法分别控制（共用运行时，无法独立控制）：" + ownerExe + " " + peerDesc + "，未强行代理或断开对方连接。"),
                    StandaloneLaunchHint = isUiRenderer
                        ? ""
                        : ("$env:HTTP_PROXY='http://127.0.0.1:7897'; $env:HTTPS_PROXY='http://127.0.0.1:7897'; & \"" + sharedPath + "\" <你的启动参数>")
                });
            };

            foreach (var rule in activeRules)
            {
                if (rule.IsPathRule) continue;
                string exe = NormalizeExe(rule.Exe);
                if (string.IsNullOrEmpty(exe)) continue;

                var mainPaths = new List<string>();
                List<string> liveMainPaths;
                if (pathsByExe.TryGetValue(exe, out liveMainPaths))
                    mainPaths.AddRange(liveMainPaths);
                string knownPath;
                if (knownAppPaths != null && knownAppPaths.TryGetValue(exe, out knownPath) && !string.IsNullOrWhiteSpace(knownPath))
                {
                    if (!mainPaths.Any(x => string.Equals(x, knownPath, StringComparison.OrdinalIgnoreCase)))
                        mainPaths.Add(knownPath);
                }

                // 1. 主程序安装目录归属
                var coveredRoots = new List<string>();
                foreach (var mp in mainPaths)
                {
                    string rootDir;
                    if (TryResolveExclusiveRoot(mp, exe, rule.Channel, explicitChannelByExe, listDirExes, procs, out rootDir))
                    {
                        coveredRoots.Add(rootDir);
                        addUnique(CreateDerivedPathRule(DirectoryRegexFor(rootDir), rule));
                    }
                    else if (!string.IsNullOrWhiteSpace(mp) && !IsGlobalSharedRuntimePath(mp))
                    {
                        addUnique(CreateDerivedPathRule(ExactFileRegexFor(mp), rule));
                    }
                }

                // 2. 真进程树后代 BFS 追踪（区分专属运行时 vs 共享运行时 vs 跨终端独立程序！）
                var seedPids = procs.Where(p => string.Equals(NormalizeExe(p.Exe), exe, StringComparison.OrdinalIgnoreCase))
                    .Select(p => p.Pid).ToList();
                var visitedPids = new HashSet<int>(seedPids);
                // Tuple<pid, viaInteractiveShell>：记录路径是否穿越了 cmd/powershell/wt 等交互命令壳
                var queue = new Queue<Tuple<int, bool>>(seedPids.Select(id => Tuple.Create(id, false)));
                var discoveredExclusive = new List<string>();

                while (queue.Count > 0)
                {
                    var curItem = queue.Dequeue();
                    int curPid = curItem.Item1;
                    bool viaShell = curItem.Item2;
                    List<ProcessSnapshot> kids;
                    if (!childrenByPpid.TryGetValue(curPid, out kids)) continue;
                    foreach (var kid in kids)
                    {
                        if (!visitedPids.Add(kid.Pid)) continue;
                        string kidExe = NormalizeExe(kid.Exe);

                        // R07 真机防自环：绝不将任何代理客户端/内核/加速器载体/ProxyPicker 及其后代派生为任何软件的代理规则！
                        if (!string.IsNullOrEmpty(kidExe) && AppCatalog.IsProtectedCarrierExe(kidExe))
                            continue;

                        RouteChannel explicitKidCh;
                        if (!string.IsNullOrEmpty(kidExe) && !kidExe.Equals(exe, StringComparison.OrdinalIgnoreCase) &&
                            explicitChannelByExe.TryGetValue(kidExe, out explicitKidCh) && explicitKidCh != rule.Channel)
                            continue;

                        bool isShell = !string.IsNullOrEmpty(kidExe) && IsIntermediateShellExe(kidExe);
                        bool kidUnderCoveredRoot = !string.IsNullOrWhiteSpace(kid.FullPath) && coveredRoots.Any(r => IsUnderDirectory(kid.FullPath, r));

                        // 独立桌面软件隔离边界：若子进程自己拥有独立可见桌面窗口且不在父软件安装根下（如在 IDE/终端里启动了另一款独立浏览器/工具），
                        // 绝不能把它当成父软件的“专属后台组件”劫持进父软件的通道，也不继续深入其子树！
                        if (kid.HasVisibleWindow && !kidUnderCoveredRoot &&
                            !string.Equals(kidExe, exe, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        queue.Enqueue(Tuple.Create(kid.Pid, viaShell || isShell));
                        if (string.IsNullOrEmpty(kidExe) || IsSharedShellOrBoundaryExe(kidExe)) continue;
                        if (string.IsNullOrWhiteSpace(kid.FullPath)) continue;
                        if (kidUnderCoveredRoot) continue;
                        if (IsSystemDirectoryFile(kid.FullPath)) continue;

                        // 临时目录/编译产物/单元测试运行器（如 IDE 终端跑的 ProxyPicker.Tests.exe / Temp\*.exe / bin\Debug\*.exe）绝不能当专属运行时永久固化进规则！
                        if (IsEphemeralOrDevBuildPath(kid.FullPath)) continue;

                        // P0-1 核心防线：检查该子进程路径是否为全局共享运行时，或正在被其他不同通道主应用并发共用！
                        // 若 OS 原生 GetPackageFamilyName 已确认其位于 MSIX 专属包内，则不属于全局共享运行时
                        bool isGlobalShared = !ProcessAttributionEngine.IsMsixPackagedProcess(kid) && IsGlobalSharedRuntimePath(kid.FullPath);
                        HashSet<string> liveOwners;
                        var conflictingOthers = new List<string>();
                        if (ownersByPath.TryGetValue(kid.FullPath, out liveOwners))
                        {
                            foreach (var otherOwner in liveOwners)
                            {
                                if (!IsValidBusinessConflictPeer(otherOwner, exe, kidExe)) continue;
                                RouteChannel otherCh;
                                if (!explicitChannelByExe.TryGetValue(otherOwner, out otherCh)) otherCh = RouteChannel.Direct;
                                if (otherCh != rule.Channel) conflictingOthers.Add(otherOwner);
                            }
                        }

                        if (conflictingOthers.Count > 0 || isGlobalShared)
                        {
                            // 绝不把共享运行时路径写进规则，绝不写入 LearnedRuntimePaths，明确告知界面！
                            addSharedWarning(exe, kid.FullPath, conflictingOthers);
                            continue;
                        }

                        // 专属隔离跨包运行时（例如 OpenAI.CodexPrimaryRuntime\...\node.exe）→ 精准放行并记忆！
                        string runtimePkgRoot;
                        if (TryExtractWindowsAppsPackageRoot(kid.FullPath, out runtimePkgRoot))
                        {
                            coveredRoots.Add(runtimePkgRoot);
                            addUnique(CreateDerivedPathRule(DirectoryRegexFor(runtimePkgRoot), rule));
                            if (!discoveredExclusive.Any(x => string.Equals(x, runtimePkgRoot, StringComparison.OrdinalIgnoreCase)))
                                discoveredExclusive.Add(runtimePkgRoot);
                        }
                        else
                        {
                            // 若经过交互式命令壳（cmd/powershell/wt）到达一个完全异目录的外部可执行文件，且它不属于该软件的私有缓存/应用数据目录，
                            // 则它是用户在终端中运行的外部任务/脚本产物，绝不可永久劫持为父 IDE 的专属后台组件！
                            if (viaShell && !IsLikelyAppPrivateDataPath(kid.FullPath, exe))
                                continue;
                            addUnique(CreateDerivedPathRule(ExactFileRegexFor(kid.FullPath), rule));
                            if (!discoveredExclusive.Any(x => string.Equals(x, kid.FullPath, StringComparison.OrdinalIgnoreCase)))
                                discoveredExclusive.Add(kid.FullPath);
                        }
                    }
                }

                // 3. 历史学习的专属运行时：再次核查绝不是共享路径、非临时编译僵尸路径、且当前无跨应用冲突才注入！
                List<string> savedRuntimes;
                if (learnedRuntimePaths != null && learnedRuntimePaths.TryGetValue(exe, out savedRuntimes) && savedRuntimes != null)
                {
                    foreach (var rp in savedRuntimes)
                    {
                        if (string.IsNullOrWhiteSpace(rp) || IsGlobalSharedRuntimePath(rp) || IsEphemeralOrDevBuildPath(rp)) continue;
                        if (AppCatalog.IsProtectedCarrierExe(Path.GetFileName(rp)) || AppCatalog.IsProtectedCarrierPathRule(rp)) continue;
                        if (coveredRoots.Any(r => IsUnderDirectory(rp, r) || string.Equals(NormalizeDirPath(rp), NormalizeDirPath(r), StringComparison.OrdinalIgnoreCase)))
                            continue;

                        HashSet<string> rpOwners;
                        string rpExe = NormalizeExe(rp);
                        if (ownersByPath.TryGetValue(rp, out rpOwners))
                        {
                            var rpConflicts = rpOwners.Where(o =>
                                IsValidBusinessConflictPeer(o, exe, rpExe) &&
                                (!explicitChannelByExe.TryGetValue(o, out var och) ? RouteChannel.Direct : och) != rule.Channel).ToList();
                            if (rpConflicts.Count > 0)
                            {
                                addSharedWarning(exe, rp, rpConflicts);
                                continue;
                            }
                        }

                        string pkg;
                        if (TryExtractWindowsAppsPackageRoot(rp, out pkg) && string.Equals(NormalizeDirPath(rp), NormalizeDirPath(pkg), StringComparison.OrdinalIgnoreCase))
                        {
                            coveredRoots.Add(pkg);
                            addUnique(CreateDerivedPathRule(DirectoryRegexFor(pkg), rule));
                        }
                        else
                        {
                            addUnique(CreateDerivedPathRule(ExactFileRegexFor(rp), rule));
                        }
                    }
                }

                if (discoveredExclusive.Count > 0)
                    output.NewlyLearnedExclusiveRuntimes[exe] = discoveredExclusive;
            }

            return output;
        }

        /// <summary>
        /// 仅在用户明确要求重连指定软件时调用：严格按精确路径与进程树归属定位，绝不误关不同目录的同名进程（R09）与共享运行时连接！
        /// </summary>
        public static List<string> FindConnectionsToCloseForExplicitApp(
            IEnumerable<LiveConnectionItem> liveConnections,
            ISet<string> targetMainExes,
            IList<ProcessSnapshot> liveProcesses,
            ISet<string> sharedRuntimePaths,
            ISet<string> targetFullPaths = null)
        {
            var ids = new List<string>();
            if (liveConnections == null) return ids;
            bool hasExplicitPaths = targetFullPaths != null && targetFullPaths.Any(x => !string.IsNullOrWhiteSpace(x));
            if (!hasExplicitPaths && (targetMainExes == null || targetMainExes.Count == 0)) return ids;

            var targetNorm = targetMainExes != null
                ? new HashSet<string>(targetMainExes.Select(NormalizeExe).Where(x => x.Length > 0), StringComparer.OrdinalIgnoreCase)
                : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var exactPathSet = hasExplicitPaths
                ? new HashSet<string>(targetFullPaths.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim()), StringComparer.OrdinalIgnoreCase)
                : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var sharedSet = sharedRuntimePaths != null
                ? new HashSet<string>(sharedRuntimePaths, StringComparer.OrdinalIgnoreCase)
                : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var procs = (liveProcesses ?? new List<ProcessSnapshot>()).Where(p => p != null && p.Pid > 0).ToList();
            var childrenByPpid = new Dictionary<int, List<ProcessSnapshot>>();
            foreach (var p in procs)
            {
                List<ProcessSnapshot> ch;
                if (!childrenByPpid.TryGetValue(p.ParentPid, out ch)) { ch = new List<ProcessSnapshot>(); childrenByPpid[p.ParentPid] = ch; }
                ch.Add(p);
            }

            List<ProcessSnapshot> seeds;
            if (hasExplicitPaths)
            {
                // R09：指定了精确路径时，种子进程严格只认该完整路径，绝不波及不同目录的同名进程！
                seeds = procs.Where(p => !string.IsNullOrWhiteSpace(p.FullPath) && exactPathSet.Contains(p.FullPath.Trim())).ToList();
            }
            else
            {
                var candidateSeeds = procs.Where(p => targetNorm.Contains(NormalizeExe(p.Exe))).ToList();
                // R09：若未提供精确路径，但同一 exe 名在多个不同路径上同时运行（同名多目录歧义），因缺乏归属证据拒绝盲关！
                var distinctPaths = candidateSeeds
                    .Where(p => !string.IsNullOrWhiteSpace(p.FullPath))
                    .Select(p => p.FullPath.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (distinctPaths.Count > 1)
                    return ids;
                seeds = candidateSeeds;
            }

            var exclusivePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ep in exactPathSet)
            {
                if (!sharedSet.Contains(ep) && !IsGlobalSharedRuntimePath(ep))
                    exclusivePaths.Add(ep);
            }

            var visited = new HashSet<int>(seeds.Select(s => s.Pid));
            var q = new Queue<ProcessSnapshot>(seeds);
            while (q.Count > 0)
            {
                var cur = q.Dequeue();
                if (!string.IsNullOrWhiteSpace(cur.FullPath) && !sharedSet.Contains(cur.FullPath) && !IsGlobalSharedRuntimePath(cur.FullPath))
                    exclusivePaths.Add(cur.FullPath.Trim());
                List<ProcessSnapshot> kids;
                if (!childrenByPpid.TryGetValue(cur.Pid, out kids)) continue;
                foreach (var k in kids)
                {
                    if (!IsValidParentChild(cur, k)) continue;
                    if (!visited.Add(k.Pid)) continue;
                    string kExe = NormalizeExe(k.Exe);
                    if (IsSharedShellOrBoundaryExe(kExe)) continue;
                    if (!string.IsNullOrWhiteSpace(k.FullPath) && (sharedSet.Contains(k.FullPath) || IsGlobalSharedRuntimePath(k.FullPath)))
                        continue;
                    q.Enqueue(k);
                }
            }

            foreach (var conn in liveConnections)
            {
                if (conn == null || string.IsNullOrWhiteSpace(conn.Id)) continue;
                string cPath = (conn.ProcessPath ?? "").Trim();

                // T59 G02/G03 严格确证：缺失进程路径（归属未知）或位于共享运行时路径上的连接，一律拒绝盲关！
                if (string.IsNullOrEmpty(cPath)) continue;
                if (sharedSet.Contains(cPath) || IsGlobalSharedRuntimePath(cPath)) continue;
                if (exclusivePaths.Contains(cPath)) ids.Add(conn.Id);
            }
            return ids;
        }

        /// <summary>
        /// R09 精确单行连接归属复核：连接页点击单行定向重连时，严格只复核并返回当下仍在线且归属确证的那 1 个连接 ID，绝不扩散到其他同类或同名连接！
        /// </summary>
        public static bool VerifySingleConnectionForClose(
            LiveConnectionItem selectedConnection,
            IEnumerable<LiveConnectionItem> liveConnections,
            IList<ProcessSnapshot> liveProcesses,
            ISet<string> sharedRuntimePaths,
            out LiveConnectionItem verifiedLive,
            out string rejectReason)
        {
            verifiedLive = null;
            rejectReason = "";
            if (selectedConnection == null || string.IsNullOrWhiteSpace(selectedConnection.Id))
            {
                rejectReason = "缺少连接 ID，拒绝关闭";
                return false;
            }
            var live = (liveConnections ?? Enumerable.Empty<LiveConnectionItem>())
                .FirstOrDefault(c => c != null && string.Equals(c.Id, selectedConnection.Id, StringComparison.Ordinal));
            if (live == null)
            {
                rejectReason = "该连接已自动结束，无需关闭";
                return false;
            }

            string livePath = (live.ProcessPath ?? "").Trim();
            string selPath = (selectedConnection.ProcessPath ?? "").Trim();
            if (string.IsNullOrEmpty(livePath))
            {
                rejectReason = "该连接缺少完整进程路径证据，为防误关已拒绝";
                return false;
            }
            if (!string.IsNullOrEmpty(selPath) && !string.Equals(selPath, livePath, StringComparison.OrdinalIgnoreCase))
            {
                rejectReason = "该连接路径与选中项不一致，为防误关已拒绝";
                return false;
            }

            var sharedSet = sharedRuntimePaths != null
                ? new HashSet<string>(sharedRuntimePaths, StringComparer.OrdinalIgnoreCase)
                : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (sharedSet.Contains(livePath) || IsGlobalSharedRuntimePath(livePath))
            {
                rejectReason = "该连接属于多应用共用运行时路径，为防打断其他任务已拒绝关闭";
                return false;
            }

            // 若有实时进程快照，进一步确认该路径确实在活跃进程中（或与已知进程名一致）
            var procs = (liveProcesses ?? new List<ProcessSnapshot>()).Where(p => p != null && p.Pid > 0).ToList();
            if (procs.Count > 0 && !procs.Any(p => !string.IsNullOrWhiteSpace(p.FullPath) && string.Equals(p.FullPath.Trim(), livePath, StringComparison.OrdinalIgnoreCase)))
            {
                rejectReason = "无法在当前进程树中复核该连接路径归属，为防误关已拒绝";
                return false;
            }

            verifiedLive = live;
            return true;
        }

        public static bool IsValidParentChild(ProcessSnapshot parent, ProcessSnapshot child)
        {
            if (parent == null || child == null || parent.Pid == child.Pid) return false;
            if (parent.StartTimeUtcTicks > 0 && child.StartTimeUtcTicks > 0 && child.StartTimeUtcTicks < parent.StartTimeUtcTicks)
                return false;
            return true;
        }

        public static bool TryResolveExclusiveRoot(
            string exeFullPath,
            string ownerExe,
            RouteChannel ownerChannel,
            IDictionary<string, RouteChannel> explicitChannelByExe,
            Func<string, IEnumerable<string>> listDirExes,
            out string rootDir)
        {
            return TryResolveExclusiveRoot(exeFullPath, ownerExe, ownerChannel, explicitChannelByExe, listDirExes, null, out rootDir);
        }

        public static bool TryResolveExclusiveRoot(
            string exeFullPath,
            string ownerExe,
            RouteChannel ownerChannel,
            IDictionary<string, RouteChannel> explicitChannelByExe,
            Func<string, IEnumerable<string>> listDirExes,
            IList<ProcessSnapshot> liveProcesses,
            out string rootDir)
        {
            rootDir = "";
            if (string.IsNullOrWhiteSpace(exeFullPath)) return false;
            string cleanPath = exeFullPath.Trim().Trim('"').Replace('/', '\\');
            if (IsSystemDirectoryFile(cleanPath) || IsGlobalSharedRuntimePath(cleanPath)) return false;

            string msixRoot;
            if (TryExtractWindowsAppsPackageRoot(cleanPath, out msixRoot))
            {
                if (HasConflictingExplicitAppInRoot(msixRoot, ownerExe, ownerChannel, explicitChannelByExe, listDirExes))
                    return false;
                rootDir = msixRoot;
                return true;
            }

            string dir = "";
            try { dir = Path.GetDirectoryName(cleanPath) ?? ""; } catch { return false; }
            if (string.IsNullOrWhiteSpace(dir)) return false;

            string candidate = NormalizeDirPath(dir);
            for (int hop = 0; hop < 2; hop++)
            {
                string leaf = Path.GetFileName(candidate) ?? "";
                if (!IsVersionOrInternalSubdirName(leaf)) break;
                string parent = NormalizeDirPath(Path.GetDirectoryName(candidate) ?? "");
                if (string.IsNullOrWhiteSpace(parent) || IsSharedContainerDir(parent)) break;
                candidate = parent;
            }

            if (IsSharedContainerDir(candidate)) return false;

            string ownerNorm = NormalizeExe(ownerExe);
            string ownerStem = Path.GetFileNameWithoutExtension(ownerNorm);

            var probeFiles = listDirExes != null ? listDirExes(candidate) : EnumerateLocalDirExesSafe(candidate);
            foreach (var f in probeFiles ?? Enumerable.Empty<string>())
            {
                string otherExe = NormalizeExe(f);
                if (string.IsNullOrEmpty(otherExe) || otherExe.Equals(ownerNorm, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (IsCompanionOrHelperExe(otherExe, ownerStem))
                    continue;
                return false;
            }

            // T59 G02：同时检查实时进程树中同一目录下的其他非伴生 EXE，绝不把共享便携目录通配给单个应用
            if (liveProcesses != null)
            {
                foreach (var lp in liveProcesses)
                {
                    if (lp == null || string.IsNullOrWhiteSpace(lp.FullPath)) continue;
                    string lpExe = NormalizeExe(lp.Exe);
                    if (string.IsNullOrEmpty(lpExe) || lpExe.Equals(ownerNorm, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (!IsUnderDirectory(lp.FullPath, candidate)) continue;
                    if (IsCompanionOrHelperExe(lpExe, ownerStem)) continue;
                    return false;
                }
            }

            rootDir = candidate;
            return true;
        }

        static bool HasConflictingExplicitAppInRoot(
            string rootDir, string ownerExe, RouteChannel ownerChannel,
            IDictionary<string, RouteChannel> explicitChannelByExe, Func<string, IEnumerable<string>> listDirExes)
        {
            if (explicitChannelByExe == null || explicitChannelByExe.Count <= 1) return false;
            var probeFiles = listDirExes != null ? listDirExes(rootDir) : EnumerateLocalDirExesSafe(rootDir);
            string ownerNorm = NormalizeExe(ownerExe);
            foreach (var f in probeFiles ?? Enumerable.Empty<string>())
            {
                string ex = NormalizeExe(f);
                if (string.IsNullOrEmpty(ex) || ex.Equals(ownerNorm, StringComparison.OrdinalIgnoreCase)) continue;
                RouteChannel ch;
                if (explicitChannelByExe.TryGetValue(ex, out ch) && ch != ownerChannel)
                    return true;
            }
            return false;
        }

        static bool IsCompanionOrHelperExe(string otherExe, string ownerStem)
        {
            if (BuiltinCompanionExes.Contains(otherExe)) return true;
            string stem = Path.GetFileNameWithoutExtension(otherExe) ?? "";
            if (string.IsNullOrEmpty(stem)) return true;
            // Chromium/Electron 系浏览器通用热更新占位文件（如 new_chrome.exe / new_msedge.exe / new_quark.exe / old_*.exe）
            if (!string.IsNullOrEmpty(ownerStem) && ownerStem.Length >= 3)
            {
                if (stem.Equals("new_" + ownerStem, StringComparison.OrdinalIgnoreCase) ||
                    stem.Equals("old_" + ownerStem, StringComparison.OrdinalIgnoreCase) ||
                    stem.StartsWith("new_" + ownerStem + "_", StringComparison.OrdinalIgnoreCase) ||
                    stem.StartsWith("new_" + ownerStem + "-", StringComparison.OrdinalIgnoreCase) ||
                    stem.StartsWith("old_" + ownerStem + "_", StringComparison.OrdinalIgnoreCase) ||
                    stem.StartsWith("old_" + ownerStem + "-", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            foreach (var tok in CompanionSuffixTokens)
            {
                if (stem.EndsWith("-" + tok, StringComparison.OrdinalIgnoreCase) || stem.EndsWith("_" + tok, StringComparison.OrdinalIgnoreCase))
                    return true;
                if (!string.IsNullOrEmpty(ownerStem) && ownerStem.Length >= 3 &&
                    stem.StartsWith(ownerStem, StringComparison.OrdinalIgnoreCase) &&
                    stem.IndexOf(tok, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return stem.StartsWith("uninstall", StringComparison.OrdinalIgnoreCase);
        }

        static IEnumerable<string> EnumerateLocalDirExesSafe(string dir)
        {
            var found = new List<string>();
            try
            {
                if (!Directory.Exists(dir)) return found;
                foreach (var f in Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly)) found.Add(f);
                int subChecked = 0;
                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    if (++subChecked > 12) break;
                    string subName = Path.GetFileName(sub) ?? "";
                    if (InternalSubdirNames.Contains(subName, StringComparer.OrdinalIgnoreCase)) continue;
                    if (subName.Length > 0 && char.IsDigit(subName[0]) && subName.Contains(".")) continue;
                    foreach (var f in Directory.EnumerateFiles(sub, "*.exe", SearchOption.TopDirectoryOnly)) found.Add(f);
                }
            }
            catch (UnauthorizedAccessException) { /* 目录权限受限时返回已发现列表 */ }
            catch (IOException) { /* 目标目录瞬时不可读时返回已发现列表 */ }
            return found;
        }

        static AppRouteRule CreateDerivedPathRule(string pathRegex, AppRouteRule parent) => new AppRouteRule
        {
            PathRegex = pathRegex,
            Channel = parent.Channel,
            StaticChannelId = parent.StaticChannelId,
            CustomPolicy = parent.CustomPolicy
        };

        public static bool IsSystemDirectoryFile(string path) =>
            (path ?? "").Trim().Replace('/', '\\').IndexOf("\\windows\\", StringComparison.OrdinalIgnoreCase) >= 0;

        /// <summary>识别临时目录、安装卸载器、编译产物及测试运行器路径，严禁污染 KnownAppPaths 或永久固化进 LearnedRuntimePaths。</summary>
        public static bool IsEphemeralOrDevBuildPath(string fullPath)
        {
            if (string.IsNullOrWhiteSpace(fullPath)) return false;
            string p = fullPath.Trim().Trim('"').Replace('/', '\\');
            if (p.IndexOf("\\AppData\\Local\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf("\\Windows\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf("\\~nsu.tmp\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf("\\bin\\Debug\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf("\\bin\\Release\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf("\\obj\\Debug\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf("\\obj\\Release\\", StringComparison.OrdinalIgnoreCase) >= 0)
                return true;

            string exe = NormalizeExe(p);
            if (string.IsNullOrEmpty(exe)) return false;
            return exe.Equals("testhost.exe", StringComparison.OrdinalIgnoreCase) ||
                   exe.Equals("testhost.x86.exe", StringComparison.OrdinalIgnoreCase) ||
                   exe.Equals("vstest.console.exe", StringComparison.OrdinalIgnoreCase) ||
                   exe.EndsWith(".tests.exe", StringComparison.OrdinalIgnoreCase) ||
                   exe.EndsWith(".test.exe", StringComparison.OrdinalIgnoreCase) ||
                   exe.StartsWith("un_", StringComparison.OrdinalIgnoreCase) ||
                   exe.StartsWith("unins", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>判断跨目录子进程是否位于该软件自身数据/缓存目录（如 .cache/AppData/同名私有子目录），用于区分“软件自有运行时”与“用户在终端里随手跑的外部程序”。</summary>
        static bool IsLikelyAppPrivateDataPath(string fullPath, string ownerExe)
        {
            if (string.IsNullOrWhiteSpace(fullPath)) return false;
            string p = fullPath.Trim().Trim('"').Replace('/', '\\');
            if (p.IndexOf("\\.cache\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf("\\AppData\\Local\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf("\\AppData\\Roaming\\", StringComparison.OrdinalIgnoreCase) >= 0)
                return true;

            string ownerStem = Path.GetFileNameWithoutExtension(NormalizeExe(ownerExe)) ?? "";
            if (ownerStem.Length >= 3 && p.IndexOf("\\" + ownerStem, StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            return false;
        }

        public static bool IsSharedInstallContainer(string dir) => IsSharedContainerDir(dir);

        static bool IsSharedContainerDir(string dir)
        {
            string clean = NormalizeDirPath(dir);
            if (string.IsNullOrEmpty(clean) || clean.Length <= 3) return true;
            string leaf = Path.GetFileName(clean) ?? "";
            if (SharedSystemContainers.Contains(leaf)) return true;
            string parent = NormalizeDirPath(Path.GetDirectoryName(clean) ?? "");
            return (Path.GetFileName(parent) ?? "").Equals("users", StringComparison.OrdinalIgnoreCase);
        }

        static string NormalizeDirPath(string dir) => (dir ?? "").Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');

        static bool IsUnderDirectory(string filePath, string rootDir) =>
            (filePath ?? "").Trim().Replace('/', '\\').StartsWith(NormalizeDirPath(rootDir) + "\\", StringComparison.OrdinalIgnoreCase);
    }
}
