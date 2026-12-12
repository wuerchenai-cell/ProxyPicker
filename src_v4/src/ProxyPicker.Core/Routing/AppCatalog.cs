using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Routing
{
    /// <summary>常用软件展示名映射、系统/代理噪声过滤及基于真进程树的 UI 子进程聚合。</summary>
    public static class AppCatalog
    {
        static readonly Dictionary<string, string> FriendlyNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["chatgpt.exe"] = "ChatGPT",
            ["codex.exe"] = "Codex",
            ["antigravity.exe"] = "Google Antigravity",
            ["gemini.exe"] = "Gemini",
            ["cursor.exe"] = "Cursor",
            ["chrome.exe"] = "Google Chrome",
            ["msedge.exe"] = "Microsoft Edge",
            ["firefox.exe"] = "Firefox",
            ["brave.exe"] = "Brave",
            ["arc.exe"] = "Arc",
            ["code.exe"] = "VS Code",
            ["cc-switch.exe"] = "CC Switch",
            ["claude.exe"] = "Claude",
            ["grok bot.exe"] = "Grok Bot",
            ["opencode.exe"] = "OpenCode",
            ["zed.exe"] = "Zed",
            ["trae.exe"] = "Trae",
            ["windsurf.exe"] = "Windsurf",
            ["telegram.exe"] = "Telegram",
            ["discord.exe"] = "Discord",
            ["slack.exe"] = "Slack",
            ["notion.exe"] = "Notion",
            ["obsidian.exe"] = "Obsidian",
            ["postman.exe"] = "Postman",
            ["steam.exe"] = "Steam",
            ["wechat.exe"] = "微信",
            ["weixin.exe"] = "微信",
            ["qq.exe"] = "QQ",
            ["feishu.exe"] = "飞书",
            ["dingtalk.exe"] = "钉钉",
            ["wps.exe"] = "WPS Office",
            ["cloudmusic.exe"] = "网易云音乐",
            ["qqmusic.exe"] = "QQ 音乐",
            ["spotify.exe"] = "Spotify"
        };

        static readonly HashSet<string> ProxyClientExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "clash-verge.exe", "clash-verge-rev.exe", "verge-mihomo.exe", "verge-mihomo-alpha.exe",
            "clash-verge-service.exe", "clash-verge-service-ipc.exe",
            "mihomo.exe", "mihomo-alpha.exe", "clash.exe", "clash-meta.exe", "clash-meta-alpha.exe",
            "flclash.exe", "flclashcore.exe", "clash-nyanpasu.exe",
            "v2rayn.exe", "v2ray.exe", "sing-box.exe", "sing-box-core.exe", "xray.exe",
            "hiddify.exe", "hiddifycli.exe", "nekobox.exe", "nekobox_core.exe", "nekoray.exe",
            "kuaijiasucore.exe", "kuaijiasu.exe", "proxypicker.exe"
        };

        static readonly HashSet<string> NoiseExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system", "idle", "registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe",
            "lsass.exe", "svchost.exe", "fontdrvhost.exe", "dwm.exe", "winlogon.exe", "sihost.exe",
            "taskhostw.exe", "explorer.exe", "searchhost.exe", "startmenuexperiencehost.exe",
            "shellexperiencehost.exe", "textinputhost.exe", "runtimebroker.exe", "applicationframehost.exe",
            "ctfmon.exe", "conhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "openconsole.exe",
            "dllhost.exe", "rundll32.exe", "spoolsv.exe", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
            "smartscreen.exe", "backgroundtaskhost.exe", "wmiprvse.exe", "audiodg.exe", "dashost.exe",
            "searchindexer.exe", "taskmgr.exe", "msiexec.exe", "tiworker.exe", "trustedinstaller.exe",
            "crashpad_handler.exe", "elevation_service.exe", "notification_helper.exe", "chrome_proxy.exe",
            "msedgewebview2.exe", "webview2.exe", "language_server.exe", "language_server_windows_x64.exe",
            "node.exe", "python.exe", "git.exe", "ssh.exe", "curl.exe", "dotnet.exe"
        };

        public static bool IsProxyClientExe(string exe) => ProxyClientExes.Contains(ProcessTreeRouter.NormalizeExe(exe));

        /// <summary>R07：校验给定进程是否为已知代理载体或当前识别到的实际代理客户端/内核进程，禁止代理造成网络自环。</summary>
        public static bool IsProtectedCarrierExe(string exe, string activeClientExe = null, string activeCoreExe = null)
        {
            string norm = ProcessTreeRouter.NormalizeExe(exe);
            if (string.IsNullOrEmpty(norm)) return false;
            if (ProxyClientExes.Contains(norm)) return true;
            if (!string.IsNullOrWhiteSpace(activeClientExe) && norm.Equals(ProcessTreeRouter.NormalizeExe(activeClientExe), StringComparison.OrdinalIgnoreCase))
                return true;
            if (!string.IsNullOrWhiteSpace(activeCoreExe) && norm.Equals(ProcessTreeRouter.NormalizeExe(activeCoreExe), StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }

        /// <summary>校验路径正则规则是否指向任何已知代理载体进程（防通过路径规则绕过载体直连保护）。</summary>
        public static bool IsProtectedCarrierPathRule(string pathRegex, string activeClientExe = null, string activeCoreExe = null)
        {
            if (string.IsNullOrWhiteSpace(pathRegex)) return false;
            string s = pathRegex.Trim();
            foreach (var c in ProxyClientExes)
            {
                string escaped = c.Replace(".", @"\.");
                if (s.IndexOf(c, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    s.IndexOf(escaped, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            if (!string.IsNullOrWhiteSpace(activeClientExe))
            {
                string ac = ProcessTreeRouter.NormalizeExe(activeClientExe);
                if (!string.IsNullOrEmpty(ac) && (s.IndexOf(ac, StringComparison.OrdinalIgnoreCase) >= 0 || s.IndexOf(ac.Replace(".", @"\."), StringComparison.OrdinalIgnoreCase) >= 0))
                    return true;
            }
            if (!string.IsNullOrWhiteSpace(activeCoreExe))
            {
                string ak = ProcessTreeRouter.NormalizeExe(activeCoreExe);
                if (!string.IsNullOrEmpty(ak) && (s.IndexOf(ak, StringComparison.OrdinalIgnoreCase) >= 0 || s.IndexOf(ak.Replace(".", @"\."), StringComparison.OrdinalIgnoreCase) >= 0))
                    return true;
            }
            return false;
        }

        public static bool IsSystemOrNoiseExe(string exe, string fullPath = "")
        {
            string norm = ProcessTreeRouter.NormalizeExe(exe);
            if (string.IsNullOrEmpty(norm)) return true;
            if (ProxyClientExes.Contains(norm) || NoiseExes.Contains(norm)) return true;
            if (!string.IsNullOrWhiteSpace(fullPath) && ProcessTreeRouter.IsSystemDirectoryFile(fullPath)) return true;
            if (norm.StartsWith("codex-", StringComparison.OrdinalIgnoreCase) ||
                norm.StartsWith("unins", StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }

        public static string DisplayNameFor(string exe)
        {
            string norm = ProcessTreeRouter.NormalizeExe(exe);
            string name;
            if (FriendlyNames.TryGetValue(norm, out name)) return name;
            string stem = Path.GetFileNameWithoutExtension(norm) ?? norm;
            if (stem.Length == 0) return norm;
            return char.ToUpperInvariant(stem[0]) + stem.Substring(1);
        }

        /// <summary>
        /// 汇总展示用软件清单：合并已保存规则、已安装常用软件、当前运行中进程，并用真进程树把子进程折叠进主软件行。
        /// 保持稳定排序（已配置优先 → 正在运行 → 名称字母序），绝不因瞬时连接数乱跳。
        /// </summary>
        public static List<AppViewItem> BuildAppViewList(
            IList<AppRouteRule> savedRules,
            IList<ProcessSnapshot> liveProcesses,
            IDictionary<string, string> installedApps,
            IDictionary<string, string> knownAppPaths,
            IList<LiveConnectionItem> connections,
            ISet<string> hiddenApps,
            IList<string> customApps)
        {
            return BuildAppViewList(savedRules, liveProcesses, installedApps, knownAppPaths, connections, hiddenApps, customApps,
                installedDescriptors: null, peNameResolver: null);
        }

        public static List<AppViewItem> BuildAppViewList(
            IList<AppRouteRule> savedRules,
            IList<ProcessSnapshot> liveProcesses,
            IDictionary<string, string> installedApps,
            IDictionary<string, string> knownAppPaths,
            IList<LiveConnectionItem> connections,
            ISet<string> hiddenApps,
            IList<string> customApps,
            IDictionary<string, InstalledAppDescriptor> installedDescriptors,
            Func<string, string> peNameResolver)
        {
            return BuildAppViewList(savedRules, liveProcesses, installedApps, knownAppPaths, connections, hiddenApps, customApps,
                installedDescriptors, peNameResolver,
                policyEffectiveAtUtc: null, preSwitchConnectionIds: null, staticVault: null, splitMode: SplitMode.Whitelist, routingActive: true);
        }

        public static List<AppViewItem> BuildAppViewList(
            IList<AppRouteRule> savedRules,
            IList<ProcessSnapshot> liveProcesses,
            IDictionary<string, string> installedApps,
            IDictionary<string, string> knownAppPaths,
            IList<LiveConnectionItem> connections,
            ISet<string> hiddenApps,
            IList<string> customApps,
            IDictionary<string, InstalledAppDescriptor> installedDescriptors,
            Func<string, string> peNameResolver,
            DateTime? policyEffectiveAtUtc,
            ISet<string> preSwitchConnectionIds,
            StaticChannelVault staticVault,
            SplitMode splitMode,
            bool routingActive)
        {
            var ruleByExe = new Dictionary<string, AppRouteRule>(StringComparer.OrdinalIgnoreCase);
            var ruleByPathRegex = new Dictionary<string, AppRouteRule>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in savedRules ?? new List<AppRouteRule>())
            {
                if (r == null) continue;
                if (r.IsPathRule && !string.IsNullOrWhiteSpace(r.PathRegex))
                    ruleByPathRegex[r.PathRegex.Trim()] = r;
                else if (!r.IsPathRule && !string.IsNullOrWhiteSpace(r.Exe))
                    ruleByExe[ProcessTreeRouter.NormalizeExe(r.Exe)] = r;
            }

            // 统一消费唯一事实来源 ProcessAttributionEngine（OS Session/SID/MSIX 边界 + 可见窗口 + 专属子组件）与 ConnectionClassifier
            var explicitChannelByExe = new Dictionary<string, RouteChannel>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in ruleByExe)
                explicitChannelByExe[kv.Key] = kv.Value.Channel;
            var graph = ProcessAttributionEngine.BuildGraph(liveProcesses, explicitChannelByExe);
            var procs = graph.Processes;

            // 收集每个 exe 名对应的全部不同完整路径，并按「逻辑安装根」归并同软件的不同版本号子目录（如 D:\Quark\quark.exe 与 D:\Quark\7.2.2.1003\quark.exe），
            // 仅当同一 exe 名真正存在于两个及以上独立安装根目录（如 D:\工作区A\codex.exe 与 D:\工作区B\codex.exe）时才拆成独立行！
            var distinctPathsByExe = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            Action<string, string> trackPath = (exeRaw, fullPathRaw) =>
            {
                string n = ProcessTreeRouter.NormalizeExe(exeRaw);
                string fp = (fullPathRaw ?? "").Trim().Trim('"');
                if (string.IsNullOrEmpty(n) || string.IsNullOrEmpty(fp)) return;
                HashSet<string> set;
                if (!distinctPathsByExe.TryGetValue(n, out set)) { set = new HashSet<string>(StringComparer.OrdinalIgnoreCase); distinctPathsByExe[n] = set; }
                set.Add(fp);
            };
            foreach (var p in procs) trackPath(p.Exe, p.FullPath);
            if (installedApps != null) foreach (var kv in installedApps) trackPath(kv.Key, kv.Value);
            if (installedDescriptors != null) foreach (var kv in installedDescriptors) trackPath(kv.Key, kv.Value?.FullPath);
            foreach (var c in customApps ?? new List<string>())
            {
                if (!string.IsNullOrWhiteSpace(c) && (c.Contains("\\") || c.Contains("/")))
                    trackPath(Path.GetFileName(c), c);
            }
            foreach (var pr in ruleByPathRegex.Keys)
            {
                string exactPath;
                if (TryDecodeExactFileRegex(pr, out exactPath))
                    trackPath(Path.GetFileName(exactPath), exactPath);
            }

            var childExesByMainExe = graph.ExclusiveChildrenByOwnerExe;
            var procCountByExe = graph.ProcessCountByOwnerExe;
            var procCountByPath = graph.ProcessCountByPath;
            var pathByExe = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in graph.PathsByExe)
            {
                if (kv.Value != null && kv.Value.Count > 0)
                    pathByExe[kv.Key] = kv.Value[0];
            }

            // 唯一连接观测索引（与 TrafficAndCompanionService.PollOnce 共享同一套实现与时序基线，永不分裂）
            var connIndex = ConnectionClassifier.BuildObservationIndex(connections, policyEffectiveAtUtc, preSwitchConnectionIds);

            var installedKnownExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (installedApps != null)
                foreach (var kv in installedApps) installedKnownExes.Add(ProcessTreeRouter.NormalizeExe(kv.Key));
            if (installedDescriptors != null)
                foreach (var kv in installedDescriptors) installedKnownExes.Add(ProcessTreeRouter.NormalizeExe(kv.Key));

            var customKnownExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var c in customApps ?? new List<string>())
            {
                string n = ProcessTreeRouter.NormalizeExe(c);
                if (!string.IsNullOrEmpty(n)) customKnownExes.Add(n);
            }

            // 汇总所有候选主应用（通过 OS 信号自动滤除无窗口、未注册的 OEM/系统后台守护进程，防止淹没用户软件）
            var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var k in ruleByExe.Keys) candidates.Add(k);
            foreach (var k in customKnownExes) candidates.Add(k);
            foreach (var k in distinctPathsByExe.Keys)
            {
                if (CountDistinctInstallRoots(distinctPathsByExe[k]) > 1 && !IsSystemOrNoiseExe(k, ""))
                    candidates.Add(k);
            }
            if (installedApps != null)
            {
                foreach (var kv in installedApps)
                {
                    string norm = ProcessTreeRouter.NormalizeExe(kv.Key);
                    if (!IsSystemOrNoiseExe(norm, kv.Value))
                    {
                        candidates.Add(norm);
                        if (!pathByExe.ContainsKey(norm) && !string.IsNullOrWhiteSpace(kv.Value))
                            pathByExe[norm] = kv.Value;
                    }
                }
            }
            if (installedDescriptors != null)
            {
                foreach (var kv in installedDescriptors)
                {
                    string norm = ProcessTreeRouter.NormalizeExe(kv.Key);
                    string fp = kv.Value?.FullPath ?? "";
                    if (!IsSystemOrNoiseExe(norm, fp))
                    {
                        candidates.Add(norm);
                        if (!pathByExe.ContainsKey(norm) && !string.IsNullOrWhiteSpace(fp))
                            pathByExe[norm] = fp;
                    }
                }
            }
            foreach (var p in procs)
            {
                if (ProcessAttributionEngine.IsOsBoundaryProcess(p)) continue;
                string norm = ProcessTreeRouter.NormalizeExe(p.Exe);
                if (IsSystemOrNoiseExe(norm, p.FullPath)) continue;

                // 若进程作为某主应用的专属后台子进程已被折叠进父应用（且自身无可见桌面窗口、也未被显式配置），不另起孤立行
                string ownerExe;
                if (graph.OwnerExeByPid.TryGetValue(p.Pid, out ownerExe) &&
                    !string.IsNullOrEmpty(ownerExe) &&
                    !ownerExe.Equals(norm, StringComparison.OrdinalIgnoreCase) &&
                    !p.HasVisibleWindow &&
                    !ruleByExe.ContainsKey(norm) &&
                    !installedKnownExes.Contains(norm))
                {
                    continue;
                }

                bool hasWindow = p.HasVisibleWindow || graph.VisibleWindowOwnerExes.Contains(norm);
                bool hasLiveNet = connIndex.ConnCountByExe.ContainsKey(norm);
                bool isUserRegistered = ruleByExe.ContainsKey(norm) || customKnownExes.Contains(norm) || installedKnownExes.Contains(norm);
                if (!hasWindow && !isUserRegistered && !hasLiveNet && IsUnregisteredBackgroundDaemon(p, norm))
                    continue;

                candidates.Add(norm);
            }

            // 按逻辑安装根建立单品索引：当快捷方式指向启动器 Launcher.exe、而实际弹窗主进程是同安装根下的另一个 exe 时，
            // 只要该安装根下仅唯一对应一款已注册软件，即可自动关联其中文展示名与搜索别名（不干扰 Office/JetBrains 等多产品套件）。
            var uniqueDescByInstallRoot = BuildUniqueDescriptorByInstallRoot(installedDescriptors);

            var items = new List<AppViewItem>();
            foreach (var exe in candidates)
            {
                if (IsProxyClientExe(exe)) continue;

                InstalledAppDescriptor desc = null;
                if (installedDescriptors != null) installedDescriptors.TryGetValue(exe, out desc);

                // 仅当同一 exe 名位于多个「不同独立安装根」时才拆分为多行；同安装根的版本号子目录（如 D:\Quark\7.2.2.1003\quark.exe）合并为单一逻辑软件！
                HashSet<string> multiPaths;
                if (distinctPathsByExe.TryGetValue(exe, out multiPaths) && CountDistinctInstallRoots(multiPaths) > 1)
                {
                    // 每个独立安装根选一条代表路径（优先当前正在运行的路径）
                    var repPaths = SelectRepresentativePathPerInstallRoot(multiPaths, procCountByPath);
                    foreach (var fp in repPaths.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                    {
                        string exactRx = ProcessTreeRouter.ExactFileRegexFor(fp);
                        AppRouteRule pr;
                        ruleByPathRegex.TryGetValue(exactRx, out pr);
                        if (pr == null) ruleByExe.TryGetValue(exe, out pr);

                        int pc; procCountByPath.TryGetValue(fp, out pc);
                        RouteChannel ch = pr != null ? pr.Channel : RouteChannel.Direct;
                        string chStaticId = pr != null ? pr.StaticChannelId : StaticChannelProfile.DefaultChannelId;
                        string expectedStaticProxy = ch == RouteChannel.StaticChannel ? ResolveExpectedStaticProxyName(staticVault, chStaticId) : "";
                        var obs = ConnectionClassifier.EvaluateForApp(connIndex, ch, exe, fp, exactRx, null, expectedStaticProxy, splitMode, routingActive);

                        string parentDirName = "";
                        try { parentDirName = Path.GetFileName(Path.GetDirectoryName(fp) ?? "") ?? ""; }
                        catch (ArgumentException) { parentDirName = ""; }

                        InstalledAppDescriptor effectiveDesc = desc ?? FindDescriptorByInstallRoot(uniqueDescByInstallRoot, fp);
                        string baseName = ResolveFriendlyDisplayName(exe, fp, effectiveDesc, peNameResolver);
                        var aliases = BuildSearchAliases(exe, fp, baseName, effectiveDesc, null, null, peNameResolver);

                        items.Add(new AppViewItem
                        {
                            Exe = exe,
                            DisplayName = baseName + (string.IsNullOrEmpty(parentDirName) ? "" : (" [" + parentDirName + "]")),
                            FullPath = fp,
                            RulePathRegex = exactRx,
                            Running = pc > 0,
                            HasVisibleWindow = pc > 0 && graph.VisibleWindowOwnerExes.Contains(exe),
                            ProcessCount = pc,
                            ActiveConnections = obs.ActiveConnections,
                            IsMismatched = obs.IsMismatched,
                            HasLegacyRouteConnection = obs.HasLegacyRouteConnection,
                            HasUnknownAgeConflict = obs.HasUnknownAgeConflict,
                            HasNewMismatch = obs.HasNewMismatch,
                            HasNewMatchedConnection = obs.HasNewMatchedConnection,
                            ObservedLegacyCount = obs.ObservedLegacyCount,
                            ObservedUnknownConflictCount = obs.ObservedUnknownConflictCount,
                            ObservedNewMismatchCount = obs.ObservedNewMismatchCount,
                            ObservedNewMatchedCount = obs.ObservedNewMatchedCount,
                            ObservationVerdict = obs.Verdict,
                            HasObservedConnection = obs.HasObservedConnection,
                            ObservedRouteText = obs.ObservedRouteText,
                            Channel = ch,
                            StaticChannelId = chStaticId,
                            SearchAliases = aliases
                        });
                    }
                    continue;
                }

                bool hasExplicitRule = ruleByExe.TryGetValue(exe, out var rule) && rule.Channel != RouteChannel.Direct;
                if (!hasExplicitRule && hiddenApps != null && hiddenApps.Contains(exe)) continue;

                string fullPath = "";
                if (!pathByExe.TryGetValue(exe, out fullPath) && knownAppPaths != null)
                    knownAppPaths.TryGetValue(exe, out fullPath);

                int pCount;
                procCountByExe.TryGetValue(exe, out pCount);
                HashSet<string> kids;
                var childList = childExesByMainExe.TryGetValue(exe, out kids)
                    ? kids.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList()
                    : new List<string>();

                RouteChannel singleCh = rule != null ? rule.Channel : RouteChannel.Direct;
                string singleStaticId = rule != null ? rule.StaticChannelId : StaticChannelProfile.DefaultChannelId;
                string singleStaticProxy = singleCh == RouteChannel.StaticChannel ? ResolveExpectedStaticProxyName(staticVault, singleStaticId) : "";
                var obsSingle = ConnectionClassifier.EvaluateForApp(connIndex, singleCh, exe, fullPath, "", childList, singleStaticProxy, splitMode, routingActive);
                bool hasWinSingle = graph.VisibleWindowOwnerExes.Contains(exe);
                List<string> winTitles;
                graph.WindowTitlesByOwnerExe.TryGetValue(exe, out winTitles);

                InstalledAppDescriptor resolvedDesc = desc ?? FindDescriptorByInstallRoot(uniqueDescByInstallRoot, fullPath);
                string displayName = ResolveFriendlyDisplayName(exe, fullPath, resolvedDesc, peNameResolver);
                var aliasesSingle = BuildSearchAliases(exe, fullPath, displayName, resolvedDesc, winTitles, childList, peNameResolver);

                items.Add(new AppViewItem
                {
                    Exe = exe,
                    DisplayName = displayName,
                    FullPath = fullPath ?? "",
                    Running = pCount > 0,
                    HasVisibleWindow = hasWinSingle,
                    ProcessCount = pCount,
                    ActiveConnections = obsSingle.ActiveConnections,
                    IsMismatched = obsSingle.IsMismatched,
                    HasLegacyRouteConnection = obsSingle.HasLegacyRouteConnection,
                    HasUnknownAgeConflict = obsSingle.HasUnknownAgeConflict,
                    HasNewMismatch = obsSingle.HasNewMismatch,
                    HasNewMatchedConnection = obsSingle.HasNewMatchedConnection,
                    ObservedLegacyCount = obsSingle.ObservedLegacyCount,
                    ObservedUnknownConflictCount = obsSingle.ObservedUnknownConflictCount,
                    ObservedNewMismatchCount = obsSingle.ObservedNewMismatchCount,
                    ObservedNewMatchedCount = obsSingle.ObservedNewMatchedCount,
                    ObservationVerdict = obsSingle.Verdict,
                    HasObservedConnection = obsSingle.HasObservedConnection,
                    ObservedRouteText = obsSingle.ObservedRouteText,
                    Channel = singleCh,
                    StaticChannelId = singleStaticId,
                    ChildExes = childList,
                    SearchAliases = aliasesSingle
                });
            }

            // 人性化排序：已勾选置顶 → 当前正在运行且有可见桌面窗口 → 其他正在运行 → 已安装未打开 → 名称序
            return items
                .OrderByDescending(x => x.Channel != RouteChannel.Direct)
                .ThenByDescending(x => x.Running && x.HasVisibleWindow)
                .ThenByDescending(x => x.Running)
                .ThenBy(x => x.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        static string ResolveExpectedStaticProxyName(StaticChannelVault vault, string channelId)
        {
            string key = string.IsNullOrWhiteSpace(channelId) ? StaticChannelProfile.DefaultChannelId : channelId.Trim();
            var ch = vault?.FindById(key);
            if (ch != null) return ch.ClashProxyName;
            return key.Equals(StaticChannelProfile.DefaultChannelId, StringComparison.OrdinalIgnoreCase)
                ? StaticChannelProfile.DefaultProxyName
                : ("PP-STATIC-OUT-" + key.ToUpperInvariant());
        }

        static int CountDistinctInstallRoots(HashSet<string> paths)
        {
            if (paths == null || paths.Count <= 1) return paths?.Count ?? 0;
            var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var fp in paths)
            {
                string root = ProcessTreeRouter.ResolveLogicalInstallRoot(fp);
                roots.Add(string.IsNullOrEmpty(root) ? fp : root);
            }
            return roots.Count;
        }

        static List<string> SelectRepresentativePathPerInstallRoot(HashSet<string> paths, Dictionary<string, int> procCountByPath)
        {
            var byRoot = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var fp in paths)
            {
                string root = ProcessTreeRouter.ResolveLogicalInstallRoot(fp);
                string key = string.IsNullOrEmpty(root) ? fp : root;
                List<string> list;
                if (!byRoot.TryGetValue(key, out list)) { list = new List<string>(); byRoot[key] = list; }
                list.Add(fp);
            }
            var reps = new List<string>();
            foreach (var kv in byRoot)
            {
                // 同一安装根下优先选择当前正在运行的路径，其次选择路径最短的主入口
                string pick = kv.Value
                    .OrderByDescending(p => procCountByPath != null && procCountByPath.TryGetValue(p, out var c) ? c : 0)
                    .ThenBy(p => p.Length)
                    .First();
                reps.Add(pick);
            }
            return reps;
        }

        static Dictionary<string, InstalledAppDescriptor> BuildUniqueDescriptorByInstallRoot(
            IDictionary<string, InstalledAppDescriptor> installedDescriptors)
        {
            var result = new Dictionary<string, InstalledAppDescriptor>(StringComparer.OrdinalIgnoreCase);
            if (installedDescriptors == null || installedDescriptors.Count == 0) return result;
            var ambiguousRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in installedDescriptors)
            {
                var d = kv.Value;
                if (d == null || string.IsNullOrWhiteSpace(d.FullPath)) continue;
                string root = ProcessTreeRouter.ResolveLogicalInstallRoot(d.FullPath);
                if (string.IsNullOrEmpty(root) || ProcessTreeRouter.IsSharedInstallContainer(root)) continue;
                if (ambiguousRoots.Contains(root)) continue;
                InstalledAppDescriptor existing;
                if (result.TryGetValue(root, out existing))
                {
                    // 同一安装根下存在多个不同主程序（如 Office 套件），不跨进程强行套用名字
                    if (!string.Equals(existing.Exe, d.Exe, StringComparison.OrdinalIgnoreCase))
                    {
                        result.Remove(root);
                        ambiguousRoots.Add(root);
                    }
                }
                else
                {
                    result[root] = d;
                }
            }
            return result;
        }

        static InstalledAppDescriptor FindDescriptorByInstallRoot(
            Dictionary<string, InstalledAppDescriptor> uniqueByRoot,
            string fullPath)
        {
            if (uniqueByRoot == null || uniqueByRoot.Count == 0 || string.IsNullOrWhiteSpace(fullPath))
                return null;
            string root = ProcessTreeRouter.ResolveLogicalInstallRoot(fullPath);
            if (string.IsNullOrEmpty(root)) return null;
            InstalledAppDescriptor desc;
            return uniqueByRoot.TryGetValue(root, out desc) ? desc : null;
        }

        /// <summary>
        /// 基于 OS 通用结构信号识别“无可见窗口、未注册安装、无活跃连接”的后台守护/OEM/系统服务进程，
        /// 避免无关后台服务淹没用户真实桌面软件；不写死任何厂商或品牌 ID，适用于任意品牌 Windows 电脑。
        /// </summary>
        static bool IsUnregisteredBackgroundDaemon(ProcessSnapshot proc, string normExe)
        {
            if (proc != null && proc.SessionId == 0) return true;
            string p = (proc?.FullPath ?? "").Trim().Replace('/', '\\');
            if (p.IndexOf("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (p.IndexOf("\\ProgramData\\", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (p.IndexOf("\\Common Files\\", StringComparison.OrdinalIgnoreCase) >= 0) return true;

            string stem = Path.GetFileNameWithoutExtension(normExe) ?? "";
            string[] daemonSuffixes =
            {
                "service", "serv", "svr", "background", "helper", "monitor", "extension",
                "notification", "container", "daemon", "broker", "updater", "launcher", "host"
            };
            foreach (var suf in daemonSuffixes)
            {
                if (stem.Length >= suf.Length + 2 && stem.EndsWith(suf, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        static string ResolveFriendlyDisplayName(
            string normExe,
            string fullPath,
            InstalledAppDescriptor desc,
            Func<string, string> peNameResolver)
        {
            string known;
            if (FriendlyNames.TryGetValue(normExe, out known)) return known;
            if (desc != null && !string.IsNullOrWhiteSpace(desc.DisplayName))
                return desc.DisplayName.Trim();
            if (peNameResolver != null && !string.IsNullOrWhiteSpace(fullPath))
            {
                string pe = peNameResolver(fullPath);
                if (!string.IsNullOrWhiteSpace(pe)) return pe.Trim();
            }
            return DisplayNameFor(normExe);
        }

        static List<string> BuildSearchAliases(
            string normExe,
            string fullPath,
            string displayName,
            InstalledAppDescriptor desc,
            List<string> windowTitles,
            List<string> childExes,
            Func<string, string> peNameResolver)
        {
            var aliases = new List<string>();
            Action<string> add = s =>
            {
                string t = (s ?? "").Trim();
                if (t.Length == 0 || t.Equals(displayName, StringComparison.OrdinalIgnoreCase)) return;
                if (!aliases.Contains(t, StringComparer.OrdinalIgnoreCase)) aliases.Add(t);
            };

            if (desc != null)
            {
                add(desc.DisplayName);
                foreach (var a in desc.Aliases ?? new List<string>()) add(a);
            }
            if (peNameResolver != null && !string.IsNullOrWhiteSpace(fullPath))
                add(peNameResolver(fullPath));
            if (windowTitles != null)
                foreach (var wt in windowTitles) add(wt);
            if (!string.IsNullOrWhiteSpace(fullPath))
            {
                string root = ProcessTreeRouter.ResolveLogicalInstallRoot(fullPath);
                if (!string.IsNullOrEmpty(root)) add(Path.GetFileName(root));
            }
            if (childExes != null)
                foreach (var k in childExes) add(k);
            return aliases;
        }

        static bool TryDecodeExactFileRegex(string regex, out string fullPath)
        {
            fullPath = "";
            if (string.IsNullOrWhiteSpace(regex)) return false;
            string s = regex.Trim();
            if (!s.StartsWith("(?i)^", StringComparison.Ordinal) || !s.EndsWith("$", StringComparison.Ordinal)) return false;
            string inner = s.Substring(5, s.Length - 6);
            try
            {
                string unescaped = System.Text.RegularExpressions.Regex.Unescape(inner);
                if (unescaped.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && (unescaped.Contains("\\") || unescaped.Contains("/")))
                {
                    fullPath = unescaped;
                    return true;
                }
            }
            catch (ArgumentException) { return false; }
            return false;
        }
    }
}
