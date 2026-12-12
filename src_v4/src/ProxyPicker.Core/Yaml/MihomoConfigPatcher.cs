using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;

namespace ProxyPicker.Core.Yaml
{
    /// <summary>
    /// v4.0 纯内存零侵入 YAML 补丁器（基于结构化 YamlAst + 策略图拓扑分析 + 单源 RuleIr）：
    /// 1) 所有配置读取（proxies / proxy-groups / rules，含 Anchor/Alias/Merge Key/跨行 Flow）100% 走 YamlAst，彻底告别脆弱正则；
    /// 2) 绝不改写 Clash 硬盘上的任何订阅或 Script.js；按原文件区块实际缩进保真增量合成，保留用户非托管注释与自定义对象；
    /// 3) 写回后使用 YamlAst 自动做结构校验，退出/暂停时调用 BuildCleanRestorePayload 100% 干净还原原始配置。
    /// </summary>
    public static class MihomoConfigPatcher
    {
        public const string RulesBeginMarker = "# PP-V4-RULES-BEGIN";
        public const string RulesEndMarker = "# PP-V4-RULES-END";
        public const string StaticBeginMarker = "# PP-V4-STATIC-BEGIN";
        public const string StaticEndMarker = "# PP-V4-STATIC-END";
        /// <summary>纯内存规则哨兵（RFC 2606 保留域名，永不匹配任何真实流量）：用于 1 秒级侦测 Clash 重载是否冲掉了内存规则。</summary>
        public const string MemorySentinelDomain = "pp-v4-live.proxypicker.invalid";

        /// <summary>本机防自环与局域网/回环直连保护规则（与 RuleIr / KernelHealthAuditor 共享唯一常量源）。</summary>
        public static readonly string[] LoopbackAndLanProtectionRules = RuleIr.LoopbackAndLanProtectionRules;

        sealed class ParsedProxySpec
        {
            public string Name { get; set; } = "";
            public string Server { get; set; } = "";
            public int Port { get; set; } = -1;
            public bool IsBogusEndpoint => IsBogusProxyServerOrPort(Server, Port);
        }

        sealed class ParsedGroupSpec
        {
            public string Name { get; set; } = "";
            public string Type { get; set; } = "";
            public List<string> Members { get; } = new List<string>();
        }

        public static bool IsManagedName(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) return false;
            string u = name.Trim().ToUpperInvariant();
            return u.StartsWith("PP-STATIC-", StringComparison.Ordinal) || u == "PP-FIXED";
        }

        /// <summary>识别任意语言订阅的结构型占位假节点地址（如 127.0.0.1 / 0.0.0.0 / 1.1.1.1 / baidu.com / 无效端口），不依赖中英文名称猜词。</summary>
        public static bool IsBogusProxyServerOrPort(string server, int port)
        {
            if (port == 0 || port > 65535) return true;
            if (string.IsNullOrWhiteSpace(server)) return false;
            string s = server.Trim().Trim('"', '\'').ToLowerInvariant();
            if (s == "localhost" || s == "::1" || s == "0.0.0.0" || s.StartsWith("127.", StringComparison.Ordinal) ||
                s == "1.1.1.1" || s == "1.0.0.1" || s == "8.8.8.8" || s == "8.8.4.4" || s == "114.114.114.114" ||
                s == "baidu.com" || s == "www.baidu.com" || s == "qq.com" || s == "example.com" ||
                s.EndsWith(".invalid", StringComparison.Ordinal) || s.EndsWith(".local", StringComparison.Ordinal))
                return true;
            return false;
        }

        static readonly string[] InfoProxyNameMarkers =
        {
            "剩余流量", "距离下次", "套餐到期", "过期时间", "到期时间", "重置剩余", "流量重置",
            "更新订阅", "节点超时", "官网", "最新地址", "备用网址", "网址", "客服", "工单", "电报群",
            "联系我们", "失联", "通知", "公告", "Traffic", "Expire", "Reset", "Website", "Telegram",
            "Notice", "Renew", "Plan", "Support", "Channel", "Status"
        };

        /// <summary>识别机场订阅中用于展示套餐/流量/官网的信息占位假节点，绝不选作固定 IP 前置跳板。</summary>
        public static bool IsInfoOrMetadataProxyName(string proxyName)
        {
            if (string.IsNullOrWhiteSpace(proxyName)) return true;
            string n = proxyName.Trim();
            foreach (var mk in InfoProxyNameMarkers)
            {
                if (n.IndexOf(mk, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }

        public static string ExtractPrimaryPolicyGroup(string rawYaml)
        {
            var doc = YamlAst.Parse(rawYaml);
            return ExtractPrimaryPolicyGroup(doc);
        }

        static string ExtractPrimaryPolicyGroup(YamlDocument doc)
        {
            var groupSpecs = ExtractGroupSpecsFromAst(doc);
            var groupByName = new Dictionary<string, ParsedGroupSpec>(StringComparer.OrdinalIgnoreCase);
            foreach (var g in groupSpecs)
                if (!string.IsNullOrWhiteSpace(g.Name) && !groupByName.ContainsKey(g.Name))
                    groupByName[g.Name] = g;

            // 1. 从 AST 的 rules 末尾定位有效 MATCH 策略目标，并在策略组有向图上做防环拓扑穿透（支持多层嵌套，零关键词依赖）
            var rulesSeq = doc.Root.GetSequence("rules");
            if (rulesSeq != null)
            {
                for (int i = rulesSeq.Items.Count - 1; i >= 0; i--)
                {
                    var sc = rulesSeq.Items[i] as YamlScalarNode;
                    if (sc == null || sc.IsNull) continue;
                    string item = (sc.Value ?? "").Trim();
                    if (item.StartsWith("MATCH,", StringComparison.OrdinalIgnoreCase))
                    {
                        string pol = item.Substring(6).Split(',')[0].Trim();
                        if (!string.IsNullOrEmpty(pol) && !IsBuiltinTerminal(pol) && !IsManagedName(pol))
                            return UnwrapCatchAllTopology(pol, groupByName);
                    }
                }
            }

            // 2. 无有效 MATCH 指向策略组时，选择成员最多的非 GLOBAL/非托管 select 组，退化为首个非托管组
            var bestSelect = groupSpecs
                .Where(g => !g.Name.Equals("GLOBAL", StringComparison.OrdinalIgnoreCase) && !IsManagedName(g.Name) &&
                            g.Type.Equals("select", StringComparison.OrdinalIgnoreCase))
                .FirstOrDefault();
            if (bestSelect != null) return bestSelect.Name;

            var anyGroup = groupSpecs.FirstOrDefault(g => !g.Name.Equals("GLOBAL", StringComparison.OrdinalIgnoreCase) && !IsManagedName(g.Name));
            return anyGroup != null ? anyGroup.Name : "Proxy";
        }

        /// <summary>在策略组有向图上执行防环拓扑穿透：若当前兜底组只包含终端(DIRECT/REJECT)与指向更大 select 组的转发项，自动穿透至真正的主选节点组。</summary>
        static string UnwrapCatchAllTopology(string startCandidate, Dictionary<string, ParsedGroupSpec> groupByName)
        {
            string current = startCandidate;
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int depth = 0; depth < 6; depth++)
            {
                if (!visited.Add(current)) break;
                ParsedGroupSpec spec;
                if (!groupByName.TryGetValue(current, out spec) || spec.Members.Count == 0 || spec.Members.Count > 4)
                    break;

                bool hasDirect = spec.Members.Any(m => m.Equals("DIRECT", StringComparison.OrdinalIgnoreCase));
                if (!hasDirect) break;

                var nonTerminal = spec.Members.Where(m => !IsBuiltinTerminal(m) && !IsManagedName(m)).ToList();
                if (nonTerminal.Count == 0 || !nonTerminal.All(m => groupByName.ContainsKey(m)))
                    break;

                string nextHop = null;
                foreach (var sub in nonTerminal)
                {
                    ParsedGroupSpec subSpec;
                    if (groupByName.TryGetValue(sub, out subSpec) &&
                        subSpec.Type.Equals("select", StringComparison.OrdinalIgnoreCase) &&
                        subSpec.Members.Count > spec.Members.Count)
                    {
                        nextHop = subSpec.Name;
                        break;
                    }
                }
                if (string.IsNullOrEmpty(nextHop)) break;
                current = nextHop;
            }
            return current;
        }

        public static List<string> ExtractPhysicalProxyNames(string rawYaml)
        {
            var doc = YamlAst.Parse(rawYaml);
            return ExtractPhysicalProxySpecsFromAst(doc)
                .Where(p => !string.IsNullOrEmpty(p.Name) && !IsManagedName(p.Name))
                .Select(p => p.Name)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        /// <summary>提取当前订阅中过滤掉结构假地址（如 127.0.0.1/无效端口）与信息公告占位节点后的真正可用物理节点列表。</summary>
        public static List<string> ExtractUsablePhysicalProxyNames(string rawYaml)
        {
            var doc = YamlAst.Parse(rawYaml);
            return ExtractPhysicalProxySpecsFromAst(doc)
                .Where(p => !string.IsNullOrEmpty(p.Name) && !IsManagedName(p.Name) && !p.IsBogusEndpoint && !IsInfoOrMetadataProxyName(p.Name))
                .Select(p => p.Name)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        /// <summary>返回当前订阅中被识别为伪地址或信息占位假节点的名称集合（用于界面选线与测速静默避开）。</summary>
        public static HashSet<string> ExtractInfoOrBogusProxyNameSet(string rawYaml)
        {
            var doc = YamlAst.Parse(rawYaml);
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in ExtractPhysicalProxySpecsFromAst(doc))
            {
                if (!string.IsNullOrEmpty(p.Name) && (p.IsBogusEndpoint || IsInfoOrMetadataProxyName(p.Name)))
                    set.Add(p.Name);
            }
            return set;
        }

        /// <summary>构造纯内存完整分流与固定 IP 注入 YAML（含防自环、局域网直连、自定义主策略组与固定 IP 失效默认 REJECT 阻断）。</summary>
        public static string BuildRuntimePayload(
            string baseYaml,
            IList<AppRouteRule> expandedRules,
            SplitMode mode,
            StaticChannelVault vault,
            string liveModeOverride = null,
            bool enableUdpGuard = true,
            string preferredPrimaryGroup = null,
            bool staticFailClosedBlock = true,
            List<string> outBlockedStaticApps = null,
            ISet<string> unavailableStaticChannelIds = null,
            string activePrimaryOutboundNode = null)
        {
            return BuildRuntimePayload(
                baseYaml, expandedRules, mode, vault, liveModeOverride, enableUdpGuard,
                preferredPrimaryGroup, staticFailClosedBlock, outBlockedStaticApps,
                unavailableStaticChannelIds, activePrimaryOutboundNode, extraProtectedCarrierExes: null);
        }

        public static string BuildRuntimePayload(
            string baseYaml,
            IList<AppRouteRule> expandedRules,
            SplitMode mode,
            StaticChannelVault vault,
            string liveModeOverride,
            bool enableUdpGuard,
            string preferredPrimaryGroup,
            bool staticFailClosedBlock,
            List<string> outBlockedStaticApps,
            ISet<string> unavailableStaticChannelIds,
            string activePrimaryOutboundNode,
            IEnumerable<string> extraProtectedCarrierExes)
        {
            // T59 G08：仅剥离带完整成对托管标记的旧区块，严禁擅自删改用户非托管区的同名自定义节点
            bool unclosedIgnore;
            string cleanBase = BuildCleanRestorePayload(baseYaml, liveModeOverride, out unclosedIgnore, stripUnmarkedLegacy: false);
            var doc = YamlAst.Parse(cleanBase);
            var lines = SplitLines(cleanBase);

            var allGroupSpecs = ExtractGroupSpecsFromAst(doc);
            var allGroups = allGroupSpecs.Select(g => g.Name).ToList();
            string primaryGroup = (!string.IsNullOrWhiteSpace(preferredPrimaryGroup) &&
                                   allGroups.Any(g => string.Equals(g, preferredPrimaryGroup.Trim(), StringComparison.OrdinalIgnoreCase)) &&
                                   !IsManagedName(preferredPrimaryGroup))
                ? preferredPrimaryGroup.Trim()
                : ExtractPrimaryPolicyGroup(doc);

            var allProxySpecs = ExtractPhysicalProxySpecsFromAst(doc);
            var validProxies = allProxySpecs
                .Where(p => !string.IsNullOrEmpty(p.Name) && !IsManagedName(p.Name) && !p.IsBogusEndpoint && !IsInfoOrMetadataProxyName(p.Name))
                .Select(p => p.Name)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            var validProxySet = new HashSet<string>(validProxies, StringComparer.OrdinalIgnoreCase);
            var allValidProxiesIncludingInfo = new HashSet<string>(
                allProxySpecs.Where(p => !string.IsNullOrEmpty(p.Name) && !IsManagedName(p.Name)).Select(p => p.Name),
                StringComparer.OrdinalIgnoreCase);

            // 1. 强制 find-process-mode: always 保证按进程规则生效
            EnsureTopLevelScalar(lines, "find-process-mode", "always");

            // 2. 注入启用的固定 IP 通道（严格校验跳板节点存在于当前订阅，杜绝跨订阅 400 报错）
            var activeChannels = vault != null ? vault.GetActiveChannels() : new List<StaticChannelProfile>();
            var injectedProxyLines = new List<string>();
            var injectedGroupLines = new List<string>();
            var validStaticProxyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var existingNonManagedNames = new HashSet<string>(allProxySpecs.Select(p => p.Name), StringComparer.OrdinalIgnoreCase);
            foreach (var g in allGroups) existingNonManagedNames.Add(g);

            foreach (var ch in activeChannels)
            {
                // T59 G08：若原订阅（非托管区）已存在用户同名代理或同名策略组，避让不覆盖用户定义
                if (existingNonManagedNames.Contains(ch.ClashProxyName) || existingNonManagedNames.Contains(ch.ClashHopGroupName))
                    continue;
                string dialer = "";
                if (ch.HopMode == StaticHopMode.Auto)
                {
                    var members = new List<string>();
                    var mSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    Action<string> addMember = n =>
                    {
                        if (!string.IsNullOrWhiteSpace(n) && validProxySet.Contains(n) && !IsInfoOrMetadataProxyName(n) && mSeen.Add(n))
                            members.Add(n);
                    };
                    addMember(ch.AutoBestHopNode);
                    addMember(activePrimaryOutboundNode);
                    foreach (var p in ch.AutoBestHopPool ?? new List<string>()) addMember(p);
                    foreach (var p in validProxies)
                    {
                        if (members.Count >= 60) break;
                        addMember(p);
                    }
                    if (!string.IsNullOrWhiteSpace(primaryGroup) && mSeen.Add(primaryGroup))
                        members.Add(primaryGroup);

                    dialer = ch.ClashHopGroupName;
                    injectedGroupLines.Add("  - name: " + QuoteYaml(ch.ClashHopGroupName));
                    injectedGroupLines.Add("    type: select");
                    injectedGroupLines.Add("    proxies:");
                    foreach (var m in members)
                        injectedGroupLines.Add("      - " + QuoteYaml(m));
                }
                else if (ch.HopMode == StaticHopMode.Follow)
                {
                    dialer = primaryGroup;
                }
                else if (ch.HopMode == StaticHopMode.Pin)
                {
                    dialer = (!string.IsNullOrWhiteSpace(ch.PinnedHopNode) && allValidProxiesIncludingInfo.Contains(ch.PinnedHopNode))
                        ? ch.PinnedHopNode
                        : primaryGroup;
                }

                string proto = string.Equals(ch.Protocol, "http", StringComparison.OrdinalIgnoreCase) ? "http" : "socks5";
                var entry = new StringBuilder();
                entry.Append("  - { name: ").Append(QuoteYaml(ch.ClashProxyName))
                     .Append(", type: ").Append(proto)
                     .Append(", server: ").Append(QuoteYaml(ch.Host))
                     .Append(", port: ").Append(ch.Port);
                if (!string.IsNullOrEmpty(ch.Username))
                    entry.Append(", username: ").Append(QuoteYaml(ch.Username));
                if (!string.IsNullOrEmpty(ch.Password))
                    entry.Append(", password: ").Append(QuoteYaml(ch.Password));
                if (proto == "socks5")
                    entry.Append(", udp: ").Append(ch.AllowUdp ? "true" : "false");
                if (!string.IsNullOrEmpty(dialer))
                    entry.Append(", dialer-proxy: ").Append(QuoteYaml(dialer));
                entry.Append(" }");

                injectedProxyLines.Add(entry.ToString());
                validStaticProxyNames.Add(ch.ClashProxyName);
            }

            if (injectedProxyLines.Count > 0)
            {
                var block = new List<string> { "  " + StaticBeginMarker };
                block.AddRange(injectedProxyLines);
                block.Add("  " + StaticEndMarker);
                InsertIntoSection(lines, "proxies:", block);
            }

            if (injectedGroupLines.Count > 0)
            {
                var block = new List<string> { "  " + StaticBeginMarker };
                block.AddRange(injectedGroupLines);
                block.Add("  " + StaticEndMarker);
                InsertIntoSection(lines, "proxy-groups:", block);
            }

            // 3. 合成精确规则段（消费单源 RuleIr 受保护载体过滤与防自环/LAN 白名单）
            var ruleLines = new List<string>();
            var udpGuards = new List<string>();
            var seenRuleExpr = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var dynamicCarriers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (extraProtectedCarrierExes != null)
            {
                foreach (var c in extraProtectedCarrierExes)
                {
                    string n = ProcessTreeRouter.NormalizeExe(c);
                    if (!string.IsNullOrEmpty(n)) dynamicCarriers.Add(n);
                }
            }

            foreach (var r in expandedRules ?? new List<AppRouteRule>())
            {
                if (r == null) continue;
                if (RuleIr.IsProtectedCarrierRule(r, dynamicCarriers)) continue;

                bool blockedStatic;
                string policy = ResolvePolicy(r, primaryGroup, vault, validStaticProxyNames, staticFailClosedBlock, unavailableStaticChannelIds, out blockedStatic);
                if (string.IsNullOrEmpty(policy)) continue;
                if (blockedStatic && outBlockedStaticApps != null && !r.IsPathRule && !string.IsNullOrWhiteSpace(r.Exe))
                {
                    string nExe = ProcessTreeRouter.NormalizeExe(r.Exe);
                    if (!outBlockedStaticApps.Contains(nExe, StringComparer.OrdinalIgnoreCase))
                        outBlockedStaticApps.Add(nExe);
                }

                string kind = r.IsPathRule ? "PROCESS-PATH-REGEX" : "PROCESS-NAME";
                string target = r.IsPathRule ? r.PathRegex.Trim() : ProcessTreeRouter.NormalizeExe(r.Exe);
                if (string.IsNullOrEmpty(target)) continue;

                string expr = kind + "," + target + "," + policy;
                if (seenRuleExpr.Add(expr))
                    ruleLines.Add("  - " + QuoteYaml(expr));

                if (enableUdpGuard && r.Channel == RouteChannel.StaticChannel && !blockedStatic)
                {
                    var ch = vault?.FindById(r.StaticChannelId);
                    if (ch != null && ch.IsUsable && !ch.AllowUdp && validStaticProxyNames.Contains(ch.ClashProxyName))
                    {
                        string uExpr = "AND,((NETWORK,UDP),(" + kind + "," + target + ")),REJECT";
                        if (seenRuleExpr.Add(uExpr))
                            udpGuards.Add("  - " + QuoteYaml(uExpr));
                    }
                }
            }

            var finalRuleBlock = new List<string>
            {
                "  " + RulesBeginMarker,
                "  - " + QuoteYaml("DOMAIN," + MemorySentinelDomain + ",DIRECT")
            };
            var seenProt = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var prot in RuleIr.LoopbackAndLanProtectionRules)
            {
                if (seenProt.Add(prot))
                    finalRuleBlock.Add("  - " + QuoteYaml(prot));
            }
            foreach (var dc in dynamicCarriers)
            {
                string dExpr = "PROCESS-NAME," + dc + ",DIRECT";
                if (seenProt.Add(dExpr))
                    finalRuleBlock.Add("  - " + QuoteYaml(dExpr));
            }
            finalRuleBlock.AddRange(udpGuards);
            finalRuleBlock.AddRange(ruleLines);
            if (mode == SplitMode.Whitelist)
                finalRuleBlock.Add("  - MATCH,DIRECT");
            finalRuleBlock.Add("  " + RulesEndMarker);

            InsertIntoSection(lines, "rules:", finalRuleBlock);
            return string.Join("\n", lines) + "\n";
        }

        /// <summary>100% 干净剥离所有带完整成对标记的 ProxyPicker 注入块；若发现未闭合标记则保留用户原文并上报告警，绝不误删用户对象。</summary>
        public static string BuildCleanRestorePayload(string rawYaml, string liveModeOverride = null)
        {
            bool unclosed;
            return BuildCleanRestorePayload(rawYaml, liveModeOverride, out unclosed, stripUnmarkedLegacy: true);
        }

        public static string BuildCleanRestorePayload(string rawYaml, string liveModeOverride, out bool hadUnclosedMarker, bool stripUnmarkedLegacy = false)
        {
            hadUnclosedMarker = false;
            var lines = SplitLines(rawYaml);
            var cleaned = new List<string>(lines.Count);

            int i = 0;
            while (i < lines.Count)
            {
                string t = lines[i].Trim();
                string expectedEnd = null;
                if (t == RulesBeginMarker) expectedEnd = RulesEndMarker;
                else if (t == StaticBeginMarker) expectedEnd = StaticEndMarker;
                else if (t == "# PP-BEGIN") expectedEnd = "# PP-END";
                else if (t == "# PP-STATIC-BEGIN") expectedEnd = "# PP-STATIC-END";

                if (expectedEnd != null)
                {
                    int endIdx = -1;
                    for (int j = i + 1; j < lines.Count; j++)
                    {
                        if (lines[j].Trim() == expectedEnd) { endIdx = j; break; }
                    }
                    if (endIdx >= 0)
                    {
                        i = endIdx + 1;
                        continue;
                    }
                    hadUnclosedMarker = true;
                    cleaned.Add(lines[i]);
                    i++;
                    continue;
                }
                cleaned.Add(lines[i]);
                i++;
            }

            if (stripUnmarkedLegacy && !hadUnclosedMarker)
                cleaned = StripUnmarkedManagedEntries(cleaned);

            if (!string.IsNullOrWhiteSpace(liveModeOverride))
                EnsureTopLevelScalar(cleaned, "mode", liveModeOverride.Trim().ToLowerInvariant());

            return string.Join("\n", cleaned) + "\n";
        }

        static List<string> StripUnmarkedManagedEntries(List<string> lines)
        {
            var outLines = new List<string>(lines.Count);
            string currentSection = "";
            bool skippingItemBlock = false;
            int itemIndent = -1;

            for (int i = 0; i < lines.Count; i++)
            {
                string line = lines[i];
                string t = line.Trim();
                int indent = CountLeadingSpaces(line);

                if (indent == 0 && t.Length > 0 && !t.StartsWith("#", StringComparison.Ordinal) && !t.StartsWith("-", StringComparison.Ordinal))
                {
                    skippingItemBlock = false;
                    itemIndent = -1;
                    int colon = t.IndexOf(':');
                    currentSection = colon > 0 ? t.Substring(0, colon + 1).ToLowerInvariant() : "";
                    outLines.Add(line);
                    continue;
                }

                if (skippingItemBlock)
                {
                    if (t.Length == 0 || t.StartsWith("#", StringComparison.Ordinal)) continue;
                    if (indent > itemIndent || (indent == itemIndent && !t.StartsWith("-", StringComparison.Ordinal)))
                        continue;
                    skippingItemBlock = false;
                    itemIndent = -1;
                }

                if ((currentSection == "proxies:" || currentSection == "proxy-groups:") && t.StartsWith("-", StringComparison.Ordinal))
                {
                    // 用 YamlAst 单项解析准确提取 name，替代脆弱正则
                    var probeDoc = YamlAst.Parse("items:\n" + line);
                    var seq = probeDoc.Root.GetSequence("items");
                    var map = seq != null && seq.Items.Count > 0 ? (seq.Items[0] as YamlMappingNode) : null;
                    string nm = map != null ? map.GetString("name", "") : "";
                    if (IsManagedName(nm))
                    {
                        skippingItemBlock = true;
                        itemIndent = indent;
                        continue;
                    }
                }
                else if (currentSection == "rules:" && t.StartsWith("-", StringComparison.Ordinal))
                {
                    if (t.IndexOf("PP-STATIC-", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        t.IndexOf("proxypicker.invalid", StringComparison.OrdinalIgnoreCase) >= 0)
                        continue;
                }

                outLines.Add(line);
            }
            return outLines;
        }

        static List<ParsedProxySpec> ExtractPhysicalProxySpecsFromAst(YamlDocument doc)
        {
            var list = new List<ParsedProxySpec>();
            var seq = doc?.Root?.GetSequence("proxies");
            if (seq == null) return list;

            foreach (var item in seq.Items)
            {
                var map = item as YamlMappingNode;
                if (map == null) continue;
                string name = map.GetString("name", "").Trim();
                if (string.IsNullOrEmpty(name)) continue;
                list.Add(new ParsedProxySpec
                {
                    Name = name,
                    Server = map.GetString("server", "").Trim(),
                    Port = map.GetInt("port", -1)
                });
            }
            return list;
        }

        static List<ParsedGroupSpec> ExtractGroupSpecsFromAst(YamlDocument doc)
        {
            var list = new List<ParsedGroupSpec>();
            var seq = doc?.Root?.GetSequence("proxy-groups");
            if (seq == null) return list;

            foreach (var item in seq.Items)
            {
                var map = item as YamlMappingNode;
                if (map == null) continue;
                string name = map.GetString("name", "").Trim();
                if (string.IsNullOrEmpty(name)) continue;
                var spec = new ParsedGroupSpec
                {
                    Name = name,
                    Type = map.GetString("type", "").Trim()
                };
                var membersSeq = map.GetSequence("proxies");
                if (membersSeq != null)
                {
                    foreach (var m in membersSeq.Items)
                    {
                        if (m is YamlScalarNode sc && !sc.IsNull && !string.IsNullOrWhiteSpace(sc.Value))
                            spec.Members.Add(sc.Value.Trim());
                    }
                }
                list.Add(spec);
            }
            return list;
        }

        static string ResolvePolicy(
            AppRouteRule r,
            string primaryGroup,
            StaticChannelVault vault,
            HashSet<string> validStaticNames,
            bool staticFailClosedBlock,
            ISet<string> unavailableStaticChannelIds,
            out bool blockedStatic)
        {
            blockedStatic = false;
            if (!string.IsNullOrWhiteSpace(r.CustomPolicy)) return r.CustomPolicy.Trim();
            if (r.Channel == RouteChannel.Direct) return "DIRECT";
            if (r.Channel == RouteChannel.StaticChannel)
            {
                var ch = vault?.FindById(r.StaticChannelId);
                bool markedUnavailable = ch != null && unavailableStaticChannelIds != null && unavailableStaticChannelIds.Contains(ch.Id);
                if (ch != null && ch.IsUsable && !markedUnavailable && validStaticNames.Contains(ch.ClashProxyName))
                    return ch.ClashProxyName;
                blockedStatic = true;
                return "REJECT";
            }
            return primaryGroup;
        }

        static void InsertIntoSection(List<string> lines, string sectionHeader, List<string> blockLines)
        {
            int idx = FindTopLevelSection(lines, sectionHeader);
            if (idx < 0)
            {
                int insertAt = lines.Count;
                for (int i = lines.Count - 1; i >= 0; i--)
                {
                    string lt = lines[i].Trim();
                    if (lt.Length == 0 || lt.StartsWith("#", StringComparison.Ordinal)) continue;
                    if (lt == "...") insertAt = i;
                    break;
                }
                var toAppend = new List<string> { sectionHeader };
                toAppend.AddRange(ReindentManagedBlock(blockLines, 2, 2));
                lines.InsertRange(insertAt, toAppend);
                return;
            }

            string rawHeaderLine = lines[idx];
            int colonIdx = rawHeaderLine.IndexOf(':');
            if (colonIdx >= 0)
            {
                string afterColon = YamlAst.StripInlineComment(rawHeaderLine.Substring(colonIdx + 1)).Trim();
                if (afterColon == "[]" || afterColon == "~" || afterColon.Equals("null", StringComparison.OrdinalIgnoreCase))
                {
                    lines[idx] = sectionHeader;
                }
                else if (afterColon.StartsWith("[", StringComparison.Ordinal) && afterColon.EndsWith("]", StringComparison.Ordinal))
                {
                    lines[idx] = sectionHeader;
                    var expanded = ExpandFlowArrayToBlockItems(afterColon, 2);
                    if (expanded.Count > 0)
                        lines.InsertRange(idx + 1, expanded);
                }
            }

            int targetItemIndent = DetectSectionItemIndent(lines, idx);
            var alignedBlock = ReindentManagedBlock(blockLines, targetItemIndent, 2);
            lines.InsertRange(idx + 1, alignedBlock);
        }

        static int DetectSectionItemIndent(List<string> lines, int sectionIdx)
        {
            int end = FindSectionEnd(lines, sectionIdx);
            for (int i = sectionIdx + 1; i < end; i++)
            {
                string raw = lines[i];
                string t = raw.Trim();
                if (t.Length == 0 || t.StartsWith("#", StringComparison.Ordinal)) continue;
                if (t == "-" || t.StartsWith("- ", StringComparison.Ordinal) || t.StartsWith("-\t", StringComparison.Ordinal))
                    return CountLeadingSpaces(raw);
            }
            return 2;
        }

        static List<string> ReindentManagedBlock(List<string> blockLines, int targetItemIndent, int sourceBaseIndent)
        {
            if (targetItemIndent < 0) targetItemIndent = 2;
            var res = new List<string>(blockLines.Count);
            foreach (var line in blockLines)
            {
                if (string.IsNullOrEmpty(line))
                {
                    res.Add(line);
                    continue;
                }
                int curIndent = CountLeadingSpaces(line);
                int delta = Math.Max(0, curIndent - sourceBaseIndent);
                res.Add(new string(' ', targetItemIndent + delta) + line.Substring(curIndent));
            }
            return res;
        }

        static List<string> ExpandFlowArrayToBlockItems(string flowArray, int itemIndent)
        {
            var items = new List<string>();
            if (string.IsNullOrWhiteSpace(flowArray) || flowArray.Length < 2) return items;
            string inner = flowArray.Substring(1, flowArray.Length - 2).Trim();
            if (inner.Length == 0) return items;

            var parts = new List<string>();
            var sb = new StringBuilder();
            bool inSingle = false, inDouble = false;
            int braceDepth = 0, bracketDepth = 0;
            for (int i = 0; i < inner.Length; i++)
            {
                char c = inner[i];
                if (c == '\\' && inDouble && i + 1 < inner.Length) { sb.Append(c).Append(inner[++i]); continue; }
                if (c == '\'' && !inDouble) inSingle = !inSingle;
                else if (c == '"' && !inSingle) inDouble = !inDouble;
                else if (!inSingle && !inDouble)
                {
                    if (c == '{') braceDepth++;
                    else if (c == '}') braceDepth = Math.Max(0, braceDepth - 1);
                    else if (c == '[') bracketDepth++;
                    else if (c == ']') bracketDepth = Math.Max(0, bracketDepth - 1);
                    else if (c == ',' && braceDepth == 0 && bracketDepth == 0)
                    {
                        parts.Add(sb.ToString().Trim());
                        sb.Clear();
                        continue;
                    }
                }
                sb.Append(c);
            }
            if (sb.Length > 0) parts.Add(sb.ToString().Trim());

            string prefix = new string(' ', Math.Max(0, itemIndent)) + "- ";
            foreach (var p in parts)
                if (!string.IsNullOrEmpty(p))
                    items.Add(prefix + p);
            return items;
        }

        static void EnsureTopLevelScalar(List<string> lines, string key, string val)
        {
            string prefix = key + ":";
            for (int i = 0; i < lines.Count; i++)
            {
                if (CountLeadingSpaces(lines[i]) == 0 && lines[i].TrimStart().StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    lines[i] = key + ": " + val;
                    return;
                }
            }
            int insertAt = 0;
            for (int i = 0; i < lines.Count; i++)
            {
                string t = lines[i].Trim();
                if (t.Length == 0 || t.StartsWith("#", StringComparison.Ordinal)) continue;
                if (t == "---") insertAt = i + 1;
                break;
            }
            lines.Insert(insertAt, key + ": " + val);
        }

        static int FindTopLevelSection(List<string> lines, string header)
        {
            for (int i = 0; i < lines.Count; i++)
            {
                if (CountLeadingSpaces(lines[i]) == 0 && lines[i].TrimStart().StartsWith(header, StringComparison.OrdinalIgnoreCase))
                    return i;
            }
            return -1;
        }

        static int FindSectionEnd(List<string> lines, int startIdx)
        {
            for (int i = startIdx + 1; i < lines.Count; i++)
            {
                string t = lines[i].Trim();
                if (t.Length == 0 || t.StartsWith("#", StringComparison.Ordinal)) continue;
                if (CountLeadingSpaces(lines[i]) == 0 && !t.StartsWith("-", StringComparison.Ordinal))
                    return i;
            }
            return lines.Count;
        }

        static bool IsBuiltinTerminal(string pol)
        {
            string u = (pol ?? "").Trim().ToUpperInvariant();
            return u == "DIRECT" || u == "REJECT" || u == "REJECT-DROP" || u == "PASS";
        }

        static int CountLeadingSpaces(string s)
        {
            int n = 0;
            while (n < s.Length && s[n] == ' ') n++;
            return n;
        }

        static List<string> SplitLines(string text)
        {
            if (string.IsNullOrEmpty(text)) return new List<string>();
            if (text[0] == '\uFEFF') text = text.Substring(1);
            string norm = text.Replace("\r\n", "\n").Replace("\r", "\n");
            if (norm.Length > 0 && norm[norm.Length - 1] == '\n')
                norm = norm.Substring(0, norm.Length - 1);
            return norm.Split('\n').ToList();
        }

        public static string QuoteYaml(string value)
        {
            string s = (value ?? "").Replace("\r", "").Replace("\n", "");
            return "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }
    }
}
