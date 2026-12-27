using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Profiles;
using ProxyPicker.Core.Storage;
using YamlDotNet.RepresentationModel;

namespace ProxyPicker.Core.Compiler;

/// <summary>通道编译健康摘要。</summary>
public sealed class ChannelCompileHealth
{
    public string ChannelId { get; set; } = "";
    public string ProxyName { get; set; } = "";
    public bool Healthy { get; set; }
    public string Reason { get; set; } = "";
    public int AssignedProbePort { get; set; } = -1;
}

/// <summary>不可变配置编译产物（作为运行态与探针端口的唯一真相源）。</summary>
public sealed class CompiledRuntimeConfig
{
    public bool Ok { get; set; } = true;
    public string Error { get; set; } = "";
    public string Yaml { get; set; } = "";
    public string PrimaryGroupName { get; set; } = "DIRECT";
    public bool HasUsableProxyOutbound { get; set; }
    public string ActualKernelMode { get; set; } = "rule";
    public bool ProtectedRuleGuardActive { get; set; }
    public int ProtectedFixedIpAppCount { get; set; }
    public int BlockedFixedIpAppCount { get; set; }

    public List<string> Warnings { get; set; } = new();
    public List<string> ManagedFieldNotices { get; set; } = new();
    public List<EffectiveRuleItem> EffectiveRules { get; set; } = new();

    /// <summary>权威探针端口映射表：只包含本次真实写入 listeners 的通道 ID -> 本地监听端口。</summary>
    public Dictionary<string, int> VerifiedProbePorts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, ChannelCompileHealth> ChannelHealth { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> StaticProxyNames { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>
/// 严格、安全、无损的 Mihomo 运行配置编译器（根治 P0-01、P0-02、P0-04、P0-05、P0-06、P1-10、P2-07）：
/// - P0-01：存在受保护固定 IP 应用且 ProtectFixedIpInGlobalMode=true 时，逻辑 Global/Direct 均以内核 mode=rule 承载置顶固定 IP 规则/阻断，再用 MATCH,GLOBAL / MATCH,DIRECT 实现普通流量等效全局/直连；
/// - P0-02：WhitelistMode=true 时独立编译，彻底抛弃订阅自带代理规则，仅保留已选应用规则 + MATCH,DIRECT；
/// - P0-04：编译时为每个健康固定 IP 通道分配实测空闲端口并产出 VerifiedProbePorts 唯一映射，不再事后按序号猜测；
/// - P0-05：非空订阅 YAML 解析失败直接返回 Ok=false，绝不静默回退为空直连底座；
/// - P0-06 / P1-10：严格规范化 Windows 路径，拒绝含逗号/换行等无法无损表达的路径，关联进程严守 MatchByFullPath 作用域；
/// - P2-07：如实记录被客户端接管或清理的原订阅字段清单。
/// </summary>
public static class RuntimeConfigCompiler
{
    public const string ProbeListenerPrefix = "pp_probe_";

    /// <summary>校验并规范化 Windows 可执行文件路径（统一反斜杠，拦截逗号与非法控制字符）。</summary>
    public static bool TryNormalizeProcessPath(string? rawPath, out string normalized, out string error)
    {
        normalized = "";
        error = "";
        if (string.IsNullOrWhiteSpace(rawPath)) return true;

        var s = rawPath.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
        if (s.Contains(',') || s.Contains('\r') || s.Contains('\n'))
        {
            error = $"路径「{s}」包含逗号或换行符，Mihomo CSV 规则语法无法无损表达该路径；已拒绝保存以避免规则误匹配或内核预检失败。";
            return false;
        }
        normalized = s;
        return true;
    }

    public static bool TryNormalizeExeName(string? rawExe, out string normalized, out string error)
    {
        normalized = "";
        error = "";
        if (string.IsNullOrWhiteSpace(rawExe)) return true;
        var s = Path.GetFileName(rawExe.Trim().Trim('"').Replace('/', '\\'));
        if (s.Contains(',') || s.Contains('\r') || s.Contains('\n'))
        {
            error = $"进程名「{s}」包含逗号或非法字符，无法安全写入规则。";
            return false;
        }
        normalized = s;
        return true;
    }

    /// <summary>计算固定 IP 通道路由关键参数的确定性指纹（改入口/端口/凭据/前置/UDP/启停即变动，使旧探测失效）。</summary>
    public static string ComputeChannelFingerprint(FixedIpChannel ch, string effectivePrimaryGroup = "")
    {
        var raw = string.Join("|", new[]
        {
            ch.Id ?? "",
            ch.Protocol ?? "",
            (ch.Server ?? "").Trim().ToLowerInvariant(),
            ch.Port.ToString(),
            ch.Username ?? "",
            ch.ProtectedPassword ?? "",
            ch.FrontHopMode.ToString(),
            ch.FrontHopMode == FrontHopMode.FollowPrimary ? effectivePrimaryGroup : (ch.FrontHopNode ?? ""),
            ch.AllowUdp ? "1" : "0",
            ch.FailClosed ? "1" : "0",
            ch.Enabled ? "1" : "0"
        });
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)))[..16];
    }

    public static CompiledRuntimeConfig Compile(
        string? rawProfileYaml,
        AppSettings settings,
        List<AppRuleEntry> appRules,
        List<FixedIpChannel> fixedIps,
        string controllerSecret,
        int mixedPort,
        int controllerPort,
        int probePort,
        bool tunActive,
        string? currentObservedPrimaryNode = null,
        IReadOnlySet<int>? ownedProbePorts = null)
    {
        var result = new CompiledRuntimeConfig();

        // 1. 严格解析订阅 YAML（根治 P0-05：非空输入解析失败必须中止，绝不静默回退为空底座！）
        YamlMappingNode root;
        if (!string.IsNullOrWhiteSpace(rawProfileYaml))
        {
            try
            {
                var stream = new YamlStream();
                using var sr = new StringReader(rawProfileYaml);
                stream.Load(sr);
                if (stream.Documents.Count == 0 || stream.Documents[0].RootNode is not YamlMappingNode mapping)
                {
                    result.Ok = false;
                    result.Error = "订阅 YAML 根节点不是有效的映射对象，已中止编译。";
                    return result;
                }
                root = mapping;
            }
            catch (Exception ex)
            {
                result.Ok = false;
                result.Error = $"订阅 YAML 语法无效，已中止编译以保护现有配置：{ex.Message}";
                return result;
            }
        }
        else
        {
            root = new YamlMappingNode();
            SetNode(root, "proxies", new YamlSequenceNode());
            SetNode(root, "proxy-groups", new YamlSequenceNode());
            SetNode(root, "rules", new YamlSequenceNode(new YamlScalarNode("MATCH,DIRECT")));
        }

        // 2. 识别所有可用代理、策略组及动态 provider 出口
        var proxiesSeq = GetOrCreateSequence(root, "proxies");
        var groupsSeq = GetOrCreateSequence(root, "proxy-groups");
        var rulesSeq = GetOrCreateSequence(root, "rules");
        var providersMap = FindChild<YamlMappingNode>(root, "proxy-providers");

        var existingProxyNames = ExtractNames(proxiesSeq);
        var existingGroupNames = ExtractNames(groupsSeq);
        var providerNames = ExtractMappingKeys(providersMap);

        var allTargetNames = new HashSet<string>(existingProxyNames, StringComparer.OrdinalIgnoreCase);
        foreach (var g in existingGroupNames) allTargetNames.Add(g);
        allTargetNames.Add("DIRECT");
        allTargetNames.Add("REJECT");

        string primaryGroup = ResolvePrimaryGroup(groupsSeq, settings.PreferredPrimaryGroup);
        bool hasUsableOutbound = !string.Equals(primaryGroup, "DIRECT", StringComparison.OrdinalIgnoreCase) &&
                                 (existingProxyNames.Count > 0 || providerNames.Count > 0);
        result.PrimaryGroupName = primaryGroup;
        result.HasUsableProxyOutbound = hasUsableOutbound;

        // 3. 判定是否需要启用受保护固定 IP 规则层（根治 P0-01）
        var enabledAppRules = appRules.Where(r => r.Enabled && r.Policy != AppRoutingPolicy.FollowDefault).ToList();
        var fixedIpAppRules = enabledAppRules.Where(r => r.Policy == AppRoutingPolicy.FixedIp).ToList();
        result.ProtectedFixedIpAppCount = fixedIpAppRules.Count;

        bool needRuleGuardForNonRuleMode = settings.RoutingMode != RoutingMode.Rule &&
                                           settings.ProtectFixedIpInGlobalMode &&
                                           fixedIpAppRules.Count > 0;
        result.ProtectedRuleGuardActive = needRuleGuardForNonRuleMode;

        string actualKernelMode = needRuleGuardForNonRuleMode
            ? "rule"
            : settings.RoutingMode switch
            {
                RoutingMode.Global => "global",
                RoutingMode.Direct => "direct",
                _ => "rule"
            };
        result.ActualKernelMode = actualKernelMode;

        // 4. 覆写核心运行参数并透明记录接管字段（根治 P2-07）
        string[] managedConflictKeys = { "port", "socks-port", "redir-port", "tproxy-port", "external-controller-tls", "external-ui" };
        foreach (var ck in managedConflictKeys)
        {
            if (HasKey(root, ck))
            {
                RemoveKey(root, ck);
                result.ManagedFieldNotices.Add($"已移除订阅自带字段「{ck}」，由客户端统一通过 mixed-port ({mixedPort}) 与控制口管理以防端口冲突。");
            }
        }
        if (HasKey(root, "listeners"))
        {
            result.ManagedFieldNotices.Add("已由客户端接管 listeners 字段用于固定 IP 专属探针监听；订阅自定义监听不直接暴露。");
        }

        SetScalar(root, "mixed-port", mixedPort.ToString());
        SetScalar(root, "allow-lan", settings.AllowLan ? "true" : "false");
        SetScalar(root, "bind-address", settings.AllowLan ? "*" : "127.0.0.1");
        SetScalar(root, "mode", actualKernelMode);
        SetScalar(root, "log-level", "info");
        SetScalar(root, "ipv6", settings.Ipv6 ? "true" : "false");
        SetScalar(root, "unified-delay", settings.UnifiedDelay ? "true" : "false");
        SetScalar(root, "find-process-mode", "always");
        SetScalar(root, "external-controller", $"127.0.0.1:{controllerPort}");
        SetScalar(root, "secret", controllerSecret);
        SetScalar(root, "geodata-mode", "true");
        SetScalar(root, "geo-auto-update", "false");

        // 5. TUN 与 DNS 配套处理
        if (tunActive)
        {
            var tunMap = new YamlMappingNode();
            SetScalar(tunMap, "enable", "true");
            SetScalar(tunMap, "stack", NormalizeTunStack(settings.TunStack));
            SetScalar(tunMap, "auto-route", "true");
            SetScalar(tunMap, "auto-detect-interface", "true");
            SetScalar(tunMap, "strict-route", settings.TunStrictRoute ? "true" : "false");
            SetNode(tunMap, "dns-hijack", new YamlSequenceNode(new YamlScalarNode("any:53"), new YamlScalarNode("tcp://any:53")));
            SetNode(root, "tun", tunMap);

            if (EnsureReliableTunDns(root, settings.Ipv6))
                result.ManagedFieldNotices.Add("已自动补齐 TUN 所需的 fake-ip DNS 配置。");
        }
        else
        {
            var tunMap = new YamlMappingNode();
            SetScalar(tunMap, "enable", "false");
            SetNode(root, "tun", tunMap);
        }

        // 6. 注入固定 IP 链式代理与【经端口查重与上界校验的权威探针监听】（根治 P0-04）
        var listenersSeq = new YamlSequenceNode();
        var reservedPorts = new HashSet<int> { mixedPort, controllerPort };
        int candidateProbePort = probePort;

        foreach (var ch in fixedIps)
        {
            if (string.IsNullOrWhiteSpace(ch.Id)) continue;
            string proxyName = $"PP_FIXED_{SanitizeName(ch.Id)}";
            result.StaticProxyNames[ch.Id] = proxyName;

            var health = new ChannelCompileHealth { ChannelId = ch.Id, ProxyName = proxyName };
            result.ChannelHealth[ch.Id] = health;

            if (!ch.Enabled)
            {
                health.Healthy = false;
                health.Reason = $"固定 IP 通道「{ch.Name}」已停用";
                continue;
            }
            if (string.IsNullOrWhiteSpace(ch.Server) || ch.Port is <= 0 or > 65535)
            {
                health.Healthy = false;
                health.Reason = $"固定 IP 通道「{ch.Name}」入口地址或端口无效，已触发保护阻断。";
                result.Warnings.Add(health.Reason);
                continue;
            }
            if (!ConfigStore.TryUnprotectSecret(ch.ProtectedPassword, out var plainPwd))
            {
                health.Healthy = false;
                health.Reason = $"固定 IP 通道「{ch.Name}」凭据无法解密，已触发保护阻断，请重新填写密码。";
                result.Warnings.Add(health.Reason);
                continue;
            }

            string? dialerProxy = null;
            if (ch.FrontHopMode == FrontHopMode.FollowPrimary)
            {
                if (!hasUsableOutbound)
                {
                    health.Healthy = false;
                    health.Reason = $"固定 IP 通道「{ch.Name}」设置为跟随主策略组中转，但当前无有效订阅代理出口，已触发保护阻断（未退回直连）。";
                    result.Warnings.Add(health.Reason);
                    continue;
                }
                dialerProxy = primaryGroup;
            }
            else if (ch.FrontHopMode == FrontHopMode.PinnedNode)
            {
                if (string.IsNullOrWhiteSpace(ch.FrontHopNode) || !allTargetNames.Contains(ch.FrontHopNode))
                {
                    health.Healthy = false;
                    health.Reason = $"固定 IP 通道「{ch.Name}」锁定的前置节点「{ch.FrontHopNode}」不在当前订阅中，绑定应用已进入保护阻断。";
                    result.Warnings.Add(health.Reason);
                    continue;
                }
                dialerProxy = ch.FrontHopNode;
            }

            bool isSocks5 = !string.Equals(ch.Protocol, "http", StringComparison.OrdinalIgnoreCase);
            var pNode = new YamlMappingNode();
            SetScalar(pNode, "name", proxyName);
            SetScalar(pNode, "type", isSocks5 ? "socks5" : "http");
            SetScalar(pNode, "server", ch.Server.Trim());
            SetScalar(pNode, "port", ch.Port.ToString());
            if (!string.IsNullOrWhiteSpace(ch.Username))
                SetScalar(pNode, "username", ch.Username.Trim());
            if (!string.IsNullOrEmpty(plainPwd))
                SetScalar(pNode, "password", plainPwd);
            if (isSocks5)
                SetScalar(pNode, "udp", ch.AllowUdp ? "true" : "false");
            if (!string.IsNullOrWhiteSpace(dialerProxy))
                SetScalar(pNode, "dialer-proxy", dialerProxy);

            RemoveNamedItem(proxiesSeq, proxyName);
            proxiesSeq.Add(pNode);
            allTargetNames.Add(proxyName);
            health.Healthy = true;

            // 为该健康通道寻找一个【实际合法且未与已预留端口冲突】的本地探针端口（热重载时复用自有正在监听的探针端口防漂移）
            int assigned = AllocateProbeListenerPort(ref candidateProbePort, reservedPorts, ownedProbePorts);
            if (assigned > 0)
            {
                var listener = new YamlMappingNode();
                SetScalar(listener, "name", $"{ProbeListenerPrefix}{SanitizeName(ch.Id)}");
                SetScalar(listener, "type", "mixed");
                SetScalar(listener, "port", assigned.ToString());
                SetScalar(listener, "listen", "127.0.0.1");
                SetScalar(listener, "proxy", proxyName);
                listenersSeq.Add(listener);
                health.AssignedProbePort = assigned;
                result.VerifiedProbePorts[ch.Id] = assigned;
            }
            else
            {
                result.Warnings.Add($"固定 IP 通道「{ch.Name}」无可用本地探针端口（已触及端口上界 65500），该通道正常转发不受影响，但暂停在线探针检测。");
            }
        }

        if (listenersSeq.Children.Count > 0)
            SetNode(root, "listeners", listenersSeq);
        else
            RemoveKey(root, "listeners");

        // 7. 构建最终规则列表（统一记录 EffectiveRules 供规则查看器展示）
        var mergedRules = new YamlSequenceNode();
        int ruleIdx = 1;
        void AddRule(string source, string expr)
        {
            mergedRules.Add(new YamlScalarNode(expr));
            result.EffectiveRules.Add(new EffectiveRuleItem { Index = ruleIdx++, Source = source, Expression = expr });
        }

        // 7.1 固定 IP 应用规则（最高优先级；在 Global/Direct 受保护模式下同样生效！）
        foreach (var rule in fixedIpAppRules)
        {
            if (!TryBuildStrictProcessMatchers(rule, out var matchers, out var matchErr))
            {
                result.Ok = false;
                result.Error = matchErr;
                return result;
            }
            if (matchers.Count == 0) continue;

            if (result.ChannelHealth.TryGetValue(rule.FixedIpId, out var chHealth) &&
                fixedIps.FirstOrDefault(x => string.Equals(x.Id, rule.FixedIpId, StringComparison.OrdinalIgnoreCase)) is { } chModel)
            {
                if (chHealth.Healthy)
                {
                    bool blockUdp = !chModel.AllowUdp || string.Equals(chModel.Protocol, "http", StringComparison.OrdinalIgnoreCase);
                    foreach (var m in matchers)
                    {
                        if (blockUdp) AddRule("固定 IP 防漏", $"AND,((NETWORK,UDP),({m})),REJECT");
                        AddRule("固定 IP", $"{m},{chHealth.ProxyName}");
                    }
                }
                else
                {
                    string fallback = chModel.FailClosed ? "REJECT" : (hasUsableOutbound ? primaryGroup : "REJECT");
                    if (fallback == "REJECT") result.BlockedFixedIpAppCount++;
                    foreach (var m in matchers) AddRule("固定 IP 保护阻断", $"{m},{fallback}");
                }
            }
            else
            {
                result.BlockedFixedIpAppCount++;
                result.Warnings.Add($"应用「{rule.AppName}」绑定的固定 IP 通道不存在，已严格阻断新连接以防泄漏真实 IP。");
                foreach (var m in matchers) AddRule("固定 IP 保护阻断", $"{m},REJECT");
            }
        }

        // 7.2 若当前处于逻辑 Global / Direct 且启用固定 IP 保护层：非固定 IP 流量直接走等效 Global / Direct 兜底！
        if (needRuleGuardForNonRuleMode)
        {
            string guardMatch = settings.RoutingMode == RoutingMode.Global ? "MATCH,GLOBAL" : "MATCH,DIRECT";
            AddRule("模式保护兜底", guardMatch);
        }
        else
        {
            // 7.3 常规规则模式：先注入普通应用分流规则（Proxy / Direct）
            foreach (var rule in enabledAppRules.Where(r => r.Policy != AppRoutingPolicy.FixedIp))
            {
                if (!TryBuildStrictProcessMatchers(rule, out var matchers, out var matchErr))
                {
                    result.Ok = false;
                    result.Error = matchErr;
                    return result;
                }
                if (matchers.Count == 0) continue;

                if (rule.Policy == AppRoutingPolicy.Direct)
                {
                    foreach (var m in matchers) AddRule("应用分流", $"{m},DIRECT");
                }
                else if (rule.Policy == AppRoutingPolicy.Proxy)
                {
                    // 根治 T77 偏差 2：无可用来源时绝不静默跳过变成直连放行，明确阻断受约束新连接并告警！
                    if (!hasUsableOutbound)
                    {
                        result.BlockedFixedIpAppCount++;
                        result.Warnings.Add($"应用「{rule.AppName}」已指定走代理，但当前无可用订阅来源，已暂停其新连接（REJECT）以防误直连。");
                        foreach (var m in matchers) AddRule("无可用来源保护阻断", $"{m},REJECT");
                        continue;
                    }
                    // 根治 T77 偏差 1：用户显式指定了特定目标策略（TargetProxy 非空）但该目标已消失时，绝不偷偷转去主组 Main！
                    if (!string.IsNullOrWhiteSpace(rule.TargetProxy) && !allTargetNames.Contains(rule.TargetProxy))
                    {
                        result.BlockedFixedIpAppCount++;
                        result.Warnings.Add($"应用「{rule.AppName}」指定的目标线路「{rule.TargetProxy}」已不存在，已暂停其新连接（REJECT），未自动切换至主策略组「{primaryGroup}」。");
                        foreach (var m in matchers) AddRule("指定目标失效阻断", $"{m},REJECT");
                        continue;
                    }
                    string target = !string.IsNullOrWhiteSpace(rule.TargetProxy) ? rule.TargetProxy : primaryGroup;
                    foreach (var m in matchers) AddRule("应用分流", $"{m},{target}");
                }
            }

            // 7.4 白名单/仅选中软件模式（根治 P0-02 与 T77 偏差 3：彻底隔离订阅规则以及指向代理的旧自定义规则，仅保留显式 DIRECT/REJECT 例外 + MATCH,DIRECT！）
            if (settings.WhitelistMode && settings.RoutingMode == RoutingMode.Rule)
            {
                foreach (var cr in settings.CustomRules.Where(c => c.Enabled && !string.IsNullOrWhiteSpace(c.RuleExpression)))
                {
                    var expr = cr.RuleExpression.Trim();
                    if (expr.StartsWith("MATCH,", StringComparison.OrdinalIgnoreCase)) continue;
                    var parts = expr.Split(',');
                    var target = (parts.Length >= 3 && string.Equals(parts[^1].Trim(), "no-resolve", StringComparison.OrdinalIgnoreCase))
                        ? parts[^2].Trim()
                        : parts[^1].Trim();
                    if (string.Equals(target, "DIRECT", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(target, "REJECT", StringComparison.OrdinalIgnoreCase))
                    {
                        AddRule("自定义规则", expr);
                    }
                    else
                    {
                        result.ManagedFieldNotices.Add($"仅选模式下已暂停指向代理的自定义规则「{expr}」，确保未选软件全部直连。");
                    }
                }
                AddRule("白名单兜底", "MATCH,DIRECT");
            }
            else
            {
                // 7.5 标准规则模式：注入用户独立自定义覆写规则 + 完整保留原订阅规则
                foreach (var cr in settings.CustomRules.Where(c => c.Enabled && !string.IsNullOrWhiteSpace(c.RuleExpression)))
                {
                    var expr = cr.RuleExpression.Trim();
                    if (!expr.StartsWith("MATCH,", StringComparison.OrdinalIgnoreCase))
                        AddRule("自定义规则", expr);
                }

                bool sawMatch = false;
                foreach (var child in rulesSeq.Children)
                {
                    if (child is YamlScalarNode sn && !string.IsNullOrWhiteSpace(sn.Value))
                    {
                        var line = sn.Value.Trim();
                        if (line.StartsWith("MATCH,", StringComparison.OrdinalIgnoreCase))
                            sawMatch = true;
                        AddRule("订阅规则", line);
                    }
                }
                if (!sawMatch)
                {
                    AddRule("默认兜底", $"MATCH,{primaryGroup}");
                }
            }
        }

        SetNode(root, "rules", mergedRules);

        // 8. 序列化为干净 UTF-8 YAML（保留原生 Emoji）
        var outStream = new YamlStream(new YamlDocument(root));
        result.Yaml = SubscriptionConverter.SaveYamlStreamClean(outStream);
        return result;
    }

    /// <summary>兼容查询方法（优先使用编译结果中的权威映射，不再脱离编译结果猜端口）。</summary>
    public static int ResolveProbePortForFixedIp(CompiledRuntimeConfig? activeCompiled, string channelId)
    {
        if (activeCompiled == null || string.IsNullOrWhiteSpace(channelId)) return -1;
        return activeCompiled.VerifiedProbePorts.TryGetValue(channelId, out var p) ? p : -1;
    }

    /// <summary>
    /// 严格构造应用进程匹配规则（根治 P0-06 & P1-10）：
    /// - 规范化路径（统一反斜杠），含逗号或换行直接报错阻止保存；
    /// - 当 MatchByFullPath=true 时，主程序与全部 AssociatedProcesses 严格只生成 PROCESS-PATH，缺完整路径的子项绝不偷偷降级成全局 PROCESS-NAME！
    /// </summary>
    public static bool TryBuildStrictProcessMatchers(AppRuleEntry rule, out List<string> matchers, out string error)
    {
        matchers = new List<string>();
        error = "";
        var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (!TryNormalizeProcessPath(rule.FullPath, out var normPath, out error)) return false;
        if (!TryNormalizeExeName(rule.ExeName, out var normExe, out error)) return false;

        if (rule.MatchByFullPath)
        {
            if (string.IsNullOrWhiteSpace(normPath))
            {
                error = $"应用「{rule.AppName}」已启用精确路径匹配，但缺少完整可执行文件路径，已阻止降级为按进程名宽匹配。";
                return false;
            }
            var mainMatcher = $"PROCESS-PATH,{normPath}";
            if (dedup.Add(mainMatcher)) matchers.Add(mainMatcher);

            foreach (var rawAssoc in rule.AssociatedProcesses)
            {
                if (string.IsNullOrWhiteSpace(rawAssoc)) continue;
                if (!TryNormalizeProcessPath(rawAssoc, out var assocPath, out error)) return false;
                // 严格作用域一致：必须包含路径分隔符才作为 PROCESS-PATH 写入，缺路径的子项绝不降级成 PROCESS-NAME
                if (assocPath.Contains('\\'))
                {
                    var m = $"PROCESS-PATH,{assocPath}";
                    if (dedup.Add(m)) matchers.Add(m);
                }
            }
        }
        else
        {
            string exe = !string.IsNullOrWhiteSpace(normExe)
                ? normExe
                : (!string.IsNullOrWhiteSpace(normPath) ? Path.GetFileName(normPath) : "");
            if (!string.IsNullOrWhiteSpace(exe))
            {
                var mainMatcher = $"PROCESS-NAME,{exe}";
                if (dedup.Add(mainMatcher)) matchers.Add(mainMatcher);
            }

            foreach (var rawAssoc in rule.AssociatedProcesses)
            {
                if (string.IsNullOrWhiteSpace(rawAssoc)) continue;
                if (!TryNormalizeExeName(rawAssoc, out var assocExe, out error)) return false;
                if (!string.IsNullOrWhiteSpace(assocExe))
                {
                    var m = $"PROCESS-NAME,{assocExe}";
                    if (dedup.Add(m)) matchers.Add(m);
                }
            }
        }

        return true;
    }

    private static int AllocateProbeListenerPort(ref int cursor, HashSet<int> reserved, IReadOnlySet<int>? ownedProbePorts)
    {
        if (cursor <= 1024) cursor = 17899;
        while (cursor <= 65500)
        {
            int p = cursor++;
            if (reserved.Contains(p)) continue;
            if ((ownedProbePorts != null && ownedProbePorts.Contains(p)) || IsLoopbackPortFree(p))
            {
                reserved.Add(p);
                return p;
            }
        }
        return -1;
    }

    private static bool IsLoopbackPortFree(int port)
    {
        try
        {
            var l = new TcpListener(IPAddress.Loopback, port);
            l.Start();
            l.Stop();
            return true;
        }
        catch { return false; }
    }

    private static string ResolvePrimaryGroup(YamlSequenceNode groupsSeq, string preferred)
    {
        var candidates = new List<(string Name, string Type)>();
        foreach (var child in groupsSeq.Children)
        {
            if (child is YamlMappingNode gm)
            {
                var name = GetScalar(gm, "name");
                var type = GetScalar(gm, "type");
                if (!string.IsNullOrWhiteSpace(name))
                    candidates.Add((name, type));
            }
        }
        if (candidates.Count == 0) return "DIRECT";

        if (!string.IsNullOrWhiteSpace(preferred) &&
            candidates.Any(c => string.Equals(c.Name, preferred, StringComparison.OrdinalIgnoreCase)))
        {
            return candidates.First(c => string.Equals(c.Name, preferred, StringComparison.OrdinalIgnoreCase)).Name;
        }

        var selectGroups = candidates.Where(c => string.Equals(c.Type, "select", StringComparison.OrdinalIgnoreCase)).ToList();
        string[] commonPrimary = { "PROXY", "Proxy", "节点选择", "手动选择", "代理", "选择节点", "🚀 节点选择", "🔰 节点选择" };
        foreach (var kw in commonPrimary)
        {
            var hit = selectGroups.FirstOrDefault(g => g.Name.Contains(kw, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrEmpty(hit.Name)) return hit.Name;
        }
        return selectGroups.Count > 0 ? selectGroups[0].Name : candidates[0].Name;
    }

    private static bool EnsureReliableTunDns(YamlMappingNode root, bool ipv6)
    {
        var existingDns = FindChild<YamlMappingNode>(root, "dns");
        if (existingDns != null && string.Equals(GetScalar(existingDns, "enable"), "true", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(GetScalar(existingDns, "enhanced-mode")))
                SetScalar(existingDns, "enhanced-mode", "fake-ip");
            return false;
        }

        var dns = new YamlMappingNode();
        SetScalar(dns, "enable", "true");
        SetScalar(dns, "ipv6", ipv6 ? "true" : "false");
        SetScalar(dns, "enhanced-mode", "fake-ip");
        SetScalar(dns, "fake-ip-range", "198.18.0.1/16");
        SetNode(dns, "default-nameserver", new YamlSequenceNode(new YamlScalarNode("223.5.5.5"), new YamlScalarNode("119.29.29.29")));
        SetNode(dns, "nameserver", new YamlSequenceNode(new YamlScalarNode("https://doh.pub/dns-query"), new YamlScalarNode("https://dns.alidns.com/dns-query")));
        SetNode(dns, "fake-ip-filter", new YamlSequenceNode(
            new YamlScalarNode("*.lan"),
            new YamlScalarNode("*.local"),
            new YamlScalarNode("localhost.ptlogin2.qq.com"),
            new YamlScalarNode("+.msftconnecttest.com"),
            new YamlScalarNode("+.msftncsi.com")));
        SetNode(root, "dns", dns);
        return true;
    }

    private static string NormalizeTunStack(string? stack)
    {
        var s = (stack ?? "mixed").Trim().ToLowerInvariant();
        return s is "system" or "gvisor" or "mixed" ? s : "mixed";
    }

    private static string SanitizeName(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw)
            if (char.IsLetterOrDigit(ch) || ch == '_') sb.Append(ch);
        return sb.Length > 0 ? sb.ToString() : "default";
    }

    private static YamlSequenceNode GetOrCreateSequence(YamlMappingNode map, string key)
    {
        var existing = FindChild<YamlSequenceNode>(map, key);
        if (existing != null) return existing;
        var seq = new YamlSequenceNode();
        SetNode(map, key, seq);
        return seq;
    }

    private static List<string> ExtractNames(YamlSequenceNode seq)
    {
        var list = new List<string>();
        foreach (var child in seq.Children)
            if (child is YamlMappingNode m)
            {
                var n = GetScalar(m, "name");
                if (!string.IsNullOrWhiteSpace(n)) list.Add(n);
            }
        return list;
    }

    private static List<string> ExtractMappingKeys(YamlMappingNode? map)
    {
        var list = new List<string>();
        if (map == null) return list;
        foreach (var k in map.Children.Keys)
            if (k is YamlScalarNode sk && !string.IsNullOrWhiteSpace(sk.Value)) list.Add(sk.Value);
        return list;
    }

    private static void RemoveNamedItem(YamlSequenceNode seq, string targetName)
    {
        for (int i = seq.Children.Count - 1; i >= 0; i--)
        {
            if (seq.Children[i] is YamlMappingNode m &&
                string.Equals(GetScalar(m, "name"), targetName, StringComparison.OrdinalIgnoreCase))
                seq.Children.RemoveAt(i);
        }
    }

    private static T? FindChild<T>(YamlMappingNode map, string key) where T : YamlNode
    {
        foreach (var kv in map.Children)
            if (kv.Key is YamlScalarNode sk && string.Equals(sk.Value, key, StringComparison.OrdinalIgnoreCase) && kv.Value is T typed)
                return typed;
        return null;
    }

    private static bool HasKey(YamlMappingNode map, string key) =>
        map.Children.Keys.Any(k => k is YamlScalarNode sk && string.Equals(sk.Value, key, StringComparison.OrdinalIgnoreCase));

    private static string GetScalar(YamlMappingNode map, string key) => FindChild<YamlScalarNode>(map, key)?.Value ?? "";
    private static void SetScalar(YamlMappingNode map, string key, string value) => SetNode(map, key, new YamlScalarNode(value));

    private static void SetNode(YamlMappingNode map, string key, YamlNode value)
    {
        RemoveKey(map, key);
        map.Add(new YamlScalarNode(key), value);
    }

    private static void RemoveKey(YamlMappingNode map, string key)
    {
        YamlNode? found = null;
        foreach (var k in map.Children.Keys)
        {
            if (k is YamlScalarNode sk && string.Equals(sk.Value, key, StringComparison.OrdinalIgnoreCase))
            {
                found = k;
                break;
            }
        }
        if (found != null) map.Children.Remove(found);
    }
}
