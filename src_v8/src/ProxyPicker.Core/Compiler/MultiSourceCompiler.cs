using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ProxyPicker.Core.Apps;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Profiles;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Storage;
using YamlDotNet.RepresentationModel;

namespace ProxyPicker.Core.Compiler;

public sealed class RouteCompileHealth
{
    public string RouteId { get; set; } = "";
    public string RouteName { get; set; } = "";
    public string GroupName { get; set; } = "";
    public bool Healthy { get; set; }
    public bool Paused { get; set; }
    public string Reason { get; set; } = "";
    public string SelectedRuntimeProxy { get; set; } = "";
    public List<string> CandidateRuntimeProxies { get; set; } = new();
    public int AssignedProbePort { get; set; } = -1;
}

public sealed class MultiSourceCompileResult
{
    public bool Ok { get; set; } = true;
    public string Error { get; set; } = "";
    public string Yaml { get; set; } = "";
    public string ActualKernelMode { get; set; } = "rule";
    public Dictionary<string, RouteCompileHealth> RouteHealth { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, int> VerifiedProbePorts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> NodeIdToRuntimeName { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> RuntimeNameToNodeId { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<EffectiveRuleItem> EffectiveRules { get; set; } = new();
    public List<string> PausedCustomRules { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public List<string> ManagedNotices { get; set; } = new();
    public int ProtectedAppCount { get; set; }
    public int PausedAppCount { get; set; }
    public bool HasUnmetConstraints { get; set; }
    /// <summary>跨软件同路径归属冲突清单（存在冲突时编译阻断，绝不靠列表顺序覆盖）。</summary>
    public List<PathOwnershipConflict> PathConflicts { get; set; } = new();
    /// <summary>按软件/规则/全局模式下的默认兜底策略组名。</summary>
    public string DefaultFallbackGroup { get; set; } = "";
}

/// <summary>
/// ProxyPicker 7.0 多订阅并行编译引擎：
/// - 每个 SourceRecord 拥有独立命名空间前缀 PP_S_&lt;src&gt;_&lt;idx&gt;，彻底隔离同名节点与同名组；
/// - 每个 RouteProfile 拥有独立 select 组 PP_ROUTE_&lt;routeId&gt;，切 B 绝不影响 A 的长连接或选择；
/// - 额外副来源仅贡献可支持的出站节点资源，绝不覆盖监听、DNS、控制口、脚本或全机规则；
/// - 严格修复 T77 复核的三项偏差：目标消失绝不静默转主组、无可用源绝不放行直连报成功、仅选模式彻底隔离自定义代理规则。
/// </summary>
public static class MultiSourceCompiler
{
    public const string RouteGroupPrefix = "PP_ROUTE_";
    public const string ProbeListenerPrefix = "pp_route_probe_";

    /// <summary>从订阅 YAML 或分享链接中提取独立隔离的节点目录（保留协议、地址、端口、UDP 能力与地区推断）。</summary>
    public static List<SourceNodeRecord> ExtractNodesFromYaml(string sourceId, string yamlText, IDictionary<string, string>? learnedRegions = null)
    {
        var nodes = new List<SourceNodeRecord>();
        if (string.IsNullOrWhiteSpace(yamlText)) return nodes;

        try
        {
            var stream = new YamlStream();
            using var sr = new StringReader(yamlText);
            stream.Load(sr);
            if (stream.Documents.Count == 0 || stream.Documents[0].RootNode is not YamlMappingNode root)
                return nodes;

            var srcSlug = SanitizeSlug(sourceId, 10);
            var proxiesSeq = FindChild<YamlSequenceNode>(root, "proxies");
            if (proxiesSeq != null)
            {
                int idx = 0;
                foreach (var child in proxiesSeq.Children)
                {
                    if (child is not YamlMappingNode pm) continue;
                    var rawName = GetScalar(pm, "name");
                    if (string.IsNullOrWhiteSpace(rawName)) continue;
                    idx++;
                    var type = GetScalar(pm, "type");
                    var server = GetScalar(pm, "server");
                    int.TryParse(GetScalar(pm, "port"), out int port);
                    bool udp = !string.Equals(GetScalar(pm, "udp"), "false", StringComparison.OrdinalIgnoreCase) &&
                               !string.Equals(type, "http", StringComparison.OrdinalIgnoreCase);

                    string nodeId = ComputeStableNodeId(sourceId, rawName, type, server, port, idx);
                    string runtimeName = $"PP_S_{srcSlug}_{idx:D3}_{ShortHash(nodeId)}";
                    string inferred = RegionClassifier.InferFromNodeName(rawName);
                    string verified = learnedRegions != null && learnedRegions.TryGetValue(nodeId, out var vr) ? RegionClassifier.NormalizeCode(vr) : "";

                    nodes.Add(new SourceNodeRecord
                    {
                        NodeId = nodeId,
                        SourceId = sourceId,
                        DisplayName = rawName.Trim(),
                        RuntimeProxyName = runtimeName,
                        Protocol = type,
                        Server = server,
                        Port = port,
                        SupportsUdp = udp,
                        InferredRegionCode = inferred,
                        VerifiedRegionCode = verified,
                        Alive = true
                    });
                }
            }

            // 兼容仅包含内联 proxy-providers.payload 的订阅
            var providersMap = FindChild<YamlMappingNode>(root, "proxy-providers");
            if (providersMap != null)
            {
                int pIdx = nodes.Count;
                foreach (var kv in providersMap.Children)
                {
                    if (kv.Value is not YamlMappingNode pMap) continue;
                    var payloadSeq = FindChild<YamlSequenceNode>(pMap, "payload");
                    if (payloadSeq == null) continue;
                    foreach (var child in payloadSeq.Children)
                    {
                        if (child is not YamlMappingNode pm) continue;
                        var rawName = GetScalar(pm, "name");
                        if (string.IsNullOrWhiteSpace(rawName)) continue;
                        pIdx++;
                        var type = GetScalar(pm, "type");
                        var server = GetScalar(pm, "server");
                        int.TryParse(GetScalar(pm, "port"), out int port);
                        bool udp = !string.Equals(GetScalar(pm, "udp"), "false", StringComparison.OrdinalIgnoreCase) &&
                                   !string.Equals(type, "http", StringComparison.OrdinalIgnoreCase);

                        string nodeId = ComputeStableNodeId(sourceId, rawName, type, server, port, pIdx);
                        string runtimeName = $"PP_S_{srcSlug}_P{pIdx:D3}_{ShortHash(nodeId)}";
                        string inferred = RegionClassifier.InferFromNodeName(rawName);
                        string verified = learnedRegions != null && learnedRegions.TryGetValue(nodeId, out var vr) ? RegionClassifier.NormalizeCode(vr) : "";

                        nodes.Add(new SourceNodeRecord
                        {
                            NodeId = nodeId,
                            SourceId = sourceId,
                            DisplayName = rawName.Trim(),
                            RuntimeProxyName = runtimeName,
                            Protocol = type,
                            Server = server,
                            Port = port,
                            SupportsUdp = udp,
                            InferredRegionCode = inferred,
                            VerifiedRegionCode = verified,
                            Alive = true
                        });
                    }
                }
            }
        }
        catch { }

        return nodes;
    }

    public static MultiSourceCompileResult Compile(
        V7PersistedState state,
        Func<string, string> loadSourceRawYaml,
        string controllerSecret,
        int mixedPort,
        int controllerPort,
        int probePort,
        bool tunActive,
        IReadOnlySet<int>? ownedProbePorts = null,
        IReadOnlyDictionary<string, int>? previousRouteProbePorts = null,
        SoftwareIdentityService.RuntimeArbitrationSnapshot? runtimeArbitration = null)
    {
        var res = new MultiSourceCompileResult();
        var prefs = state.Preferences;

        // 1. 构建顶层干净根映射（所有接管、端口、控制口均由客户端统一托管，任何副来源不得覆盖）
        var root = new YamlMappingNode();
        SetScalar(root, "mixed-port", mixedPort.ToString());
        SetScalar(root, "allow-lan", prefs.AllowLan ? "true" : "false");
        SetScalar(root, "bind-address", prefs.AllowLan ? "*" : "127.0.0.1");
        SetScalar(root, "mode", "rule"); // 7.0 始终以 rule 引擎承载细粒度应用保护与多用途兜底
        SetScalar(root, "log-level", "info");
        SetScalar(root, "ipv6", prefs.Ipv6 ? "true" : "false");
        SetScalar(root, "unified-delay", "true");
        SetScalar(root, "find-process-mode", "always");
        SetScalar(root, "external-controller", $"127.0.0.1:{controllerPort}");
        SetScalar(root, "secret", controllerSecret);
        SetScalar(root, "geodata-mode", "true");
        SetScalar(root, "geo-auto-update", "false");
        ConfigureReliableSniffer(root);

        if (tunActive)
        {
            var tunMap = new YamlMappingNode();
            SetScalar(tunMap, "enable", "true");
            SetScalar(tunMap, "stack", NormalizeTunStack(prefs.TunStack));
            SetScalar(tunMap, "auto-route", "true");
            SetScalar(tunMap, "auto-detect-interface", "true");
            SetScalar(tunMap, "strict-route", prefs.TunStrictRoute ? "true" : "false");
            SetNode(tunMap, "dns-hijack", new YamlSequenceNode(new YamlScalarNode("any:53"), new YamlScalarNode("tcp://any:53")));
            SetNode(root, "tun", tunMap);
            EnsureReliableTunDns(root, prefs.Ipv6);
        }
        else
        {
            var tunMap = new YamlMappingNode();
            SetScalar(tunMap, "enable", "false");
            SetNode(root, "tun", tunMap);
        }

        var proxiesSeq = new YamlSequenceNode();
        var groupsSeq = new YamlSequenceNode();
        var listenersSeq = new YamlSequenceNode();

        // 2. 分来源命名空间解析并合并所有启用来源的节点（彻底隔离同名节点与副来源机器级字段）
        var allCatalogNodes = new Dictionary<string, SourceNodeRecord>(StringComparer.OrdinalIgnoreCase);
        var sourceNodeMaps = new Dictionary<string, List<SourceNodeRecord>>(StringComparer.OrdinalIgnoreCase);
        var baseSourceRules = new List<string>();
        string baseSourcePrimaryGroupRuntime = "";

        var enabledSources = state.Sources.Where(s => s.Enabled).ToList();
        var baseSource = (!string.IsNullOrWhiteSpace(prefs.BaseRuleSourceId)
                             ? enabledSources.FirstOrDefault(s => string.Equals(s.Id, prefs.BaseRuleSourceId, StringComparison.OrdinalIgnoreCase))
                             : null)
                         ?? enabledSources.FirstOrDefault(s => s.IsBaseRuleSource)
                         ?? enabledSources.FirstOrDefault(s => s.Kind != SourceKind.StaticChannel);

        foreach (var src in enabledSources)
        {
            var srcNodes = new List<SourceNodeRecord>();
            sourceNodeMaps[src.Id] = srcNodes;
            var srcSlug = SanitizeSlug(src.Id, 10);

            if (src.Kind == SourceKind.StaticChannel && src.StaticLanding != null)
            {
                var st = src.StaticLanding;
                if (string.IsNullOrWhiteSpace(st.Server) || st.Port is <= 0 or > 65535)
                {
                    res.Warnings.Add($"静态来源「{src.Name}」入口地址或端口无效，已跳过。");
                    continue;
                }
                if (!ConfigStore.TryUnprotectSecret(st.ProtectedPassword, out var plainPwd))
                {
                    res.Warnings.Add($"静态来源「{src.Name}」凭据解密失败，绑定线路将进入保护阻断。");
                    continue;
                }

                string nodeId = $"static_{src.Id}";
                string runtimeName = $"PP_S_{srcSlug}_STATIC";
                var pNode = new YamlMappingNode();
                bool isSocks = !string.Equals(st.Protocol, "http", StringComparison.OrdinalIgnoreCase);
                SetScalar(pNode, "name", runtimeName);
                SetScalar(pNode, "type", isSocks ? "socks5" : "http");
                SetScalar(pNode, "server", st.Server.Trim());
                SetScalar(pNode, "port", st.Port.ToString());
                if (!string.IsNullOrWhiteSpace(st.Username)) SetScalar(pNode, "username", st.Username.Trim());
                if (!string.IsNullOrEmpty(plainPwd)) SetScalar(pNode, "password", plainPwd);
                if (isSocks) SetScalar(pNode, "udp", st.AllowUdp ? "true" : "false");

                proxiesSeq.Add(pNode);
                var rec = src.Nodes.FirstOrDefault() ?? new SourceNodeRecord
                {
                    NodeId = nodeId,
                    SourceId = src.Id,
                    DisplayName = src.Name,
                    RuntimeProxyName = runtimeName,
                    Protocol = isSocks ? "socks5" : "http",
                    Server = st.Server.Trim(),
                    Port = st.Port,
                    SupportsUdp = isSocks && st.AllowUdp,
                    InferredRegionCode = RegionClassifier.InferFromNodeName(src.Name),
                    Alive = true
                };
                rec.NodeId = nodeId;
                rec.SourceId = src.Id;
                rec.RuntimeProxyName = runtimeName;
                srcNodes.Add(rec);
                allCatalogNodes[nodeId] = rec;
                res.NodeIdToRuntimeName[nodeId] = runtimeName;
                res.RuntimeNameToNodeId[runtimeName] = nodeId;
                continue;
            }

            // 订阅类来源（YAML / 分享链接）
            string rawYaml = loadSourceRawYaml(src.Id);
            if (string.IsNullOrWhiteSpace(rawYaml))
            {
                res.Warnings.Add($"来源「{src.Name}」本地配置为空，无法提供出站节点。");
                continue;
            }

            YamlMappingNode? srcRoot;
            try
            {
                var ys = new YamlStream();
                using var sr = new StringReader(rawYaml);
                ys.Load(sr);
                srcRoot = ys.Documents.Count > 0 ? ys.Documents[0].RootNode as YamlMappingNode : null;
            }
            catch (Exception ex)
            {
                res.Warnings.Add($"来源「{src.Name}」YAML 解析失败（已隔离跳过）：{ex.Message}");
                continue;
            }
            if (srcRoot == null) continue;

            // 记录并剥离副来源的机器级控制字段（T77-39）
            foreach (var machineKey in new[] { "port", "socks-port", "mixed-port", "external-controller", "listeners", "dns", "tun" })
            {
                if (FindChild<YamlNode>(srcRoot, machineKey) != null)
                {
                    res.ManagedNotices.Add($"来源「{src.Name}」的「{machineKey}」字段已由客户端接管隔离，不影响整机网络。");
                }
            }

            // 提取 proxies 与内联 proxy-providers，按来源命名空间重写 name
            var localNameToRuntime = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var rawProxyNodes = new List<YamlMappingNode>();
            if (FindChild<YamlSequenceNode>(srcRoot, "proxies") is { } pSeq)
            {
                foreach (var c in pSeq.Children)
                    if (c is YamlMappingNode m) rawProxyNodes.Add(m);
            }
            if (FindChild<YamlMappingNode>(srcRoot, "proxy-providers") is { } provMap)
            {
                foreach (var kv in provMap.Children)
                {
                    if (kv.Value is YamlMappingNode pm && FindChild<YamlSequenceNode>(pm, "payload") is { } plSeq)
                    {
                        foreach (var c in plSeq.Children)
                            if (c is YamlMappingNode m) rawProxyNodes.Add(m);
                    }
                }
            }

            int idx = 0;
            foreach (var origPm in rawProxyNodes)
            {
                var origName = GetScalar(origPm, "name");
                if (string.IsNullOrWhiteSpace(origName)) continue;
                idx++;

                var type = GetScalar(origPm, "type");
                var server = GetScalar(origPm, "server");
                int.TryParse(GetScalar(origPm, "port"), out int port);
                bool udp = !string.Equals(GetScalar(origPm, "udp"), "false", StringComparison.OrdinalIgnoreCase) &&
                           !string.Equals(type, "http", StringComparison.OrdinalIgnoreCase);

                string nodeId = ComputeStableNodeId(src.Id, origName, type, server, port, idx);
                string runtimeName = $"PP_S_{srcSlug}_{idx:D3}_{ShortHash(nodeId)}";

                var cloned = CloneYamlMapping(origPm);
                SetScalar(cloned, "name", runtimeName);
                proxiesSeq.Add(cloned);
                localNameToRuntime[origName] = runtimeName;

                var existingRec = src.Nodes.FirstOrDefault(n => string.Equals(n.NodeId, nodeId, StringComparison.OrdinalIgnoreCase));
                string verified = state.LearnedNodeRegions.TryGetValue(nodeId, out var vr) ? RegionClassifier.NormalizeCode(vr) : (existingRec?.VerifiedRegionCode ?? "");
                var rec = new SourceNodeRecord
                {
                    NodeId = nodeId,
                    SourceId = src.Id,
                    DisplayName = origName.Trim(),
                    RuntimeProxyName = runtimeName,
                    Protocol = type,
                    Server = server,
                    Port = port,
                    SupportsUdp = udp,
                    InferredRegionCode = RegionClassifier.InferFromNodeName(origName),
                    VerifiedRegionCode = verified,
                    Alive = existingRec?.Alive ?? true,
                    LastDelayMs = existingRec?.LastDelayMs ?? -1,
                    LastExitIp = existingRec?.LastExitIp ?? ""
                };
                srcNodes.Add(rec);
                allCatalogNodes[nodeId] = rec;
                res.NodeIdToRuntimeName[nodeId] = runtimeName;
                res.RuntimeNameToNodeId[runtimeName] = nodeId;
            }

            // 修复内部 dialer-proxy 引用指向同一来源内部重命名后的节点名
            foreach (var child in proxiesSeq.Children)
            {
                if (child is YamlMappingNode pm && GetScalar(pm, "name").StartsWith($"PP_S_{srcSlug}_", StringComparison.Ordinal))
                {
                    var dp = GetScalar(pm, "dialer-proxy");
                    if (!string.IsNullOrWhiteSpace(dp) && localNameToRuntime.TryGetValue(dp, out var mappedDp))
                        SetScalar(pm, "dialer-proxy", mappedDp);
                }
            }

            // 若为「订阅规则模式」下唯一基础来源，收集其原生规则并将目标映射到安全前缀组
            if (prefs.ScopeMode == ScopeMode.SubscriptionRules && baseSource != null && string.Equals(src.Id, baseSource.Id, StringComparison.OrdinalIgnoreCase))
            {
                if (srcNodes.Count > 0)
                {
                    baseSourcePrimaryGroupRuntime = $"PP_BASE_{srcSlug}";
                    var baseGrp = new YamlMappingNode();
                    SetScalar(baseGrp, "name", baseSourcePrimaryGroupRuntime);
                    SetScalar(baseGrp, "type", "select");
                    var baseMembers = new YamlSequenceNode();
                    foreach (var n in srcNodes.OrderBy(x => RegionClassifier.IsInformationalBannerNode(x.DisplayName) ? 1 : 0))
                        baseMembers.Add(new YamlScalarNode(n.RuntimeProxyName));
                    baseMembers.Add(new YamlScalarNode("DIRECT"));
                    SetNode(baseGrp, "proxies", baseMembers);
                    groupsSeq.Add(baseGrp);
                }

                if (FindChild<YamlSequenceNode>(srcRoot, "rules") is { } rSeq && !string.IsNullOrEmpty(baseSourcePrimaryGroupRuntime))
                {
                    foreach (var c in rSeq.Children)
                    {
                        if (c is not YamlScalarNode sn || string.IsNullOrWhiteSpace(sn.Value)) continue;
                        var line = sn.Value.Trim();
                        var parts = line.Split(',');
                        if (parts.Length < 2) continue;
                        int targetPos = (parts.Length >= 3 && string.Equals(parts[^1].Trim(), "no-resolve", StringComparison.OrdinalIgnoreCase))
                            ? parts.Length - 2
                            : parts.Length - 1;
                        var origTarget = parts[targetPos].Trim();
                        if (!string.Equals(origTarget, "DIRECT", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(origTarget, "REJECT", StringComparison.OrdinalIgnoreCase))
                        {
                            parts[targetPos] = localNameToRuntime.TryGetValue(origTarget, out var mapped)
                                ? mapped
                                : baseSourcePrimaryGroupRuntime;
                        }
                        baseSourceRules.Add(string.Join(",", parts));
                    }
                }
            }
        }

        // 3. 为每条启用的 RouteProfile 生成完全隔离的独立 select 策略组与权威探针端口
        var reservedPorts = new HashSet<int> { mixedPort, controllerPort };
        int probeCursor = probePort;

        // 先预保留所有上次已绑定的线路探针端口，防止某条线路暂停/禁用后，其他健康线路的探针端口在热重载时发生跨线漂移！
        var stickyRoutePorts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        if (previousRouteProbePorts != null)
        {
            foreach (var r in state.Routes.Where(x => x.Enabled))
            {
                if (previousRouteProbePorts.TryGetValue(r.Id, out var prevPort) &&
                    prevPort is > 1024 and <= 65500 &&
                    !reservedPorts.Contains(prevPort) &&
                    ((ownedProbePorts != null && ownedProbePorts.Contains(prevPort)) || IsPortFree(prevPort)))
                {
                    stickyRoutePorts[r.Id] = prevPort;
                    reservedPorts.Add(prevPort);
                }
            }
        }

        foreach (var route in state.Routes)
        {
            var groupName = $"{RouteGroupPrefix}{SanitizeSlug(route.Id, 16)}";
            var health = new RouteCompileHealth
            {
                RouteId = route.Id,
                RouteName = route.Name,
                GroupName = groupName
            };
            res.RouteHealth[route.Id] = health;

            if (!route.Enabled)
            {
                health.Healthy = false;
                health.Paused = true;
                health.Reason = $"线路「{route.Name}」已手动停用";
                continue;
            }

            // 筛选属于本线路允许来源、地区与候选池的隔离节点集合
            var allowedSources = new HashSet<string>(route.AllowedSourceIds, StringComparer.OrdinalIgnoreCase);
            var primarySourceId = route.AllowedSourceIds.FirstOrDefault() ?? "";
            var regionAllowed = ResolveRouteRegionSet(route, out bool regionUnknown);

            if (regionUnknown)
            {
                health.Healthy = false;
                health.Paused = true;
                health.Reason = $"线路「{route.Name}」地区约束未知或未确认锚点，已暂停新连接";
                res.Warnings.Add(health.Reason);
                continue;
            }

            var eligibleNodes = new List<SourceNodeRecord>();
            foreach (var n in allCatalogNodes.Values)
            {
                if (allowedSources.Count == 0 || !allowedSources.Contains(n.SourceId)) continue;
                if (!route.AllowCrossSourceFailover && !string.IsNullOrEmpty(primarySourceId) &&
                    !string.Equals(n.SourceId, primarySourceId, StringComparison.OrdinalIgnoreCase)) continue;
                if (!n.Alive) continue;
                if (route.RegionMode != RegionConstraintMode.Any)
                {
                    if (n.RegionConflict) continue;
                    var reg = RegionClassifier.NormalizeCode(n.EffectiveRegionCode);
                    if (string.IsNullOrEmpty(reg) || !regionAllowed.Contains(reg)) continue;
                }
                eligibleNodes.Add(n);
            }

            // 应用候选池策略
            List<SourceNodeRecord> finalNodes;
            if (route.PoolMode == CandidatePoolMode.ManualLock)
            {
                var targetId = !string.IsNullOrEmpty(route.ManualLockNodeId) ? route.ManualLockNodeId : route.CurrentNodeId;
                finalNodes = eligibleNodes.Where(n => string.Equals(n.NodeId, targetId, StringComparison.OrdinalIgnoreCase)).ToList();
            }
            else if (route.PoolMode == CandidatePoolMode.StrictPool)
            {
                var pickSet = new HashSet<string>(route.CandidateNodeIds, StringComparer.OrdinalIgnoreCase);
                finalNodes = eligibleNodes.Where(n => pickSet.Contains(n.NodeId)).ToList();
            }
            else if (route.PoolMode == CandidatePoolMode.PreferPool)
            {
                var pickSet = new HashSet<string>(route.CandidateNodeIds, StringComparer.OrdinalIgnoreCase);
                var preferred = eligibleNodes.Where(n => pickSet.Contains(n.NodeId)).ToList();
                finalNodes = preferred.Count > 0 ? preferred : eligibleNodes;
            }
            else
            {
                finalNodes = eligibleNodes;
            }

            // 若是显式固定前置链式代理（固定落地 + 独立前置节点），构造专属链式出站节点
            if (route.IsFixedExit && route.FrontHopMode != FrontHopMode.Direct)
            {
                var landingNode = finalNodes.FirstOrDefault(n => string.Equals(n.NodeId, route.CurrentNodeId, StringComparison.OrdinalIgnoreCase))
                                  ?? finalNodes.FirstOrDefault();
                if (landingNode == null)
                {
                    health.Healthy = false;
                    health.Paused = true;
                    health.Reason = $"固定线路「{route.Name}」的落地出口不可用或已被移除，已暂停受保护新连接（绝不借线）。";
                    res.Warnings.Add(health.Reason);
                    continue;
                }

                // 查找前置节点
                SourceNodeRecord? frontNode = null;
                if (route.FrontHopMode == FrontHopMode.PinnedNode)
                {
                    allCatalogNodes.TryGetValue(route.FixedFrontHopNodeId, out frontNode);
                }
                else if (!string.IsNullOrWhiteSpace(route.FixedFrontHopSourceId) &&
                         sourceNodeMaps.TryGetValue(route.FixedFrontHopSourceId, out var fList))
                {
                    frontNode = fList.FirstOrDefault(x => x.Alive);
                }

                if (frontNode == null || !frontNode.Alive)
                {
                    health.Healthy = false;
                    health.Paused = true;
                    health.Reason = $"固定线路「{route.Name}」指定的前置中转节点已失效，已严格暂停新连接（不退回直连或借用其他线路）。";
                    res.Warnings.Add(health.Reason);
                    continue;
                }

                // 克隆落地节点并绑定 dialer-proxy 到已核验的前置隔离节点名
                string chainedName = $"PP_CHAIN_{SanitizeSlug(route.Id, 14)}";
                var origLandingYaml = FindProxyByName(proxiesSeq, landingNode.RuntimeProxyName);
                if (origLandingYaml == null)
                {
                    health.Healthy = false;
                    health.Paused = true;
                    health.Reason = $"固定线路「{route.Name}」未找到落地节点定义。";
                    res.Warnings.Add(health.Reason);
                    continue;
                }
                var chainedYaml = CloneYamlMapping(origLandingYaml);
                SetScalar(chainedYaml, "name", chainedName);
                SetScalar(chainedYaml, "dialer-proxy", frontNode.RuntimeProxyName);
                proxiesSeq.Add(chainedYaml);

                var routeGroup = new YamlMappingNode();
                SetScalar(routeGroup, "name", groupName);
                SetScalar(routeGroup, "type", "select");
                SetNode(routeGroup, "proxies", new YamlSequenceNode(new YamlScalarNode(chainedName)));
                groupsSeq.Add(routeGroup);

                health.Healthy = true;
                health.SelectedRuntimeProxy = chainedName;
                health.CandidateRuntimeProxies.Add(chainedName);
            }
            else
            {
                if (finalNodes.Count == 0)
                {
                    health.Healthy = false;
                    health.Paused = true;
                    health.Reason = route.IsFixedExit
                        ? $"固定线路「{route.Name}」当前无可用落地节点，已暂停受保护新连接。"
                        : $"线路「{route.Name}」在当前允许来源与地区/候选池内无可用节点，已保持边界并暂停新连接。";
                    res.Warnings.Add(health.Reason);
                    continue;
                }

                // 若配置了固定预期出口核对且已检测到不符，直接触发暂停保护！
                if (route.IsFixedExit && route.RequireExpectedExitMatch &&
                    !string.IsNullOrWhiteSpace(route.ExpectedExitIp) &&
                    !string.IsNullOrWhiteSpace(route.LastVerifiedExitIp) &&
                    !string.Equals(route.ExpectedExitIp.Trim(), route.LastVerifiedExitIp.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    health.Healthy = false;
                    health.Paused = true;
                    health.Reason = $"固定线路「{route.Name}」实测出口与预期不符，已暂停受保护新连接。";
                    res.Warnings.Add(health.Reason);
                    continue;
                }

                // 将当前选中节点排到首位；非锁定模式下将订阅账单/公告占位节点沉到队尾，避免误选假节点
                var ordered = finalNodes
                    .OrderByDescending(n =>
                        string.Equals(n.NodeId, route.CurrentNodeId, StringComparison.OrdinalIgnoreCase) &&
                        (route.PoolMode == CandidatePoolMode.ManualLock || !RegionClassifier.IsInformationalBannerNode(n.DisplayName)))
                    .ThenBy(n => route.PoolMode == CandidatePoolMode.ManualLock
                        ? 0
                        : (RegionClassifier.IsInformationalBannerNode(n.DisplayName) ? 1 : 0))
                    .ToList();

                var routeGroup = new YamlMappingNode();
                SetScalar(routeGroup, "name", groupName);
                SetScalar(routeGroup, "type", "select");
                var memberSeq = new YamlSequenceNode();
                foreach (var n in ordered)
                {
                    memberSeq.Add(new YamlScalarNode(n.RuntimeProxyName));
                    health.CandidateRuntimeProxies.Add(n.RuntimeProxyName);
                }
                SetNode(routeGroup, "proxies", memberSeq);
                groupsSeq.Add(routeGroup);

                health.Healthy = true;
                health.SelectedRuntimeProxy = ordered[0].RuntimeProxyName;
            }

            // 为该健康线路分配权威独立探针监听端口（优先原位复用同线路端口，绝不因其他线路暂停而漂移）
            int assigned = stickyRoutePorts.TryGetValue(route.Id, out var stickyPort)
                ? stickyPort
                : AllocateProbePort(ref probeCursor, reservedPorts, ownedProbePorts);
            if (assigned > 0)
            {
                var listener = new YamlMappingNode();
                SetScalar(listener, "name", $"{ProbeListenerPrefix}{SanitizeSlug(route.Id, 16)}");
                SetScalar(listener, "type", "mixed");
                SetScalar(listener, "port", assigned.ToString());
                SetScalar(listener, "listen", "127.0.0.1");
                SetScalar(listener, "proxy", groupName);
                listenersSeq.Add(listener);
                health.AssignedProbePort = assigned;
                res.VerifiedProbePorts[route.Id] = assigned;
            }
            else
            {
                res.Warnings.Add($"线路「{route.Name}」超出本地探针端口上界 (65500)，已跳过探针监听。");
            }
        }

        // 3.5 按需为「按软件其余代理」和「全局代理」指定的独立来源构造兜底 select 组（无需强制先建用途线路！）
        string EnsureSourceFallbackGroup(string sourceId, string groupName)
        {
            if (string.IsNullOrWhiteSpace(sourceId)) return "";
            if (!sourceNodeMaps.TryGetValue(sourceId, out var sNodes)) return "";
            var aliveNodes = sNodes
                .Where(n => n.Alive)
                .OrderBy(n => RegionClassifier.IsInformationalBannerNode(n.DisplayName) ? 1 : 0)
                .ToList();
            if (aliveNodes.Count == 0) return "";
            var grp = new YamlMappingNode();
            SetScalar(grp, "name", groupName);
            SetScalar(grp, "type", "select");
            var seq = new YamlSequenceNode();
            foreach (var n in aliveNodes) seq.Add(new YamlScalarNode(n.RuntimeProxyName));
            SetNode(grp, "proxies", seq);
            groupsSeq.Add(grp);
            return groupName;
        }

        string defaultRestGroup = "";
        if (prefs.ScopeMode == ScopeMode.SelectedAppsOnly && !string.IsNullOrWhiteSpace(prefs.DefaultRemainingSourceId))
            defaultRestGroup = EnsureSourceFallbackGroup(prefs.DefaultRemainingSourceId, "PP_DEFAULT_REST");

        string globalProxyGroup = "";
        if (prefs.ScopeMode == ScopeMode.ProxyAllRemaining && !string.IsNullOrWhiteSpace(prefs.GlobalProxySourceId))
            globalProxyGroup = EnsureSourceFallbackGroup(prefs.GlobalProxySourceId, "PP_DEFAULT_GLOBAL");

        if (proxiesSeq.Children.Count > 0) SetNode(root, "proxies", proxiesSeq);
        if (groupsSeq.Children.Count > 0) SetNode(root, "proxy-groups", groupsSeq);
        if (listenersSeq.Children.Count > 0) SetNode(root, "listeners", listenersSeq);

        // 4. 构建严格优先级的最终规则列表（每条规则可溯源到业务来源）
        var rulesSeq = new YamlSequenceNode();
        int ruleNo = 1;
        void AddRule(string source, string expr)
        {
            rulesSeq.Add(new YamlScalarNode(expr));
            res.EffectiveRules.Add(new EffectiveRuleItem { Index = ruleNo++, Source = source, Expression = expr });
        }

        bool normalPaused = prefs.PauseNormalRoutesActive &&
                            (!prefs.PauseUntilUtc.HasValue || prefs.PauseUntilUtc.Value > DateTime.UtcNow);
        bool isGlobalScope = prefs.ScopeMode is ScopeMode.ProxyAllRemaining or ScopeMode.DirectAllRemaining;

        var activeBindings = state.AppBindings
            .Where(b => b.Enabled && (!b.ExpiresAtUtc.HasValue || b.ExpiresAtUtc.Value > DateTime.UtcNow))
            .ToList();

        // 4.0 先建立全局唯一路径归属表（根治 T80 复核发现的重叠路径按列表顺序裁决缺陷！）
        var effectiveEntries = new List<(AppBindingRecord App, List<string> Paths, string Target, bool BlockUdp, string RuleLabel, bool CountAsPaused)>();
        var pathOwnership = new Dictionary<string, List<(AppBindingRecord App, string Target)>>(StringComparer.OrdinalIgnoreCase);

        foreach (var app in activeBindings)
        {
            var confirmedPaths = CollectConfirmedMemberPaths(app, out string pathErr);
            if (!string.IsNullOrEmpty(pathErr))
            {
                res.Ok = false;
                res.Error = pathErr;
                return res;
            }
            if (confirmedPaths.Count == 0) continue;

            var route = !app.DirectOverride && !string.IsNullOrWhiteSpace(app.RouteId)
                ? state.Routes.FirstOrDefault(r => string.Equals(r.Id, app.RouteId, StringComparison.OrdinalIgnoreCase))
                : null;
            bool isProtected = app.ProtectFromGlobal || (route != null && route.IsFixedExit);

            // 全局代理 / 全局直连模式下，仅保留受保护软件分配；普通软件分配暂挂起，切回按软件或规则模式自动恢复！
            if (isGlobalScope && !isProtected)
                continue;

            string target;
            bool blockUdp = false;
            string label;
            bool pausedFlag = false;

            if (app.DirectOverride || string.IsNullOrWhiteSpace(app.RouteId))
            {
                target = "DIRECT";
                label = $"应用直连 ({app.DisplayName})";
            }
            else if (route == null)
            {
                res.ProtectedAppCount++;
                pausedFlag = true;
                res.HasUnmetConstraints = true;
                res.Warnings.Add($"软件「{app.DisplayName}」绑定的订阅/策略不存在，已暂停新连接（未自动改用其他来源）。");
                target = "REJECT";
                label = $"策略缺失保护 ({app.DisplayName})";
            }
            else if (normalPaused && !route.IsFixedExit && route.SwitchMode != AutoSwitchMode.Locked && !app.ProtectFromGlobal)
            {
                res.ProtectedAppCount++;
                target = "DIRECT";
                label = $"临时暂停直连 ({app.DisplayName})";
            }
            else if (!res.RouteHealth.TryGetValue(route.Id, out var rh) || !rh.Healthy)
            {
                res.ProtectedAppCount++;
                pausedFlag = true;
                res.HasUnmetConstraints = true;
                target = "REJECT";
                label = $"来源不可用保护 ({app.DisplayName} · {route.Name})";
            }
            else
            {
                res.ProtectedAppCount++;
                blockUdp = !route.AllowUdp;
                if (!blockUdp && res.RuntimeNameToNodeId.TryGetValue(rh.SelectedRuntimeProxy, out var selNodeId) &&
                    allCatalogNodes.TryGetValue(selNodeId, out var selNode) && !selNode.SupportsUdp)
                {
                    blockUdp = true;
                }
                target = rh.GroupName;
                label = $"软件分流 ({app.DisplayName} → {route.Name})";
            }

            foreach (var p in confirmedPaths)
            {
                if (!pathOwnership.TryGetValue(p, out var owners))
                {
                    owners = new List<(AppBindingRecord, string)>();
                    pathOwnership[p] = owners;
                }
                owners.Add((app, target));
            }
            effectiveEntries.Add((app, confirmedPaths, target, blockUdp, label, pausedFlag));
        }

        // 核查跨软件同路径冲突：同一规范化路径被两款软件指向不同目标时直接阻断提交，绝不按顺序静默覆盖！
        foreach (var kv in pathOwnership)
        {
            var distinctTargets = kv.Value.Select(x => x.Target).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (distinctTargets.Count > 1)
            {
                res.PathConflicts.Add(new PathOwnershipConflict
                {
                    Path = kv.Key,
                    AppIds = kv.Value.Select(x => x.App.Id).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                    AppNames = kv.Value.Select(x => x.App.DisplayName).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                    Targets = distinctTargets
                });
            }
        }
        if (res.PathConflicts.Count > 0)
        {
            res.Ok = false;
            res.HasUnmetConstraints = true;
            var first = res.PathConflicts[0];
            res.Error = $"检测到 {res.PathConflicts.Count} 条跨软件路径归属冲突（如 {Path.GetFileName(first.Path)} 同时归属 {string.Join(" / ", first.AppNames)} 且策略不同），已阻止提交以避免顺序覆盖。";
            return res;
        }

        // 4.1 输出全局唯一去重后的软件规则（顺序无关、无重复路径）
        var emittedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var entryByAppId = effectiveEntries.ToDictionary(e => e.App.Id, e => e, StringComparer.OrdinalIgnoreCase);
        foreach (var entry in effectiveEntries)
        {
            if (entry.CountAsPaused) res.PausedAppCount++;
            foreach (var p in entry.Paths)
            {
                if (!emittedPaths.Add(p)) continue;
                if (entry.BlockUdp)
                    AddRule($"UDP/QUIC 防漏 ({entry.App.DisplayName})", $"AND,((NETWORK,UDP),(PROCESS-PATH,{p})),REJECT");
                AddRule(entry.RuleLabel, $"PROCESS-PATH,{p},{entry.Target}");
            }
        }

        // 4.1a 输出运行期父子进程树动态派生的跨目录非共享子进程规则（严格跟随父软件策略）
        if (runtimeArbitration != null)
        {
            foreach (var d in runtimeArbitration.DedicatedChildRules)
            {
                if (!entryByAppId.TryGetValue(d.OwnerAppId, out var ownerEntry)) continue;
                if (!emittedPaths.Add(d.FullPath)) continue;
                if (ownerEntry.BlockUdp)
                    AddRule($"UDP/QUIC 防漏 ({ownerEntry.App.DisplayName}·派生 {d.ExeName})", $"AND,((NETWORK,UDP),(PROCESS-PATH,{d.FullPath})),REJECT");
                AddRule($"派生子进程 ({ownerEntry.App.DisplayName} ← {d.ParentExeName})", $"PROCESS-PATH,{d.FullPath},{ownerEntry.Target}");
            }
        }

        // 4.1b 输出通过严格独占性校验的整目录 PROCESS-PATH-REGEX 与 MSIX 家族跨版本正则（零枚举覆盖任意深层组件与热更新）
        var emittedRegex = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in effectiveEntries)
        {
            var patterns = BuildExclusiveDirectoryRegexPatterns(entry.App, activeBindings, app =>
                entryByAppId.TryGetValue(app.Id, out var oe) ? oe.Target : "");
            foreach (var pat in patterns)
            {
                if (!emittedRegex.Add(pat)) continue;
                if (entry.BlockUdp)
                    AddRule($"UDP/QUIC 防漏 ({entry.App.DisplayName}·整目录)", $"AND,((NETWORK,UDP),(PROCESS-PATH-REGEX,{pat})),REJECT");
                AddRule($"整目录/家族覆盖 ({entry.App.DisplayName})", $"PROCESS-PATH-REGEX,{pat},{entry.Target}");
            }
        }

        // 4.2 显式局域网直连例外（仅对未命中上方软件专属规则的其余流量生效，绝不覆盖显式软件保护！）
        foreach (var cidr in prefs.LanDirectExceptions.Where(x => !string.IsNullOrWhiteSpace(x)))
        {
            var trimmed = cidr.Trim();
            if (!trimmed.Contains(','))
                AddRule("局域网直连例外", $"IP-CIDR,{trimmed},DIRECT,no-resolve");
        }

        // 4.25 受控共享宿主动态复合规则（如 msedgewebview2.exe / node.exe）：
        // 前置 GEOSITE,cn + GEOIP,cn 国内直连保护，确保同机系统/其他软件国内流量零受影响！
        if (runtimeArbitration != null)
        {
            foreach (var sh in runtimeArbitration.SharedHostRules)
            {
                if (!entryByAppId.TryGetValue(sh.WinnerAppId, out var winnerEntry)) continue;
                if (emittedPaths.Contains(sh.FullPath)) continue;
                emittedPaths.Add(sh.FullPath);

                if (sh.ProtectDomesticDirect)
                {
                    AddRule($"共享宿主国内直连保护 ({sh.ExeName})", $"AND,((PROCESS-PATH,{sh.FullPath}),(GEOSITE,cn)),DIRECT");
                    AddRule($"共享宿主国内 IP 直连 ({sh.ExeName})", $"AND,((PROCESS-PATH,{sh.FullPath}),(GEOIP,cn)),DIRECT");
                }
                if (winnerEntry.BlockUdp)
                    AddRule($"UDP/QUIC 防漏 ({winnerEntry.App.DisplayName}·共享 {sh.ExeName})", $"AND,((NETWORK,UDP),(PROCESS-PATH,{sh.FullPath})),REJECT");
                AddRule($"共享宿主动态托管 ({string.Join("/", sh.MatchedOwnerNames)} → {sh.ExeName})", $"PROCESS-PATH,{sh.FullPath},{winnerEntry.Target}");
            }
        }

        // 4.3 面向用户的四种分流模式与自定义规则隔离（彻底根治默认代理目标丢失隐式退回 DIRECT 漏洞！）
        if (prefs.ScopeMode == ScopeMode.SelectedAppsOnly)
        {
            foreach (var cr in prefs.CustomRules.Where(c => c.Enabled && !string.IsNullOrWhiteSpace(c.RuleExpression)))
            {
                var expr = cr.RuleExpression.Trim();
                if (IsDirectOrRejectRule(expr))
                {
                    AddRule("自定义直连/拒绝规则", expr);
                }
                else
                {
                    res.PausedCustomRules.Add(expr);
                    res.ManagedNotices.Add($"按软件模式下已暂停指向代理的自定义规则「{expr}」（切回规则分流后恢复）。");
                }
            }

            if (!string.IsNullOrWhiteSpace(prefs.DefaultRemainingSourceId))
            {
                if (!string.IsNullOrEmpty(defaultRestGroup))
                {
                    res.DefaultFallbackGroup = defaultRestGroup;
                    AddRule("其他软件默认订阅", $"MATCH,{defaultRestGroup}");
                }
                else
                {
                    res.HasUnmetConstraints = true;
                    res.Warnings.Add("「其他软件」指定的默认订阅不可用或无健康节点，已暂停未指定软件的新连接（绝不隐式退回直连）。");
                    AddRule("默认来源失效保护", "MATCH,REJECT");
                }
            }
            else if (!string.IsNullOrWhiteSpace(prefs.DefaultRemainingRouteId))
            {
                if (res.RouteHealth.TryGetValue(prefs.DefaultRemainingRouteId, out var rh) && rh.Healthy)
                {
                    res.DefaultFallbackGroup = rh.GroupName;
                    AddRule("其他软件默认线路", $"MATCH,{rh.GroupName}");
                }
                else
                {
                    res.HasUnmetConstraints = true;
                    res.Warnings.Add("「其他软件」指定的默认线路不可用，已暂停未指定软件的新连接（绝不隐式退回直连）。");
                    AddRule("默认线路失效保护", "MATCH,REJECT");
                }
            }
            else
            {
                AddRule("其他软件直连", "MATCH,DIRECT");
            }
        }
        else if (prefs.ScopeMode == ScopeMode.SubscriptionRules)
        {
            foreach (var cr in prefs.CustomRules.Where(c => c.Enabled && !string.IsNullOrWhiteSpace(c.RuleExpression)))
            {
                var expr = cr.RuleExpression.Trim();
                if (!expr.StartsWith("MATCH,", StringComparison.OrdinalIgnoreCase))
                    AddRule("自定义规则", expr);
            }
            if (string.IsNullOrEmpty(baseSourcePrimaryGroupRuntime))
            {
                res.HasUnmetConstraints = true;
                res.Warnings.Add("「规则分流」指定的基础订阅不可用或无健康节点，已暂停未匹配软件的新连接（绝不隐式退回直连）。");
                AddRule("基础来源失效保护", "MATCH,REJECT");
            }
            else
            {
                res.DefaultFallbackGroup = baseSourcePrimaryGroupRuntime;
                bool sawMatch = false;
                foreach (var br in baseSourceRules)
                {
                    if (br.StartsWith("MATCH,", StringComparison.OrdinalIgnoreCase)) sawMatch = true;
                    AddRule($"基础订阅规则 ({baseSource?.Name})", br);
                }
                if (!sawMatch)
                    AddRule("规则分流兜底", $"MATCH,{baseSourcePrimaryGroupRuntime}");
            }
        }
        else if (prefs.ScopeMode == ScopeMode.ProxyAllRemaining)
        {
            string chosenGroup = "";
            if (!string.IsNullOrEmpty(globalProxyGroup))
            {
                chosenGroup = globalProxyGroup;
            }
            else if (!string.IsNullOrWhiteSpace(prefs.DefaultRemainingRouteId))
            {
                if (res.RouteHealth.TryGetValue(prefs.DefaultRemainingRouteId, out var rh) && rh.Healthy)
                    chosenGroup = rh.GroupName;
            }
            else if (string.IsNullOrWhiteSpace(prefs.GlobalProxySourceId))
            {
                // 仅当用户未明确绑定特定 ID 时才尝试寻找任一健康的非固定默认线路
                var fallbackRoute = state.Routes.FirstOrDefault(r => !r.IsFixedExit && res.RouteHealth.TryGetValue(r.Id, out var h) && h.Healthy);
                if (fallbackRoute != null && res.RouteHealth.TryGetValue(fallbackRoute.Id, out var fh))
                    chosenGroup = fh.GroupName;
            }

            if (!string.IsNullOrEmpty(chosenGroup))
            {
                res.DefaultFallbackGroup = chosenGroup;
                AddRule("全局代理兜底", $"MATCH,{chosenGroup}");
            }
            else
            {
                // 根治 T79/T80 范围对照反例：默认代理目标丢失时严格 REJECT，绝不生成 MATCH,DIRECT！
                res.HasUnmetConstraints = true;
                res.Warnings.Add("「全局代理」指定的默认订阅或线路不可用，已暂停未受保护的新连接（绝不隐式退回直连）。");
                AddRule("全局默认目标失效保护", "MATCH,REJECT");
            }
        }
        else // ScopeMode.DirectAllRemaining
        {
            AddRule("全局直连兜底", "MATCH,DIRECT");
        }

        SetNode(root, "rules", rulesSeq);

        var outStream = new YamlStream(new YamlDocument(root));
        res.Yaml = SubscriptionConverter.SaveYamlStreamClean(outStream);
        return res;
    }

    private static List<string> CollectConfirmedMemberPaths(AppBindingRecord app, out string error)
    {
        error = "";
        var errLocal = "";
        var list = new List<string>();
        var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return;
            if (!RuntimeConfigCompiler.TryNormalizeProcessPath(raw, out var norm, out var err))
            {
                errLocal = err;
                return;
            }
            if (!string.IsNullOrEmpty(norm) && dedup.Add(norm))
                list.Add(norm);
        }

        if (app.Members.Count > 0)
        {
            foreach (var m in app.Members)
            {
                if (m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed or MemberConfidence.SharedHostLimited)
                {
                    TryAdd(m.FullPath);
                    if (!string.IsNullOrEmpty(errLocal)) { error = errLocal; return list; }
                }
            }
        }
        if (list.Count == 0 && !string.IsNullOrWhiteSpace(app.PrimaryExePath))
        {
            TryAdd(app.PrimaryExePath);
            if (!string.IsNullOrEmpty(errLocal)) error = errLocal;
        }
        return list;
    }

    private static bool IsDirectOrRejectRule(string expr)
    {
        var parts = expr.Split(',');
        if (parts.Length < 2) return false;
        var target = (parts.Length >= 3 && string.Equals(parts[^1].Trim(), "no-resolve", StringComparison.OrdinalIgnoreCase))
            ? parts[^2].Trim()
            : parts[^1].Trim();
        return string.Equals(target, "DIRECT", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(target, "REJECT", StringComparison.OrdinalIgnoreCase);
    }

    private static HashSet<string> ResolveRouteRegionSet(RouteProfile route, out bool unknown)
    {
        unknown = false;
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (route.RegionMode == RegionConstraintMode.Any) return set;

        if (route.RegionMode == RegionConstraintMode.SameAsAnchor)
        {
            var c = RegionClassifier.NormalizeCode(route.AnchorRegionCode);
            if (string.IsNullOrEmpty(c) || c is "ANY" or "SAME") { unknown = true; return set; }
            set.Add(c);
            return set;
        }

        foreach (var raw in route.AllowedRegions)
        {
            var c = RegionClassifier.NormalizeCode(raw);
            if (!string.IsNullOrEmpty(c) && c != "ANY" && c != "SAME") set.Add(c);
        }
        if (set.Count == 0) unknown = true;
        return set;
    }

    public static string ComputeStableNodeId(string sourceId, string displayName, string type, string server, int port, int fallbackIndex)
    {
        string sig = !string.IsNullOrWhiteSpace(server) && port > 0
            ? $"{sourceId}|{type}|{server.Trim().ToLowerInvariant()}|{port}|{displayName.Trim()}"
            : $"{sourceId}|{displayName.Trim()}|{fallbackIndex}";
        return "nd_" + ShortHash(sig, 12);
    }

    private static string ShortHash(string s, int len = 6) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..len].ToLowerInvariant();

    private static string SanitizeSlug(string raw, int maxLen)
    {
        var sb = new StringBuilder();
        foreach (var ch in raw ?? "")
            if (char.IsLetterOrDigit(ch) || ch == '_') sb.Append(ch);
        if (sb.Length == 0) sb.Append("id");
        return sb.Length > maxLen ? sb.ToString(0, maxLen) : sb.ToString();
    }

    private static int AllocateProbePort(ref int cursor, HashSet<int> reserved, IReadOnlySet<int>? ownedProbePorts)
    {
        if (cursor <= 1024) cursor = 17899;
        while (cursor <= 65500)
        {
            int p = cursor++;
            if (reserved.Contains(p)) continue;
            if ((ownedProbePorts != null && ownedProbePorts.Contains(p)) || IsPortFree(p))
            {
                reserved.Add(p);
                return p;
            }
        }
        return -1;
    }

    private static bool IsPortFree(int port)
    {
        try
        {
            using var l = new TcpListener(IPAddress.Loopback, port);
            l.Start();
            return true;
        }
        catch { return false; }
    }

    private static YamlMappingNode? FindProxyByName(YamlSequenceNode proxies, string name)
    {
        foreach (var c in proxies.Children)
            if (c is YamlMappingNode m && string.Equals(GetScalar(m, "name"), name, StringComparison.OrdinalIgnoreCase))
                return m;
        return null;
    }

    private static YamlMappingNode CloneYamlMapping(YamlMappingNode src)
    {
        var copy = new YamlMappingNode();
        foreach (var kv in src.Children)
            copy.Add(CloneYamlNode(kv.Key), CloneYamlNode(kv.Value));
        return copy;
    }

    private static YamlNode CloneYamlNode(YamlNode node) => node switch
    {
        YamlScalarNode s => new YamlScalarNode(s.Value) { Style = s.Style },
        YamlMappingNode m => CloneYamlMapping(m),
        YamlSequenceNode seq => new YamlSequenceNode(seq.Children.Select(CloneYamlNode)),
        _ => new YamlScalarNode(node.ToString())
    };

    /// <summary>
    /// 始终开启 Mihomo 域名嗅探 (sniffer)，防止应用直连旧 Fake-IP (198.18.0.x) 或污染 DNS IP 时丢失真实域名导致握手失败。
    /// </summary>
    private static void ConfigureReliableSniffer(YamlMappingNode root)
    {
        var sniffer = new YamlMappingNode();
        SetScalar(sniffer, "enable", "true");
        SetScalar(sniffer, "force-dns-mapping", "true");
        SetScalar(sniffer, "parse-pure-ip", "true");
        SetScalar(sniffer, "override-destination", "true");

        var sniff = new YamlMappingNode();
        var http = new YamlMappingNode();
        SetNode(http, "ports", new YamlSequenceNode(new YamlScalarNode("80"), new YamlScalarNode("8080-8880")));
        SetScalar(http, "override-destination", "true");
        SetNode(sniff, "HTTP", http);

        var tls = new YamlMappingNode();
        SetNode(tls, "ports", new YamlSequenceNode(
            new YamlScalarNode("443"), new YamlScalarNode("8443"),
            new YamlScalarNode("2053"), new YamlScalarNode("2083"),
            new YamlScalarNode("2087"), new YamlScalarNode("2096")));
        SetNode(sniff, "TLS", tls);

        var quic = new YamlMappingNode();
        SetNode(quic, "ports", new YamlSequenceNode(
            new YamlScalarNode("443"), new YamlScalarNode("8443"),
            new YamlScalarNode("2053"), new YamlScalarNode("2083"),
            new YamlScalarNode("2087"), new YamlScalarNode("2096")));
        SetNode(sniff, "QUIC", quic);

        SetNode(sniffer, "sniff", sniff);
        SetNode(sniffer, "skip-domain", new YamlSequenceNode(
            new YamlScalarNode("Mijia Cloud"),
            new YamlScalarNode("+.push.apple.com")));

        SetNode(root, "sniffer", sniffer);
    }

    /// <summary>
    /// 为通过严格独占性校验的软件专属安装目录生成整目录 PROCESS-PATH-REGEX，
    /// 并为 MSIX 商店应用生成跨版本号家族正则（软件静默热更新或深层 node_modules 二进制首包即命中）。
    /// </summary>
    public static List<string> BuildExclusiveDirectoryRegexPatterns(
        AppBindingRecord app,
        IReadOnlyList<AppBindingRecord> allBindings,
        Func<AppBindingRecord, string> resolveTarget)
    {
        var patterns = new List<string>();
        if (app.HasSharedHostLimitation || string.IsNullOrWhiteSpace(app.InstallRoot))
            return patterns;

        var normRoot = WindowsAppDiscoveryService.NormalizeWinPath(app.InstallRoot).TrimEnd('\\');
        if (IsUnsafeContainerDirectory(normRoot))
            return patterns;

        var myTarget = resolveTarget(app);
        // 核查不存在其他不同策略的绑定软件落在该目录内或重叠
        bool hasConflictInRoot = allBindings.Any(other =>
        {
            if (string.Equals(other.Id, app.Id, StringComparison.OrdinalIgnoreCase)) return false;
            var otherTarget = resolveTarget(other);
            if (string.IsNullOrEmpty(otherTarget) || string.Equals(otherTarget, myTarget, StringComparison.OrdinalIgnoreCase))
                return false;
            var otherMain = WindowsAppDiscoveryService.NormalizeWinPath(other.PrimaryExePath);
            var otherRoot = WindowsAppDiscoveryService.NormalizeWinPath(other.InstallRoot).TrimEnd('\\');
            return otherMain.StartsWith(normRoot + "\\", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(otherRoot, normRoot, StringComparison.OrdinalIgnoreCase) ||
                   otherRoot.StartsWith(normRoot + "\\", StringComparison.OrdinalIgnoreCase);
        });
        if (hasConflictInRoot) return patterns;

        // 核查用户未显式排除该目录内部的任意成员
        bool hasRejectedInside = app.RejectedMemberPaths.Any(r =>
            WindowsAppDiscoveryService.NormalizeWinPath(r).StartsWith(normRoot + "\\", StringComparison.OrdinalIgnoreCase));
        if (hasRejectedInside) return patterns;

        // 1. 专属安装目录整目录正则（将 Regex.Escape 转义的空格还原，保持与 Go regexp 100% 兼容）
        string escRoot = Regex.Escape(normRoot).Replace(@"\ ", " ");
        patterns.Add($@"(?i)^{escRoot}\\.*");

        // 2. MSIX 跨版本号家族正则（例：...\WindowsApps\OpenAI.Codex_[0-9]+\.[^\\]+_2p2nqsd0c76g0\\.*）
        const string winAppsMarker = @"\WindowsApps\";
        int waIdx = normRoot.IndexOf(winAppsMarker, StringComparison.OrdinalIgnoreCase);
        if (waIdx >= 0 && !string.IsNullOrWhiteSpace(app.PackageFamilyName))
        {
            int lastUnderscore = app.PackageFamilyName.LastIndexOf('_');
            if (lastUnderscore > 0 && lastUnderscore < app.PackageFamilyName.Length - 1)
            {
                string pkgName = app.PackageFamilyName[..lastUnderscore];
                string pubId = app.PackageFamilyName[(lastUnderscore + 1)..];
                bool hasFamilyConflict = allBindings.Any(other =>
                    !string.Equals(other.Id, app.Id, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(other.PackageFamilyName, app.PackageFamilyName, StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(resolveTarget(other), myTarget, StringComparison.OrdinalIgnoreCase));
                if (!hasFamilyConflict)
                {
                    string waDir = normRoot[..(waIdx + winAppsMarker.Length - 1)];
                    string escWa = Regex.Escape(waDir).Replace(@"\ ", " ");
                    string escPkg = Regex.Escape(pkgName).Replace(@"\ ", " ");
                    string escPub = Regex.Escape(pubId);
                    patterns.Add($@"(?i)^{escWa}\\{escPkg}_[0-9]+\.[^\\]+_{escPub}\\.*");
                }
            }
        }

        return patterns;
    }

    private static bool IsUnsafeContainerDirectory(string normDir)
    {
        if (string.IsNullOrWhiteSpace(normDir) || normDir.Length <= 3 || normDir[1] != ':')
            return true;
        if (!SoftwareIdentityService.IsDedicatedInstallRoot(normDir))
            return true;

        var trimmed = normDir.TrimEnd('\\');
        var parts = trimmed.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        // 拒绝 C:\Users 或 C:\Users\<name>
        if (parts.Length <= 3 && parts.Length >= 2 && string.Equals(parts[1], "Users", StringComparison.OrdinalIgnoreCase))
            return true;
        // 拒绝通用容器目录自身
        var leaf = parts[^1];
        if (leaf.Equals("Desktop", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("Downloads", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("Documents", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("Temp", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("WindowsApps", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("AppData", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("Programs", StringComparison.OrdinalIgnoreCase) &&
            trimmed.EndsWith(@"\AppData\Local\Programs", StringComparison.OrdinalIgnoreCase))
            return true;
        if (trimmed.EndsWith(@"\AppData\Local", StringComparison.OrdinalIgnoreCase) ||
            trimmed.EndsWith(@"\AppData\Roaming", StringComparison.OrdinalIgnoreCase) ||
            trimmed.EndsWith(@"\AppData\LocalLow", StringComparison.OrdinalIgnoreCase))
            return true;
        // 拒绝独立语言运行时目录自身
        if (leaf.Equals("nodejs", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("node", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("python", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("EdgeWebView", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    private static void EnsureReliableTunDns(YamlMappingNode root, bool ipv6)
    {
        var dns = new YamlMappingNode();
        SetScalar(dns, "enable", "true");
        SetScalar(dns, "ipv6", ipv6 ? "true" : "false");
        SetScalar(dns, "enhanced-mode", "fake-ip");
        SetScalar(dns, "fake-ip-range", "198.18.0.1/16");
        SetNode(dns, "default-nameserver", new YamlSequenceNode(new YamlScalarNode("223.5.5.5"), new YamlScalarNode("119.29.29.29")));
        SetNode(dns, "proxy-server-nameserver", new YamlSequenceNode(
            new YamlScalarNode("223.5.5.5"),
            new YamlScalarNode("119.29.29.29"),
            new YamlScalarNode("https://doh.pub/dns-query")));
        SetNode(dns, "nameserver", new YamlSequenceNode(new YamlScalarNode("https://doh.pub/dns-query"), new YamlScalarNode("https://dns.alidns.com/dns-query")));
        SetNode(dns, "fake-ip-filter", new YamlSequenceNode(
            new YamlScalarNode("*.lan"),
            new YamlScalarNode("*.local"),
            new YamlScalarNode("+.msftconnecttest.com"),
            new YamlScalarNode("+.msftncsi.com"),
            new YamlScalarNode("localhost.ptlogin2.qq.com"),
            new YamlScalarNode("+.stun.*"),
            new YamlScalarNode("stun.*")));
        SetNode(root, "dns", dns);
    }

    private static string NormalizeTunStack(string? s) =>
        (s ?? "mixed").Trim().ToLowerInvariant() is "system" or "gvisor" or "mixed" ? (s ?? "mixed").Trim().ToLowerInvariant() : "mixed";

    private static T? FindChild<T>(YamlMappingNode map, string key) where T : YamlNode
    {
        foreach (var kv in map.Children)
            if (kv.Key is YamlScalarNode sk && string.Equals(sk.Value, key, StringComparison.OrdinalIgnoreCase) && kv.Value is T t)
                return t;
        return null;
    }

    private static string GetScalar(YamlMappingNode map, string key) =>
        FindChild<YamlScalarNode>(map, key)?.Value ?? "";

    private static void SetScalar(YamlMappingNode map, string key, string val) =>
        SetNode(map, key, new YamlScalarNode(val));

    private static void SetNode(YamlMappingNode map, string key, YamlNode val)
    {
        YamlNode? existing = null;
        foreach (var k in map.Children.Keys)
            if (k is YamlScalarNode sk && string.Equals(sk.Value, key, StringComparison.OrdinalIgnoreCase)) { existing = k; break; }
        if (existing != null) map.Children[existing] = val;
        else map.Add(new YamlScalarNode(key), val);
    }
}
