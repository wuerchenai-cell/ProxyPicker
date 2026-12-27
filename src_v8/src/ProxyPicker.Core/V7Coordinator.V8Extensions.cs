using System.Text.Json;
using ProxyPicker.Core.Apps;
using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;

namespace ProxyPicker.Core;

/// <summary>
/// ProxyPicker 8.0 自由多订阅分流扩展模块（与 V7Coordinator 同属单一协调器实例）：
/// - 彻底取消用途分类限制：任意软件直接选任意订阅/直连、独立国家/地区、固定节点/固定出口与自动换线条件；
/// - 同一订阅可同时为多款软件各自创建完全隔离的独立 RouteProfile 与 Mihomo select 组，切一款零干扰另一款；
/// - 支持首次多选软件后一次创建订阅并自动完成分配、行内一键换订阅、显式批量分配（含固定节点/保护冲突拦截）、
///   四段式分流模式切换、旧重复绑定策略冲突解决、T67-A14 分通道曲线读取、T67-L02 任意软件随开随关守望、
///   以及 T67-L05 原生图标安全白名单联动快捷方式生成。
/// </summary>
public sealed partial class V7Coordinator
{
    private static readonly JsonSerializerOptions CloneJsonOpt = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    /// <summary>T67-A14：读取真实分通道同时间轴实时吞吐曲线（与悬浮窗及后台监测器共用同一事实源）。</summary>
    public List<ChannelTimeSeriesPoint> GetChannelTimeSeries(int maxPoints = 90) =>
        _autoMonitor.GetChannelTimeSeries(maxPoints);

    /// <summary>
    /// 8.2 每 2.5 秒执行一次的超轻量实时父子进程树仲裁检测：
    /// 只有当新打开的 Tauri/WebView2/Node/CLI 子进程或软件退出导致 Signature 变化时才触发零停机热重载，
    /// 并立刻掐断刚抢先走入 DIRECT 的残留旧连接。
    /// </summary>
    internal async Task CheckAndApplyProcessTreeArbitrationTickAsync(CancellationToken ct)
    {
        if (!IsEngineLive()) return;
        var stateSnap = _v7Store.Load();
        if (stateSnap.AppBindings.Count == 0) return;

        var tree = SoftwareIdentityService.CaptureProcessTreeSnapshotSafe();
        var arb = SoftwareIdentityService.ArbitrateRuntimeChildProcesses(stateSnap, tree);
        if (string.Equals(arb.Signature, _lastArbitrationSignature, StringComparison.Ordinal))
            return;

        bool reloaded = false;
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!IsEngineLive()) return;
            var latestState = _v7Store.Load();
            var latestArb = SoftwareIdentityService.ArbitrateRuntimeChildProcesses(latestState, tree);
            if (string.Equals(latestArb.Signature, _lastArbitrationSignature, StringComparison.Ordinal))
                return;

            var rel = await CompileAndReloadLockedAsync(latestState, ct).ConfigureAwait(false);
            if (rel.Ok)
            {
                reloaded = true;
                var detail = latestArb.TotalDerivedCount > 0
                    ? $"当前动态托管：{string.Join("、", latestArb.SharedHostRules.Select(s => s.ExeName).Concat(latestArb.DedicatedChildRules.Select(d => d.ExeName)).Distinct().Take(5))}"
                    : "相关子进程已退出，已自动回收动态规则。";
                AppendActivity(latestState, "info", "app", "已随运行中子进程自动更新分流规则", detail);
                _v7Store.Save(latestState);
                StateChanged?.Invoke();
            }
        }
        finally { _opLock.Release(); }

        if (reloaded)
        {
            await FlushResidualDirectConnectionsForBoundProxyAppsAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// 自动掐断已绑定代理软件（含独占目录与动态仲裁共享宿主）残留的公网 DIRECT 旧连接：
    /// 绝不关闭未选软件（如夸克等）的直连连接，绝不关闭局域网连接，绝不关闭已走代理的长连接。
    /// </summary>
    public async Task<int> FlushResidualDirectConnectionsForBoundProxyAppsAsync(CancellationToken ct = default)
    {
        if (!IsEngineLive()) return 0;
        var state = _v7Store.Load();
        bool isGlobalDirect = state.Preferences.ScopeMode == ScopeMode.DirectAllRemaining;
        var routeById = state.Routes.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);

        var proxyApps = state.AppBindings
            .Where(a => a.Enabled && !a.DirectOverride && !string.IsNullOrWhiteSpace(a.RouteId))
            .Where(a => !isGlobalDirect || a.ProtectFromGlobal || (routeById.TryGetValue(a.RouteId, out var rr) && rr.IsFixedExit))
            .ToList();
        if (proxyApps.Count == 0) return 0;

        var exactPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rootPrefixes = new List<string>();
        var proxyAppIds = new HashSet<string>(proxyApps.Select(a => a.Id), StringComparer.OrdinalIgnoreCase);

        foreach (var app in proxyApps)
        {
            if (!string.IsNullOrEmpty(app.PrimaryExePath))
                exactPaths.Add(WindowsAppDiscoveryService.NormalizeWinPath(app.PrimaryExePath));
            foreach (var m in app.Members)
            {
                if (m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed or MemberConfidence.SharedHostLimited)
                    exactPaths.Add(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath));
            }
            if (!app.HasSharedHostLimitation && SoftwareIdentityService.IsDedicatedInstallRoot(app.InstallRoot))
            {
                var nr = WindowsAppDiscoveryService.NormalizeWinPath(app.InstallRoot).TrimEnd('\\');
                if (!string.IsNullOrEmpty(nr)) rootPrefixes.Add(nr + "\\");
            }
        }

        var arb = _latestArbitrationSnapshot;
        if (arb != null)
        {
            foreach (var d in arb.DedicatedChildRules)
                if (proxyAppIds.Contains(d.OwnerAppId)) exactPaths.Add(WindowsAppDiscoveryService.NormalizeWinPath(d.FullPath));
            foreach (var sh in arb.SharedHostRules)
                if (proxyAppIds.Contains(sh.WinnerAppId)) exactPaths.Add(WindowsAppDiscoveryService.NormalizeWinPath(sh.FullPath));
        }

        var (_, _, conns) = await _mihomo.GetConnectionsAsync(ct).ConfigureAwait(false);
        var staleIds = new List<string>();
        foreach (var c in conns)
        {
            if (string.IsNullOrEmpty(c.Id)) continue;
            bool isDirect = c.Chains.Any(ch => string.Equals(ch, "DIRECT", StringComparison.OrdinalIgnoreCase));
            if (!isDirect) continue;
            if (IsPrivateOrLanDestination(c.DestinationIp)) continue;

            var cp = WindowsAppDiscoveryService.NormalizeWinPath(c.ProcessPath);
            if (string.IsNullOrEmpty(cp)) continue;

            bool matched = exactPaths.Contains(cp) || rootPrefixes.Any(pref => cp.StartsWith(pref, StringComparison.OrdinalIgnoreCase));
            if (matched) staleIds.Add(c.Id);
        }

        if (staleIds.Count == 0) return 0;
        var res = await CloseSelectedConnectionsAsync(staleIds, ct).ConfigureAwait(false);
        return res.Ok ? staleIds.Count : 0;
    }

    private static bool IsPrivateOrLanDestination(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return false;
        if (!System.Net.IPAddress.TryParse(ip.Trim(), out var addr)) return false;
        if (System.Net.IPAddress.IsLoopback(addr)) return true;
        var b = addr.GetAddressBytes();
        if (b.Length == 4)
        {
            if (b[0] == 10 || b[0] == 127) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 169 && b[1] == 254) return true;
        }
        return false;
    }

    /// <summary>
    /// 8.1 运行期父子进程树 + 真实连接自学习发现入口：
    /// 同专属目录新增联网 exe 自动纳入并热重载；跨目录由主进程唤起的子进程进入 PendingMembers 待用户一键确认。
    /// </summary>
    internal async Task ProcessRuntimeDiscoveredMembersAsync(IReadOnlyList<LiveConnectionItem> conns, CancellationToken ct)
    {
        if (conns.Count == 0) return;
        var tree = SoftwareIdentityService.CaptureProcessTreeSnapshotSafe();

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var discovered = SoftwareIdentityService.DiscoverRuntimeLinkedMembers(state, conns, tree);
            if (discovered.AutoAddedCount == 0 && discovered.NewPendingCount == 0) return;

            if (discovered.AutoAddedCount > 0 && IsEngineLive())
            {
                await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
            }

            if (discovered.AutoAddedCount > 0)
            {
                AppendActivity(state, "info", "app",
                    $"运行期已自动补齐 {discovered.AutoAddedCount} 个专属联网组件",
                    string.Join("；", discovered.Summaries.Take(4)));
            }
            if (discovered.NewPendingCount > 0)
            {
                AppendActivity(state, "warn", "app",
                    $"发现 {discovered.NewPendingCount} 个待确认关联组件（可一键纳入）",
                    string.Join("；", discovered.Summaries.Take(4)));
            }

            _v7Store.Save(state, commitLastKnownGood: discovered.AutoAddedCount > 0);
            StateChanged?.Invoke();
        }
        finally { _opLock.Release(); }
    }

    /// <summary>记录启动极速验活结果（不擅自改变锁定/固定出口选择）。</summary>
    internal async Task RecordBootHealthResultAsync(string routeId, string nodeId, int delayMs, bool alive, string errorNote, CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var route = state.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase));
            if (route != null)
            {
                route.LastDelayMs = delayMs;
                route.LastCheckError = errorNote;
                route.LastAttemptAtUtc = DateTime.UtcNow;
            }
            if (!string.IsNullOrEmpty(nodeId))
            {
                var node = state.Sources.SelectMany(s => s.Nodes).FirstOrDefault(n => string.Equals(n.NodeId, nodeId, StringComparison.OrdinalIgnoreCase));
                if (node != null)
                {
                    node.LastDelayMs = delayMs;
                    node.Alive = alive;
                    node.LastCheckedAtUtc = DateTime.UtcNow;
                }
            }
            _v7Store.Save(state);
            StateChanged?.Invoke();
        }
        finally { _opLock.Release(); }
    }

    /// <summary>
    /// 8.1 一键将指定非锁定/非固定线路切换至允许边界内延迟最低的可用真实节点（零重载 REST 切换，绝不打断其他软件）。
    /// </summary>
    public async Task<OperationResult> SwitchRouteToFastestHealthyNodeAsync(string routeId, CancellationToken ct = default)
    {
        if (!IsEngineLive() || _activeCompiled == null)
            return OperationResult.Fail("请先建立连接后再测速择优。");

        var state = _v7Store.Load();
        var route = state.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase));
        if (route == null) return OperationResult.Fail("未找到该线路。");
        if (route.IsFixedExit || route.SwitchMode == AutoSwitchMode.Locked || route.PoolMode == CandidatePoolMode.ManualLock)
            return OperationResult.Fail("该线路为固定出口或锁定节点模式，已拒绝自动换节点。如需更换请手动选择节点。");
        if (!_activeCompiled.RouteHealth.TryGetValue(route.Id, out var rh) || !rh.Healthy)
            return OperationResult.Fail("该线路当前未处于健康监听状态。");

        var delayUrl = string.IsNullOrWhiteSpace(state.Preferences.DelayTestUrl) ? "https://www.gstatic.com/generate_204" : state.Preferences.DelayTestUrl.Trim();
        int timeoutMs = Math.Clamp(state.Preferences.DelayTestTimeoutMs, 1000, 5000);
        var nodeById = state.Sources.Where(s => s.Enabled).SelectMany(s => s.Nodes)
            .ToDictionary(n => n.NodeId, StringComparer.OrdinalIgnoreCase);

        var candidates = LiveAutoSwitchMonitor.SelectRegionDiverseCandidates(
            rh.CandidateRuntimeProxies
                .Select(p =>
                {
                    _activeCompiled.RuntimeNameToNodeId.TryGetValue(p, out var nid);
                    nodeById.TryGetValue(nid ?? "", out var nr);
                    return (Runtime: p, NodeId: nid ?? "", Node: nr);
                })
                .Where(x => !string.IsNullOrEmpty(x.NodeId) && !RegionClassifier.IsInformationalBannerNode(x.Node?.DisplayName)),
            x => x.Node?.EffectiveRegionCode ?? "",
            maxCount: 18);

        if (candidates.Count == 0)
            return OperationResult.Fail("当前边界内没有可测速的真实候选节点。");

        var tasks = candidates.Select(async c =>
        {
            int ms = await _mihomo.MeasureProxyDelayAsync(c.Runtime, delayUrl, timeoutMs, ct).ConfigureAwait(false);
            return (c.NodeId, Name: c.Node?.DisplayName ?? c.NodeId, Delay: ms);
        }).ToList();
        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        var best = results.Where(r => r.Delay > 0).OrderBy(r => r.Delay).FirstOrDefault();
        if (best.Delay <= 0)
            return OperationResult.Fail("当前边界内所有候选节点均超时无响应，请检查网络或更新订阅。");

        return await SelectRouteNodeAsync(
            route.Id,
            best.NodeId,
            lockManual: false,
            lockMinutes: null,
            triggerType: "ManualFastest",
            reasonSummary: $"已一键测速并切换至最快可用节点「{best.Name}」({best.Delay} ms)",
            ct: ct).ConfigureAwait(false);
    }

    /// <summary>
    /// 8.1 一键刷新指定软件的旧连接（仅关闭属于该软件已确认成员、独占目录或独占策略组的连接 ID，绝不触碰任何其他软件长连接）。
    /// </summary>
    public async Task<OperationResult> CloseAppStaleConnectionsAsync(string appId, bool onlyDirectOrMixed = false, CancellationToken ct = default, bool includeStaleNodeInGroup = false)
    {
        if (!IsEngineLive())
            return OperationResult.Fail("当前尚未连接，无需刷新连接。");

        var state = _v7Store.Load();
        var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
        if (app == null) return OperationResult.Fail("未找到该软件。");

        var paths = new HashSet<string>(
            app.Members
                .Where(m => m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed or MemberConfidence.SharedHostLimited)
                .Select(m => WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath)),
            StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrEmpty(app.PrimaryExePath))
            paths.Add(WindowsAppDiscoveryService.NormalizeWinPath(app.PrimaryExePath));

        string rootPrefix = !app.HasSharedHostLimitation && SoftwareIdentityService.IsDedicatedInstallRoot(app.InstallRoot)
            ? WindowsAppDiscoveryService.NormalizeWinPath(app.InstallRoot).TrimEnd('\\') + "\\"
            : "";

        var (_, _, conns) = await _mihomo.GetConnectionsAsync(ct).ConfigureAwait(false);
        RouteCompileHealth? rh = null;
        var routeGroup = _activeCompiled != null && !string.IsNullOrEmpty(app.RouteId) && _activeCompiled.RouteHealth.TryGetValue(app.RouteId, out rh)
            ? rh.GroupName
            : "";
        var expectedLeaf = rh?.SelectedRuntimeProxy ?? "";
        var exclusiveGroups = BuildExclusiveGroupByAppId(state);
        exclusiveGroups.TryGetValue(app.Id, out var exGrp);

        var targetIds = conns
            .Where(c =>
            {
                if (string.IsNullOrEmpty(c.Id)) return false;
                var cp = WindowsAppDiscoveryService.NormalizeWinPath(c.ProcessPath);
                return paths.Contains(cp) ||
                       (!string.IsNullOrEmpty(rootPrefix) && cp.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)) ||
                       (!string.IsNullOrEmpty(exGrp) && c.Chains.Any(ch => string.Equals(ch, exGrp, StringComparison.OrdinalIgnoreCase)));
            })
            .Where(c =>
            {
                if (!onlyDirectOrMixed) return true;
                bool isDirect = c.Chains.Any(ch => string.Equals(ch, "DIRECT", StringComparison.OrdinalIgnoreCase));
                bool wrongGroup = !app.DirectOverride && !string.IsNullOrEmpty(routeGroup) &&
                                  !c.Chains.Any(ch => string.Equals(ch, routeGroup, StringComparison.OrdinalIgnoreCase));
                bool staleLeafInGroup = includeStaleNodeInGroup &&
                                        !app.DirectOverride &&
                                        !string.IsNullOrEmpty(routeGroup) &&
                                        !string.IsNullOrEmpty(expectedLeaf) &&
                                        c.Chains.Any(ch => string.Equals(ch, routeGroup, StringComparison.OrdinalIgnoreCase)) &&
                                        !c.Chains.Any(ch => string.Equals(ch, expectedLeaf, StringComparison.OrdinalIgnoreCase));
                return isDirect || wrongGroup || staleLeafInGroup;
            })
            .Select(c => c.Id)
            .Distinct()
            .ToList();

        if (targetIds.Count == 0)
            return OperationResult.Success($"「{app.DisplayName}」当前没有需要刷新的{(onlyDirectOrMixed ? "旧/异常" : "活跃")}连接。", new { closed = 0 });

        var res = await CloseSelectedConnectionsAsync(targetIds, ct).ConfigureAwait(false);
        AppendActivity(state, res.Ok ? "info" : "warn", "connection",
            $"已刷新「{app.DisplayName}」的 {targetIds.Count} 条连接",
            "仅作用于该软件，其他软件的长连接未受影响。", appId: app.Id);
        _v7Store.Save(state);
        StateChanged?.Invoke();
        return res;
    }

    /// <summary>
    /// 8.1 单软件一键「为什么打不开」真实验证诊断（5 维核查：程序成员 / 生效规则 / 节点延迟 / 可选实测出口 / 实时连接与环境干扰）。
    /// </summary>
    public async Task<AppDiagnosticReport> DiagnoseAppConnectivityAsync(string appId, bool includeExitProbe = false, CancellationToken ct = default)
    {
        var state = _v7Store.Load();
        var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
        if (app == null)
        {
            return new AppDiagnosticReport
            {
                AppId = appId,
                OverallStatus = "error",
                Summary = "未找到该软件记录。"
            };
        }

        var report = new AppDiagnosticReport
        {
            AppId = app.Id,
            AppName = app.DisplayName,
            PendingMemberCount = app.PendingMembers.Count
        };

        // 维度 1：程序与成员完整性
        int missingCount = app.Members.Count(m => !File.Exists(m.FullPath));
        bool primaryExists = File.Exists(app.PrimaryExePath);
        if (!primaryExists)
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "程序与伴随组件",
                Status = "error",
                Detail = $"主程序路径已不存在（{app.PrimaryExeName}），软件可能已升级换目录或卸载。"
            });
        }
        else if (app.PendingMembers.Count > 0)
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "程序与伴随组件",
                Status = "warn",
                Detail = $"已纳入 {app.Members.Count} 个组件，另发现 {app.PendingMembers.Count} 个由该软件唤起的未纳入联网组件。",
                ActionKey = "review_pending",
                ActionLabel = "去下方确认组件"
            });
        }
        else
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "程序与伴随组件",
                Status = missingCount > 0 ? "warn" : "ok",
                Detail = missingCount > 0
                    ? $"主程序正常，另有 {missingCount} 个历史组件路径已失效（不影响当前主入口）。"
                    : $"主程序与全部 {app.Members.Count} 个已确认专属组件均存在且有效。"
            });
        }

        // 维度 2：生效规则与分流模式
        var route = !app.DirectOverride && !string.IsNullOrWhiteSpace(app.RouteId)
            ? state.Routes.FirstOrDefault(r => string.Equals(r.Id, app.RouteId, StringComparison.OrdinalIgnoreCase))
            : null;
        bool isGlobalOverride = state.Preferences.ScopeMode is ScopeMode.ProxyAllRemaining or ScopeMode.DirectAllRemaining &&
                                !app.ProtectFromGlobal && !(route?.IsFixedExit == true);

        if (!IsEngineLive())
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "生效规则与接管",
                Status = "warn",
                Detail = "ProxyPicker 当前尚未连接，此软件正直接使用系统原网络。",
                ActionKey = "connect_now",
                ActionLabel = "先点击一键连接"
            });
        }
        else if (isGlobalOverride)
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "生效规则与接管",
                Status = "warn",
                Detail = $"当前为全局模式且该软件未开启「防全局覆盖」保护，正跟随全局（{(state.Preferences.ScopeMode == ScopeMode.ProxyAllRemaining ? "全局代理" : "全局直连")}）。"
            });
        }
        else if (app.DirectOverride)
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "生效规则与接管",
                Status = "ok",
                Detail = "已按您的设置设为直连（不经代理节点）。"
            });
        }
        else if (route == null || _activeCompiled == null || !_activeCompiled.RouteHealth.TryGetValue(route.Id, out var rh) || !rh.Healthy)
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "生效规则与接管",
                Status = "error",
                Detail = route == null ? "绑定的订阅或策略不存在，新连接已被暂停保护。" : (route.RuntimeHealthReason.Length > 0 ? route.RuntimeHealthReason : "对应线路当前不可用，新连接已暂停保护。")
            });
        }
        else
        {
            int ruleCount = _activeCompiled.EffectiveRules.Count(r => r.Source.Contains(app.DisplayName, StringComparison.OrdinalIgnoreCase));
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "生效规则与接管",
                Status = "ok",
                Detail = $"已下发 {ruleCount} 条专属路径规则 → 策略组「{route.Name}」。"
            });
        }

        // 维度 3：当前实际节点延迟实测
        if (IsEngineLive() && route != null && _activeCompiled != null && _activeCompiled.RouteHealth.TryGetValue(route.Id, out var routeHealth) && routeHealth.Healthy)
        {
            var curNodeId = !string.IsNullOrEmpty(route.CurrentNodeId)
                ? route.CurrentNodeId
                : (_activeCompiled.RuntimeNameToNodeId.TryGetValue(routeHealth.SelectedRuntimeProxy, out var mapped) ? mapped : "");
            var curNode = state.Sources.SelectMany(s => s.Nodes).FirstOrDefault(n => string.Equals(n.NodeId, curNodeId, StringComparison.OrdinalIgnoreCase));
            string curName = curNode?.DisplayName ?? routeHealth.SelectedRuntimeProxy;
            string curRuntime = _activeCompiled.NodeIdToRuntimeName.TryGetValue(curNodeId, out var rn) ? rn : routeHealth.SelectedRuntimeProxy;
            report.CurrentNodeName = curName;

            var delayUrl = string.IsNullOrWhiteSpace(state.Preferences.DelayTestUrl) ? "https://www.gstatic.com/generate_204" : state.Preferences.DelayTestUrl.Trim();
            int ms = await _mihomo.MeasureProxyDelayAsync(curRuntime, delayUrl, 3500, ct).ConfigureAwait(false);
            report.CurrentNodeDelayMs = ms;

            if (ms > 0)
            {
                bool isBanner = RegionClassifier.IsInformationalBannerNode(curName);
                report.Checks.Add(new AppDiagnosticCheckItem
                {
                    Title = "当前节点连通性",
                    Status = isBanner ? "warn" : "ok",
                    Detail = isBanner
                        ? $"当前节点「{curName}」疑似订阅信息占位项（{ms} ms），建议切换真实节点。"
                        : $"实测节点「{curName}」延迟 {ms} ms，可达。"
                });
            }
            else
            {
                bool canAutoSwitch = !route.IsFixedExit && route.SwitchMode != AutoSwitchMode.Locked && route.PoolMode != CandidatePoolMode.ManualLock;
                report.Checks.Add(new AppDiagnosticCheckItem
                {
                    Title = "当前节点连通性",
                    Status = "error",
                    Detail = $"实测节点「{curName}」超时无响应（不可用）。",
                    ActionKey = canAutoSwitch ? "switch_fastest" : "",
                    ActionLabel = canAutoSwitch ? "一键切到最快可用节点" : ""
                });
            }

            // 维度 4：可选实测真实公网出口 IP
            if (includeExitProbe)
            {
                var probe = await ProbeRouteExitAsync(route.Id, ct).ConfigureAwait(false);
                if (probe.Ok)
                {
                    report.VerifiedExitIp = probe.ExitIp;
                    report.VerifiedExitRegion = !string.IsNullOrWhiteSpace(probe.CountryCode) ? probe.CountryCode : probe.Country;
                    report.Checks.Add(new AppDiagnosticCheckItem
                    {
                        Title = "公网出口实测",
                        Status = "ok",
                        Detail = $"出口 {probe.ExitIp}（{report.VerifiedExitRegion} · {probe.Org}），延迟 {probe.DelayMs} ms。"
                    });
                }
                else
                {
                    report.Checks.Add(new AppDiagnosticCheckItem
                    {
                        Title = "公网出口实测",
                        Status = "error",
                        Detail = $"出口探测失败：{probe.Error}"
                    });
                }
            }
        }

        // 维度 5：实时连接走向与系统环境干扰核查
        RefreshExternalEnvConflictCacheIfNeeded(EffectiveMixedPort, force: true);
        if (!string.IsNullOrEmpty(_cachedExternalTun))
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "系统环境干扰",
                Status = "error",
                Detail = $"检测到外部活跃虚拟网卡：{_cachedExternalTun}，可能与 ProxyPicker 抢占路由。"
            });
        }
        else if (!string.IsNullOrEmpty(_cachedExternalProxy))
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "系统环境干扰",
                Status = "error",
                Detail = _cachedExternalProxy,
                ActionKey = _cachedExternalProxyStale ? "clear_stale_proxy" : "",
                ActionLabel = _cachedExternalProxyStale ? "一键清理残留死代理" : ""
            });
        }
        else
        {
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "系统环境干扰",
                Status = "ok",
                Detail = "未检测到第三方 TUN 虚拟网卡或外部系统代理冲突。"
            });
        }

        if (IsEngineLive())
        {
            var memberPaths = new HashSet<string>(
                app.Members
                    .Where(m => m.Confidence is MemberConfidence.ConfirmedPrimary or MemberConfidence.ConfirmedCompanion or MemberConfidence.UserConfirmed or MemberConfidence.SharedHostLimited)
                    .Select(m => WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath)),
                StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(app.PrimaryExePath))
                memberPaths.Add(WindowsAppDiscoveryService.NormalizeWinPath(app.PrimaryExePath));

            var (_, _, conns) = await _mihomo.GetConnectionsAsync(ct).ConfigureAwait(false);
            foreach (var c in conns)
            {
                if (!memberPaths.Contains(WindowsAppDiscoveryService.NormalizeWinPath(c.ProcessPath))) continue;
                if (c.Chains.Any(ch => string.Equals(ch, "REJECT", StringComparison.OrdinalIgnoreCase)))
                    report.ActiveRejectConnections++;
                else if (c.Chains.Any(ch => string.Equals(ch, "DIRECT", StringComparison.OrdinalIgnoreCase)))
                    report.ActiveDirectConnections++;
                else
                    report.ActiveProxyConnections++;
            }

            bool hasUnexpectedDirect = !app.DirectOverride && report.ActiveDirectConnections > 0;
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "实时连接走向",
                Status = report.ActiveRejectConnections > 0 ? "error" : (hasUnexpectedDirect ? "warn" : "ok"),
                Detail = $"当前代理 {report.ActiveProxyConnections} 条 / 直连 {report.ActiveDirectConnections} 条 / 阻断 {report.ActiveRejectConnections} 条。" +
                         (hasUnexpectedDirect ? " 检测到旧直连连接仍在维持，建议刷新此软件旧连接。" : ""),
                ActionKey = (hasUnexpectedDirect || report.ActiveRejectConnections > 0) ? "close_stale" : "",
                ActionLabel = (hasUnexpectedDirect || report.ActiveRejectConnections > 0) ? "刷新此软件旧连接" : ""
            });

            // 8.2 动态扩展覆盖透明展示（整目录正则 + 运行期动态托管子进程如 WebView2 / Node）
            int regexCount = _activeCompiled?.EffectiveRules.Count(r =>
                r.Source.Contains(app.DisplayName, StringComparison.OrdinalIgnoreCase) &&
                r.Expression.StartsWith("PROCESS-PATH-REGEX,", StringComparison.OrdinalIgnoreCase)) ?? 0;
            var arb = _latestArbitrationSnapshot;
            var hostedNames = new List<string>();
            if (arb != null)
            {
                hostedNames.AddRange(arb.DedicatedChildRules
                    .Where(d => string.Equals(d.OwnerAppId, app.Id, StringComparison.OrdinalIgnoreCase))
                    .Select(d => d.ExeName));
                hostedNames.AddRange(arb.SharedHostRules
                    .Where(s => string.Equals(s.WinnerAppId, app.Id, StringComparison.OrdinalIgnoreCase) ||
                                s.MatchedOwnerNames.Contains(app.DisplayName, StringComparer.OrdinalIgnoreCase))
                    .Select(s => $"{s.ExeName}(国内直连保护)"));
            }
            report.Checks.Add(new AppDiagnosticCheckItem
            {
                Title = "通用扩展覆盖",
                Status = "ok",
                Detail = $"整目录/家族正则 {regexCount} 条 · 动态托管子进程 {hostedNames.Count} 项" +
                         (hostedNames.Count > 0 ? $"（{string.Join("、", hostedNames.Distinct())}）" : "。")
            });
        }

        if (report.Checks.Any(c => c.Status == "error"))
        {
            report.OverallStatus = "error";
            report.Summary = report.Checks.First(c => c.Status == "error").Detail;
        }
        else if (report.Checks.Any(c => c.Status == "warn"))
        {
            report.OverallStatus = "warn";
            report.Summary = report.Checks.First(c => c.Status == "warn").Detail;
        }
        else
        {
            report.OverallStatus = "ok";
            report.Summary = "所有核查项均正常；若软件页面仍打不开，可尝试点击「刷新此软件连接」重建长连接。";
        }

        return report;
    }

    /// <summary>
    /// 8.0 核心「选一次软件，直接分配任意订阅或直连」入口（支持首次多选批量添加与日常单软件添加）：
    /// - 绝不猜用途、绝不按首个节点强猜国家地区；默认不限地区 + 故障时切换，由用户随时按需调整。
    /// </summary>
    public async Task<OperationResult> AssignAppToSourceAsync(
        string exeOrLnkPath,
        string? displayName,
        string? sourceId,
        string? aumid = null,
        RegionConstraintMode regionMode = RegionConstraintMode.Any,
        List<string>? allowedRegions = null,
        AutoSwitchMode switchMode = AutoSwitchMode.FaultOnly,
        string? pinnedNodeId = null,
        bool protectFromGlobal = false,
        string catalogSource = "Catalog",
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(exeOrLnkPath))
            return OperationResult.Fail("请选择有效的软件入口或程序文件");

        var candidate = _softwareService.CreateOrRefreshBindingFromPath(exeOrLnkPath, displayName, "", catalogSource, aumid);
        if (!RuntimeConfigCompiler.TryNormalizeProcessPath(candidate.PrimaryExePath, out _, out var pathErr))
            return OperationResult.Fail("路径不受支持", pathErr);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            bool isDirect = string.IsNullOrWhiteSpace(sourceId);
            SourceRecord? targetSrc = null;
            if (!isDirect)
            {
                targetSrc = state.Sources.FirstOrDefault(s => string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase));
                if (targetSrc == null || !targetSrc.Enabled)
                    return OperationResult.Fail("所选订阅不存在或已停用");
                if (switchMode == AutoSwitchMode.Locked && string.IsNullOrWhiteSpace(pinnedNodeId) && targetSrc.Nodes.Count > 1)
                    return OperationResult.Fail("选择固定节点时，请明确指定该订阅内的一个节点。");
            }

            var existing = FindExistingBindingForCandidate(state.AppBindings, candidate);
            AppBindingRecord binding;
            if (existing != null)
            {
                MergeDiscoveredIdentityIntoExisting(existing, candidate);
                existing.Enabled = true;
                existing.Hidden = false;
                existing.ProtectFromGlobal = protectFromGlobal;
                existing.UseCount++;
                existing.LastUsedAtUtc = DateTime.UtcNow;
                existing.UpdatedAtUtc = DateTime.UtcNow;
                binding = existing;
            }
            else
            {
                candidate.ManualSortOrder = state.AppBindings.Count;
                candidate.ProtectFromGlobal = protectFromGlobal;
                candidate.UseCount = 1;
                candidate.LastUsedAtUtc = DateTime.UtcNow;
                state.AppBindings.Add(candidate);
                binding = candidate;
            }

            if (isDirect)
            {
                RemoveOwnedRouteIfExclusive(state, binding);
                binding.RouteId = "";
                binding.DirectOverride = true;
            }
            else
            {
                binding.DirectOverride = false;
                var route = EnsureDedicatedRouteForApp(state, binding, targetSrc!, regionMode, allowedRegions, switchMode, pinnedNodeId);
                binding.RouteId = route.Id;
            }

            // 同步执行旧重复记录检测，绝不允许冲突路径进入编译
            var (_, dupConflicts) = SoftwareIdentityService.AnalyzeAndDeduplicateBindings(state);
            if (dupConflicts.Count > 0)
                return OperationResult.Fail("检测到同软件存在策略冲突的旧记录，请先确认保留哪份分配。");

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("应用分配未通过内核预检（原配置未改动）", rel.Detail);
            }

            var targetLabel = isDirect ? "直连" : targetSrc!.Name;
            AppendActivity(state, "success", "app",
                $"{binding.DisplayName} → {targetLabel}",
                $"已自动纳入 {binding.Members.Count} 个专属程序成员；独立选择组不影响其他软件。",
                appId: binding.Id, routeId: binding.RouteId);
            RecomputeIdlePhase(state);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            if (!isDirect && IsEngineLive())
                _ = FlushResidualDirectConnectionsForBoundProxyAppsAsync(CancellationToken.None);
            return OperationResult.Success($"已将「{binding.DisplayName}」设为 {targetLabel}", binding);
        }
        finally { _opLock.Release(); }
    }

    /// <summary>8.0 自由编辑单款软件的完整策略（订阅/直连、国家地区、固定节点/备选池/自动切换、固定出口核对、UDP、前置、保护与随开随关）。</summary>
    public async Task<OperationResult> UpdateAppFreePolicyAsync(
        string appId,
        string? sourceId,
        bool directOverride,
        RegionConstraintMode regionMode,
        List<string>? allowedRegions,
        AutoSwitchMode switchMode,
        string? pinnedNodeId,
        CandidatePoolMode poolMode = CandidatePoolMode.AllAllowed,
        List<string>? candidateNodeIds = null,
        bool protectFromGlobal = false,
        bool isFixedExit = false,
        string? expectedExitIp = null,
        bool allowUdp = true,
        FrontHopMode frontHopMode = FrontHopMode.Direct,
        string? frontHopNodeId = null,
        bool followAppAutoConnect = false,
        bool followAppAutoDisconnect = false,
        double baselineMBps = 8.0,
        bool allowActiveProbe = false,
        double dailyProbeBudgetMiB = 10.0,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (app == null) return OperationResult.Fail("未找到该软件记录");

            app.ProtectFromGlobal = protectFromGlobal;
            app.FollowAppAutoConnect = followAppAutoConnect;
            app.FollowAppAutoDisconnect = followAppAutoDisconnect;
            app.UpdatedAtUtc = DateTime.UtcNow;

            bool policyTargetChanged = false;
            if (directOverride || string.IsNullOrWhiteSpace(sourceId))
            {
                RemoveOwnedRouteIfExclusive(state, app);
                app.DirectOverride = true;
                app.RouteId = "";
            }
            else
            {
                var src = state.Sources.FirstOrDefault(s => string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase));
                if (src == null || !src.Enabled)
                    return OperationResult.Fail("所选订阅不可用，请先恢复或选择其他订阅。");

                var oldRoute = state.Routes.FirstOrDefault(r => string.Equals(r.Id, app.RouteId, StringComparison.OrdinalIgnoreCase));
                var oldSourceId = oldRoute?.AllowedSourceIds.FirstOrDefault() ?? "";
                var oldRegionMode = oldRoute?.RegionMode ?? RegionConstraintMode.Any;
                var oldRegions = oldRoute?.AllowedRegions.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList() ?? new List<string>();
                var oldNodeId = oldRoute?.CurrentNodeId ?? "";
                bool changedSource = !string.IsNullOrEmpty(oldSourceId) && !string.Equals(oldSourceId, src.Id, StringComparison.OrdinalIgnoreCase);

                // 跨订阅且固定节点：强制校验所选节点真实属于目标订阅，绝不按同名节点盲猜！
                if (switchMode == AutoSwitchMode.Locked)
                {
                    var validNode = !string.IsNullOrWhiteSpace(pinnedNodeId)
                        ? src.Nodes.FirstOrDefault(n => string.Equals(n.NodeId, pinnedNodeId, StringComparison.OrdinalIgnoreCase))
                        : (!changedSource && src.Nodes.Count == 1 ? src.Nodes[0] : null);
                    if (validNode == null)
                        return OperationResult.Fail(changedSource
                            ? $"更换至「{src.Name}」后需重新选择此订阅内的具体固定节点（同名节点不可跨订阅自动替代）。"
                            : "锁定节点模式下请选择此订阅内的有效节点。");
                    pinnedNodeId = validNode.NodeId;
                }

                app.DirectOverride = false;
                var route = EnsureDedicatedRouteForApp(state, app, src, regionMode, allowedRegions, switchMode, pinnedNodeId);
                var newRegions = route.AllowedRegions.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
                policyTargetChanged = changedSource ||
                                      oldRegionMode != route.RegionMode ||
                                      !oldRegions.SequenceEqual(newRegions, StringComparer.OrdinalIgnoreCase) ||
                                      !string.Equals(oldNodeId, route.CurrentNodeId, StringComparison.OrdinalIgnoreCase);
                route.PoolMode = switchMode == AutoSwitchMode.Locked ? CandidatePoolMode.ManualLock : poolMode;
                route.CandidateNodeIds = (candidateNodeIds ?? new List<string>())
                    .Where(id => src.Nodes.Any(n => string.Equals(n.NodeId, id, StringComparison.OrdinalIgnoreCase)))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();
                route.IsFixedExit = isFixedExit;
                route.ExpectedExitIp = (expectedExitIp ?? "").Trim();
                route.RequireExpectedExitMatch = isFixedExit && !string.IsNullOrWhiteSpace(route.ExpectedExitIp);
                route.AllowUdp = allowUdp;
                route.FrontHopMode = frontHopMode;
                route.FixedFrontHopNodeId = frontHopNodeId ?? "";
                route.BaselineMBps = Math.Clamp(baselineMBps, 0.2, 500.0);
                route.AllowActiveThroughputProbe = allowActiveProbe;
                route.DailyProbeBudgetMiB = Math.Clamp(dailyProbeBudgetMiB, 1.0, 2000.0);
                app.RouteId = route.Id;
            }

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("修改软件策略未通过内核预检（原配置未改动）", rel.Detail);
            }

            var routeLabel = app.DirectOverride
                ? "直连"
                : state.Sources.FirstOrDefault(s => string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase))?.Name ?? "订阅";
            AppendActivity(state, "success", "app", $"已更新 {app.DisplayName} → {routeLabel}", "仅影响该软件后续新连接，其他软件与长连接不变。", appId: app.Id, routeId: app.RouteId);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            if (!app.DirectOverride && IsEngineLive())
            {
                _ = FlushResidualDirectConnectionsForBoundProxyAppsAsync(CancellationToken.None);
                if (policyTargetChanged)
                    _ = CloseAppStaleConnectionsAsync(app.Id, onlyDirectOrMixed: true, CancellationToken.None, includeStaleNodeInGroup: true);
            }
            return OperationResult.Success($"已保存「{app.DisplayName}」的分流设置");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>8.0 显式批量修改多款软件订阅（保留原地区和自动条件；遇到固定节点或全局保护冲突先拦下提示，绝不静默清空保护）。</summary>
    public async Task<OperationResult> BulkAssignAppsToSourceAsync(
        IEnumerable<string> appIds,
        string? targetSourceId,
        CancellationToken ct = default)
    {
        var ids = appIds.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (ids.Count == 0) return OperationResult.Fail("请先勾选要批量修改的软件");

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            bool toDirect = string.IsNullOrWhiteSpace(targetSourceId);
            SourceRecord? targetSrc = null;
            if (!toDirect)
            {
                targetSrc = state.Sources.FirstOrDefault(s => string.Equals(s.Id, targetSourceId, StringComparison.OrdinalIgnoreCase));
                if (targetSrc == null || !targetSrc.Enabled)
                    return OperationResult.Fail("目标订阅不可用");
            }

            var selected = state.AppBindings.Where(a => ids.Contains(a.Id, StringComparer.OrdinalIgnoreCase)).ToList();
            if (selected.Count == 0) return OperationResult.Fail("未找到选中的软件");

            // 冲突预检：锁定了固定节点或开启了全局保护/固定出口保护的软件，跨订阅批量替换必须拦截让用户单独确认！
            var blockedNames = new List<string>();
            foreach (var app in selected)
            {
                var curRoute = state.Routes.FirstOrDefault(r => string.Equals(r.Id, app.RouteId, StringComparison.OrdinalIgnoreCase));
                var curSrcId = curRoute?.AllowedSourceIds.FirstOrDefault() ?? "";
                bool changing = toDirect ? !app.DirectOverride : !string.Equals(curSrcId, targetSrc!.Id, StringComparison.OrdinalIgnoreCase);
                if (!changing) continue;
                if (app.ProtectFromGlobal || (curRoute != null && (curRoute.SwitchMode == AutoSwitchMode.Locked || curRoute.IsFixedExit)))
                    blockedNames.Add(app.DisplayName);
            }
            if (blockedNames.Count > 0)
            {
                return OperationResult.Fail(
                    $"{string.Join("、", blockedNames)} 锁定了固定节点或开启了保护，请单独确认后再更换订阅。本次未更改任何分配。");
            }

            int changedCount = 0;
            foreach (var app in selected)
            {
                if (toDirect)
                {
                    if (app.DirectOverride) continue;
                    RemoveOwnedRouteIfExclusive(state, app);
                    app.DirectOverride = true;
                    app.RouteId = "";
                    changedCount++;
                }
                else
                {
                    var oldRoute = state.Routes.FirstOrDefault(r => string.Equals(r.Id, app.RouteId, StringComparison.OrdinalIgnoreCase));
                    var keepRegionMode = oldRoute?.RegionMode ?? RegionConstraintMode.Any;
                    var keepRegions = oldRoute?.AllowedRegions.ToList() ?? new List<string>();
                    var keepSwitch = oldRoute?.SwitchMode ?? AutoSwitchMode.FaultOnly;
                    app.DirectOverride = false;
                    var route = EnsureDedicatedRouteForApp(state, app, targetSrc!, keepRegionMode, keepRegions, keepSwitch, null);
                    app.RouteId = route.Id;
                    changedCount++;
                }
                app.UpdatedAtUtc = DateTime.UtcNow;
            }

            if (changedCount == 0) return OperationResult.Success("所选软件已处于目标配置，无需更改");

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("批量修改未通过内核预检（原配置未改动）", rel.Detail);
            }

            string dstName = toDirect ? "直连" : targetSrc!.Name;
            AppendActivity(state, "success", "app", $"已批量将 {changedCount} 款软件改为「{dstName}」", "已保留各自原有国家地区与自动切换条件，其余软件不变。");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已将 {changedCount} 款软件批量分配至「{dstName}」");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>移出某款软件的独立分配（之后随「其他软件」规则处理），并清理其独占的独立线路。</summary>
    public async Task<OperationResult> RemoveAppBindingAsync(string appId, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (app == null) return OperationResult.Fail("未找到该软件");

            RemoveOwnedRouteIfExclusive(state, app);
            state.AppBindings.Remove(app);

            if (IsEngineLive())
            {
                // 按软件模式且其余直连下清空最后一项：自动停止虚假接管并告知用户
                bool noRemainingProxy = state.Preferences.ScopeMode == ScopeMode.SelectedAppsOnly &&
                                        string.IsNullOrWhiteSpace(state.Preferences.DefaultRemainingSourceId) &&
                                        string.IsNullOrWhiteSpace(state.Preferences.DefaultRemainingRouteId) &&
                                        !state.AppBindings.Any(a => a.Enabled && !a.DirectOverride && !string.IsNullOrWhiteSpace(a.RouteId));
                if (noRemainingProxy)
                {
                    await StopCoreInsideLockAsync().ConfigureAwait(false);
                    RecomputeIdlePhase(state);
                    AppendActivity(state, "info", "app", $"已移出「{app.DisplayName}」，已无代理分配并自动断开接管");
                    _v7Store.Save(state, commitLastKnownGood: true);
                    StateChanged?.Invoke();
                    return OperationResult.Success($"已移出「{app.DisplayName}」，当前已无代理分配，连接已自动停止。");
                }

                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }

            RecomputeIdlePhase(state);
            AppendActivity(state, "info", "app", $"已将「{app.DisplayName}」移出软件分流列表", "后续将随其他软件规则处理。");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已移出「{app.DisplayName}」");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>T81 四段式分流模式与默认去向设置（按软件 / 规则分流 / 全局代理 / 全局直连）。</summary>
    public async Task<OperationResult> SetScopeModeAndTargetAsync(
        ScopeMode mode,
        string? defaultRemainingSourceId,
        string? baseRuleSourceId,
        string? globalProxySourceId,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();

            // 规则分流与全局代理必须存在明确可用的目标订阅（默认目标丢失绝不静默直连！）
            if (mode == ScopeMode.SubscriptionRules)
            {
                var baseId = !string.IsNullOrWhiteSpace(baseRuleSourceId)
                    ? baseRuleSourceId
                    : state.Sources.FirstOrDefault(s => s.Enabled && s.IsBaseRuleSource)?.Id
                      ?? state.Sources.FirstOrDefault(s => s.Enabled)?.Id ?? "";
                if (string.IsNullOrEmpty(baseId) || !state.Sources.Any(s => s.Enabled && string.Equals(s.Id, baseId, StringComparison.OrdinalIgnoreCase)))
                    return OperationResult.Fail("请先为「规则分流」选择一份可用订阅。");
                state.Preferences.BaseRuleSourceId = baseId;
            }
            else if (mode == ScopeMode.ProxyAllRemaining)
            {
                var gId = !string.IsNullOrWhiteSpace(globalProxySourceId)
                    ? globalProxySourceId
                    : state.Sources.FirstOrDefault(s => s.Enabled)?.Id ?? "";
                if (string.IsNullOrEmpty(gId) || !state.Sources.Any(s => s.Enabled && string.Equals(s.Id, gId, StringComparison.OrdinalIgnoreCase)))
                    return OperationResult.Fail("请先为「全局代理」选择一份可用订阅（默认订阅不可用时绝不自动退回直连）。");
                state.Preferences.GlobalProxySourceId = gId;
            }
            else if (mode == ScopeMode.SelectedAppsOnly)
            {
                state.Preferences.DefaultRemainingSourceId = defaultRemainingSourceId ?? "";
                state.Preferences.DefaultRemainingRouteId = "";
            }

            state.Preferences.ScopeMode = mode;
            state.Preferences.Revision++;

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("切换分流模式未通过内核预检（原模式未改动）", rel.Detail);
            }

            var modeLabel = mode switch
            {
                ScopeMode.SelectedAppsOnly => "按软件",
                ScopeMode.SubscriptionRules => "规则分流",
                ScopeMode.ProxyAllRemaining => "全局代理",
                _ => "全局直连"
            };
            AppendActivity(state, "info", "connection", $"分流模式已切换为「{modeLabel}」", "已保护的固定分配继续生效，既有长连接不受强制断开。");
            RecomputeIdlePhase(state);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已切换为「{modeLabel}」模式");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>解决旧名单同软件重复记录策略冲突：保留用户选中的记录并合并全部成员，安全移除多余冲突记录。</summary>
    public async Task<OperationResult> ResolveDuplicateConflictAsync(
        string keepBindingId,
        IEnumerable<string> conflictingBindingIds,
        CancellationToken ct = default)
    {
        var removeIds = conflictingBindingIds
            .Where(id => !string.IsNullOrWhiteSpace(id) && !string.Equals(id, keepBindingId, StringComparison.OrdinalIgnoreCase))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (removeIds.Count == 0) return OperationResult.Fail("请选择要保留的一份分配方案");

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var keeper = state.AppBindings.FirstOrDefault(b => string.Equals(b.Id, keepBindingId, StringComparison.OrdinalIgnoreCase));
            if (keeper == null) return OperationResult.Fail("未找到要保留的软件记录");

            foreach (var dup in state.AppBindings.Where(b => removeIds.Contains(b.Id)).ToList())
            {
                keeper.Favorite |= dup.Favorite;
                keeper.UseCount += dup.UseCount;
                foreach (var m in dup.Members)
                {
                    if (!keeper.Members.Any(x => string.Equals(x.FullPath, m.FullPath, StringComparison.OrdinalIgnoreCase)))
                        keeper.Members.Add(m);
                }
                RemoveOwnedRouteIfExclusive(state, dup);
                state.AppBindings.Remove(dup);
            }

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }

            AppendActivity(state, "success", "migration", $"已合并「{keeper.DisplayName}」的重复冲突记录", $"保留用户选定的分配，共移除 {removeIds.Count} 条重复项。");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已解决「{keeper.DisplayName}」的重复分配冲突");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>T67-L05：为指定软件生成带原生图标的安全白名单联动启动快捷方式（绝不执行未知命令行参数）。</summary>
    public OperationResult CreateAppLaunchShortcut(string appId, string outputLnkPath, string hostExePath)
    {
        var state = _v7Store.Load();
        var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
        if (app == null) return OperationResult.Fail("未找到该软件");
        if (string.IsNullOrWhiteSpace(hostExePath) || !File.Exists(hostExePath))
            return OperationResult.Fail("未找到 ProxyPicker 主程序路径");

        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return OperationResult.Fail("当前系统不支持快捷方式组件");
            dynamic? shell = Activator.CreateInstance(shellType);
            if (shell == null) return OperationResult.Fail("无法创建快捷方式句柄");
            dynamic sc = shell.CreateShortcut(outputLnkPath);
            sc.TargetPath = hostExePath;
            sc.Arguments = $"--launch-app {app.Id}";
            sc.WorkingDirectory = Path.GetDirectoryName(hostExePath) ?? "";
            sc.Description = $"通过 ProxyPicker 启动 {app.DisplayName}（线路就绪后自动拉起）";
            if (!string.IsNullOrWhiteSpace(app.PrimaryExePath) && File.Exists(app.PrimaryExePath))
                sc.IconLocation = $"{app.PrimaryExePath},0";
            sc.Save();

            AppendActivity(state, "success", "app", $"已为「{app.DisplayName}」创建原生图标联动快捷方式", outputLnkPath, appId: app.Id);
            _v7Store.Save(state);
            return OperationResult.Success($"已创建联动快捷方式：{outputLnkPath}");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("创建联动快捷方式失败", ex.Message);
        }
    }

    /// <summary>受白名单约束的联动启动执行入口（响应 --launch-app <appId>：先确保线路就绪，再启动受托软件，绝不接受任意路径参数！）。</summary>
    public async Task<OperationResult> LaunchAppAfterReadyAsync(string appId, CancellationToken ct = default)
    {
        var state = _v7Store.Load();
        var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
        if (app == null) return OperationResult.Fail("白名单中未找到该软件 ID，已拒绝执行未知启动请求。");

        if (!IsEngineLive())
        {
            var conn = await ConnectAsync(null, ct).ConfigureAwait(false);
            if (!conn.Ok)
                return OperationResult.Fail($"线路未能就绪，已阻止提前启动「{app.DisplayName}」以防直连泄露。", conn.Message);
        }

        if (string.IsNullOrWhiteSpace(app.PrimaryExePath) || !File.Exists(app.PrimaryExePath))
            return OperationResult.Fail($"未找到「{app.DisplayName}」程序文件，可能已移动或卸载。");

        try
        {
            var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(app.PrimaryExePath) { UseShellExecute = true });
            if (p != null) _workspaceLaunchedPids.Add(p.Id);
            return OperationResult.Success($"线路已就绪，已启动「{app.DisplayName}」");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"启动「{app.DisplayName}」失败", ex.Message);
        }
    }

    /// <summary>8.0 后台升级检测与随开随关守望（T67-L02 + MSIX 版本升级自动续航，带防循环触发保护）。</summary>
    public async Task RunFollowWatchAndUpgradeCheckTickAsync(CancellationToken ct)
    {
        var state = _v7Store.Load();
        var runningPaths = SoftwareIdentityService.CaptureRunningExePathsSafe();

        // 1. 检测 MSIX 软件是否升级换目录：自动平滑更新成员并保留仍在运行的旧版本路径
        bool upgradedAny = false;
        foreach (var app in state.AppBindings.Where(a => a.Enabled && !string.IsNullOrEmpty(a.PackageFamilyName)))
        {
            if (_softwareService.RefreshBindingForUpgradeIfNeeded(app, runningPaths))
                upgradedAny = true;
        }
        if (upgradedAny)
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (IsEngineLive())
                    await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                AppendActivity(state, "info", "app", "已自动同步已升级软件的新版本入口", "旧进程将持续保护直至自然退出，无需重新勾选。");
                _v7Store.Save(state, commitLastKnownGood: true);
                StateChanged?.Invoke();
            }
            finally { _opLock.Release(); }
        }

        // 2. T67-L02 任意软件随开随关自愿守望（严格防循环：用户手动断开后 2 分钟冷却期内不自动重连）
        var watchedApps = state.AppBindings.Where(a => a.Enabled && (a.FollowAppAutoConnect || a.FollowAppAutoDisconnect)).ToList();
        if (watchedApps.Count == 0)
        {
            _appFollowWatchSummary = "";
            return;
        }

        var runningWatched = watchedApps.Where(a =>
            a.Members.Any(m => runningPaths.Contains(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath))) ||
            runningPaths.Contains(WindowsAppDiscoveryService.NormalizeWinPath(a.PrimaryExePath))).ToList();

        _appFollowWatchSummary = $"守望 {watchedApps.Count} 款软件（当前运行 {runningWatched.Count} 款）";

        if (!IsEngineLive() &&
            runningWatched.Any(a => a.FollowAppAutoConnect) &&
            DateTime.UtcNow >= _manualDisconnectCooldownUntilUtc)
        {
            var res = await ConnectAsync(null, ct).ConfigureAwait(false);
            if (res.Ok)
                _connectedByAppFollowWatch = true;
        }
        else if (IsEngineLive() &&
                 _connectedByAppFollowWatch &&
                 watchedApps.Any(a => a.FollowAppAutoDisconnect) &&
                 runningWatched.Count == 0)
        {
            _connectedByAppFollowWatch = false;
            await DisconnectAsync(ct).ConfigureAwait(false);
        }
    }

    // ==================== 内部辅助方法 ====================

    private static AppBindingRecord? FindExistingBindingForCandidate(IList<AppBindingRecord> bindings, AppBindingRecord candidate)
    {
        var candMain = WindowsAppDiscoveryService.NormalizeWinPath(candidate.PrimaryExePath);
        return bindings.FirstOrDefault(a =>
            (!string.IsNullOrEmpty(candidate.InstallId) && string.Equals(a.InstallId, candidate.InstallId, StringComparison.OrdinalIgnoreCase)) ||
            (!string.IsNullOrEmpty(candidate.PackageFamilyName) &&
             string.Equals(a.PackageFamilyName, candidate.PackageFamilyName, StringComparison.OrdinalIgnoreCase) &&
             string.Equals(a.PackageEntryId, candidate.PackageEntryId, StringComparison.OrdinalIgnoreCase)) ||
            string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(a.PrimaryExePath), candMain, StringComparison.OrdinalIgnoreCase) ||
            a.Members.Any(m => string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath), candMain, StringComparison.OrdinalIgnoreCase)));
    }

    private static void MergeDiscoveredIdentityIntoExisting(AppBindingRecord existing, AppBindingRecord fresh)
    {
        if (!string.IsNullOrEmpty(fresh.InstallId)) existing.InstallId = fresh.InstallId;
        if (!string.IsNullOrEmpty(fresh.AppUserModelId)) existing.AppUserModelId = fresh.AppUserModelId;
        if (!string.IsNullOrEmpty(fresh.PackageFamilyName)) existing.PackageFamilyName = fresh.PackageFamilyName;
        if (!string.IsNullOrEmpty(fresh.PackageEntryId)) existing.PackageEntryId = fresh.PackageEntryId;
        if (!string.IsNullOrEmpty(fresh.PrimaryExePath)) existing.PrimaryExePath = fresh.PrimaryExePath;
        if (!string.IsNullOrEmpty(fresh.PrimaryExeName)) existing.PrimaryExeName = fresh.PrimaryExeName;
        if (!string.IsNullOrEmpty(fresh.InstallRoot)) existing.InstallRoot = fresh.InstallRoot;
        if (!string.IsNullOrEmpty(fresh.IconDataUrl))
        {
            existing.IconDataUrl = fresh.IconDataUrl;
            existing.IconNeedsLightBackdrop = fresh.IconNeedsLightBackdrop;
        }

        var existingPaths = new HashSet<string>(existing.Members.Select(m => WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath)), StringComparer.OrdinalIgnoreCase);
        var rejected = new HashSet<string>(existing.RejectedMemberPaths.Select(WindowsAppDiscoveryService.NormalizeWinPath), StringComparer.OrdinalIgnoreCase);
        foreach (var m in fresh.Members)
        {
            var norm = WindowsAppDiscoveryService.NormalizeWinPath(m.FullPath);
            if (!existingPaths.Contains(norm) && !rejected.Contains(norm))
            {
                existing.Members.Add(m);
                existingPaths.Add(norm);
            }
        }
        foreach (var al in fresh.Aliases)
        {
            if (!existing.Aliases.Contains(al, StringComparer.OrdinalIgnoreCase))
                existing.Aliases.Add(al);
        }
    }

    private static RouteProfile EnsureDedicatedRouteForApp(
        V7PersistedState state,
        AppBindingRecord app,
        SourceRecord source,
        RegionConstraintMode regionMode,
        List<string>? allowedRegions,
        AutoSwitchMode switchMode,
        string? pinnedNodeId)
    {
        // 若该软件已有独占策略则原位更新；若原先与其他软件共用某条线路，则自动复制拆分出专属独立策略（改 A 绝不干扰 B！）
        RouteProfile? route = null;
        if (!string.IsNullOrWhiteSpace(app.RouteId))
        {
            var cur = state.Routes.FirstOrDefault(r => string.Equals(r.Id, app.RouteId, StringComparison.OrdinalIgnoreCase));
            if (cur != null)
            {
                int refCount = state.AppBindings.Count(b => !b.DirectOverride && string.Equals(b.RouteId, cur.Id, StringComparison.OrdinalIgnoreCase));
                if (refCount <= 1 || string.Equals(cur.OwnerAppId, app.Id, StringComparison.OrdinalIgnoreCase))
                    route = cur;
            }
        }

        if (route == null)
        {
            route = new RouteProfile
            {
                Id = "rt_app_" + Guid.NewGuid().ToString("N")[..8],
                OwnerAppId = app.Id,
                Purpose = RoutePurpose.Custom,
                AccentColor = "blue",
                Enabled = true
            };
            state.Routes.Add(route);
        }

        route.OwnerAppId = app.Id;
        route.Name = $"{app.DisplayName} · {source.Name}";
        route.Enabled = true;
        route.AllowedSourceIds = new List<string> { source.Id };
        route.RegionMode = regionMode;
        route.AllowedRegions = regionMode == RegionConstraintMode.SpecificRegions
            ? (allowedRegions ?? new List<string>()).Select(RegionClassifier.NormalizeCode).Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
            : new List<string>();
        route.SwitchMode = switchMode;
        route.OnFailure = switchMode == AutoSwitchMode.Locked ? FailureAction.PauseNewConnections : FailureAction.SwitchWithinBoundary;

        if (switchMode == AutoSwitchMode.Locked && !string.IsNullOrWhiteSpace(pinnedNodeId))
        {
            route.PoolMode = CandidatePoolMode.ManualLock;
            route.ManualLockNodeId = pinnedNodeId;
            route.CurrentNodeId = pinnedNodeId;
        }
        else
        {
            if (route.PoolMode == CandidatePoolMode.ManualLock)
                route.PoolMode = CandidatePoolMode.AllAllowed;
            route.ManualLockNodeId = "";
            // 校验当前节点是否仍属于该订阅、非账单/公告假节点、存活且满足地区限制；不满足时自动挑选首个合格真实节点
            var curNode = !string.IsNullOrEmpty(route.CurrentNodeId)
                ? source.Nodes.FirstOrDefault(n => string.Equals(n.NodeId, route.CurrentNodeId, StringComparison.OrdinalIgnoreCase))
                : null;
            bool curValid = curNode != null &&
                            curNode.Alive &&
                            !RegionClassifier.IsInformationalBannerNode(curNode.DisplayName) &&
                            (route.RegionMode == RegionConstraintMode.Any ||
                             route.AllowedRegions.Contains(RegionClassifier.NormalizeCode(curNode.EffectiveRegionCode), StringComparer.OrdinalIgnoreCase));
            if (!curValid)
            {
                var matched = source.Nodes.FirstOrDefault(n =>
                    n.Alive &&
                    !RegionClassifier.IsInformationalBannerNode(n.DisplayName) &&
                    (route.RegionMode == RegionConstraintMode.Any ||
                     route.AllowedRegions.Contains(RegionClassifier.NormalizeCode(n.EffectiveRegionCode), StringComparer.OrdinalIgnoreCase)));
                var firstReal = matched ?? source.Nodes.FirstOrDefault(n => !RegionClassifier.IsInformationalBannerNode(n.DisplayName));
                route.CurrentNodeId = firstReal?.NodeId ?? source.Nodes.FirstOrDefault()?.NodeId ?? "";
            }
        }

        return route;
    }

    private static void RemoveOwnedRouteIfExclusive(V7PersistedState state, AppBindingRecord app)
    {
        if (string.IsNullOrWhiteSpace(app.RouteId)) return;
        var cur = state.Routes.FirstOrDefault(r => string.Equals(r.Id, app.RouteId, StringComparison.OrdinalIgnoreCase));
        if (cur == null) return;
        bool usedByOther = state.AppBindings.Any(b => b.Id != app.Id && string.Equals(b.RouteId, cur.Id, StringComparison.OrdinalIgnoreCase));
        if (!usedByOther && string.Equals(cur.OwnerAppId, app.Id, StringComparison.OrdinalIgnoreCase))
            state.Routes.Remove(cur);
    }

    private static V7PersistedState CloneStateForRead(V7PersistedState state)
    {
        var json = JsonSerializer.Serialize(state, CloneJsonOpt);
        return JsonSerializer.Deserialize<V7PersistedState>(json, CloneJsonOpt) ?? state;
    }
}
