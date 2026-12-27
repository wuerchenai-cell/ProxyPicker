using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Routing;

/// <summary>单轮选线决策所需的纯观测快照（完全可离线回放与自动化断言）。</summary>
public sealed class RouteObservation
{
    public DateTime NowUtc { get; set; } = DateTime.UtcNow;

    /// <summary>是否检测到本机全机离线（全机离线时严禁轮换全池）。</summary>
    public bool LocalNetworkDown { get; set; }

    /// <summary>是否仅单个站点返回 401/403/429 或单站变慢而其他对照站点正常（站点限制，不误换线）。</summary>
    public bool SingleSiteRestricted { get; set; }

    /// <summary>当前节点的连续全目标探测失败轮数（硬故障需 >= 2 轮且间隔 >= 5 秒）。</summary>
    public int ConsecutiveFailureRounds { get; set; }

    /// <summary>固定出口实测是否与预期/原出口一致（false 表示出口漂移或变化）。</summary>
    public bool FixedExitMatches { get; set; } = true;

    /// <summary>最近 N 个 20 秒窗口的真实下载吞吐速率（MiB/s）。</summary>
    public List<double> RecentThroughputMBps { get; set; } = new();

    /// <summary>是否存在真实的传输积压需求（排除空闲、客户端限速或磁盘瓶颈）。</summary>
    public bool HasActiveTransferDemand { get; set; }

    /// <summary>是否具备同条件可比对照测量结果。</summary>
    public bool HasComparableBaseline { get; set; }

    /// <summary>当前是否在预算许可内（非按量暂停、未超每日测速预算）。</summary>
    public bool BudgetAllowed { get; set; } = true;

    /// <summary>各候选节点的同条件近期对照吞吐样本（NodeId -> 至少 2 个窗口速率 MiB/s）。</summary>
    public Dictionary<string, List<double>> CandidateThroughputSamples { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>最近 30 分钟内该线路已执行的自动择优换线时间戳。</summary>
    public List<DateTime> RecentAutoSwitchTimesUtc { get; set; } = new();

    /// <summary>近期已切出并处于暂避期（Backoff）的节点（NodeId -> 暂避截止时间）。</summary>
    public Dictionary<string, DateTime> NodeBackoffUntilUtc { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public enum SwitchDecisionKind
{
    KeepCurrent,   // 保持当前节点不变
    SwitchNode,    // 切换到指定合格候选（仅作用于该线路后续新连接）
    PauseRoute,    // 触发保护暂停（固定出口失效、出口变化、或严格池/同区无可用备用）
    WaitLocal,     // 本机全机离线：保持等待，绝不轮换全池
    NeedsReview    // 严格地区未知或存在地区冲突：需要用户确认
}

public sealed class SwitchDecisionResult
{
    public SwitchDecisionKind Kind { get; set; } = SwitchDecisionKind.KeepCurrent;
    public string TargetNodeId { get; set; } = "";
    public string TriggerType { get; set; } = "";
    public string Reason { get; set; } = "";
    public List<string> ExcludedReasons { get; set; } = new();
    public List<string> EligibleNodeIds { get; set; } = new();
}

/// <summary>
/// 7.0 可信选线与自动换线决策引擎（先限制边界，再择优；全量可解释、零震荡、完整覆盖 T77 20 组推演与工程防抖规则）。
/// </summary>
public static class AutoSwitchEngine
{
    public static SwitchDecisionResult Evaluate(
        RouteProfile route,
        IReadOnlyList<SourceNodeRecord> allNodes,
        RouteObservation obs)
    {
        var result = new SwitchDecisionResult();

        // 1. 全机离线：立即等待，绝不循环换节点
        if (obs.LocalNetworkDown)
        {
            result.Kind = SwitchDecisionKind.WaitLocal;
            result.Reason = "检测到本机网络离线，已暂停自动换线并保持当前分配，网络恢复后再核对。";
            return result;
        }

        // 2. 地区约束合法性检查（严格地区为空或 SameAsAnchor 无锚点时标记待核实，绝不瞎猜）
        var allowedRegionSet = ResolveEffectiveRegions(route, out bool regionUnknown);
        if (regionUnknown)
        {
            result.Kind = SwitchDecisionKind.NeedsReview;
            result.Reason = "当前线路要求限定地区，但尚未确定有效地区锚点或地区信息未知，请确认地区限制后再自动切换。";
            return result;
        }

        // 3. 过滤出严格符合「来源允许集 + 地区边界 + 节点可用 + 无地区冲突」的候选全集
        var allowedSources = new HashSet<string>(route.AllowedSourceIds, StringComparer.OrdinalIgnoreCase);
        var currentNode = allNodes.FirstOrDefault(n => string.Equals(n.NodeId, route.CurrentNodeId, StringComparison.OrdinalIgnoreCase));
        var primarySourceId = route.AllowedSourceIds.FirstOrDefault() ?? "";

        var eligible = new List<SourceNodeRecord>();
        foreach (var node in allNodes)
        {
            if (allowedSources.Count > 0 && !allowedSources.Contains(node.SourceId))
            {
                result.ExcludedReasons.Add($"{node.DisplayName}：不属于本线路允许的来源，禁止跨来源借用");
                continue;
            }
            if (!route.AllowCrossSourceFailover && !string.IsNullOrEmpty(primarySourceId) &&
                !string.Equals(node.SourceId, primarySourceId, StringComparison.OrdinalIgnoreCase))
            {
                result.ExcludedReasons.Add($"{node.DisplayName}：未勾选允许跨来源备用");
                continue;
            }
            if (!node.Alive)
            {
                result.ExcludedReasons.Add($"{node.DisplayName}：当前不可用");
                continue;
            }
            if (!route.IsFixedExit && route.SwitchMode != AutoSwitchMode.Locked &&
                route.PoolMode != CandidatePoolMode.ManualLock &&
                RegionClassifier.IsInformationalBannerNode(node.DisplayName))
            {
                result.ExcludedReasons.Add($"{node.DisplayName}：订阅流量/公告占位信息，不参与选线");
                continue;
            }
            if (route.RegionMode != RegionConstraintMode.Any)
            {
                if (node.RegionConflict)
                {
                    result.ExcludedReasons.Add($"{node.DisplayName}：标签地区({node.InferredRegionCode})与实测地区({node.VerifiedRegionCode})冲突，严格池不盲猜");
                    continue;
                }
                var reg = RegionClassifier.NormalizeCode(node.EffectiveRegionCode);
                if (string.IsNullOrEmpty(reg) || !allowedRegionSet.Contains(reg))
                {
                    result.ExcludedReasons.Add($"{node.DisplayName}：地区({RegionClassifier.GetDisplayName(reg)})不在允许范围内");
                    continue;
                }
            }
            eligible.Add(node);
        }

        // 4. 固定出口 / 锁定模式：绝不借线、绝不因同区更快节点而替换！
        if (route.IsFixedExit || route.SwitchMode == AutoSwitchMode.Locked || route.PoolMode == CandidatePoolMode.ManualLock)
        {
            bool curEligible = currentNode != null && eligible.Any(e => e.NodeId == currentNode.NodeId);
            if (!curEligible)
            {
                result.Kind = SwitchDecisionKind.PauseRoute;
                result.TriggerType = "Fault";
                result.Reason = "固定/锁定出口已不在允许来源或不可用，已暂停受保护新连接（绝不自动替换其他出口）。";
                return result;
            }
            if (route.IsFixedExit && !obs.FixedExitMatches)
            {
                result.Kind = SwitchDecisionKind.PauseRoute;
                result.TriggerType = "ExitChanged";
                result.Reason = "实测公网出口与预期固定出口不符，已暂停受保护新连接，等待核对或人工确认。";
                return result;
            }
            if (obs.ConsecutiveFailureRounds >= 2)
            {
                result.Kind = SwitchDecisionKind.PauseRoute;
                result.TriggerType = "Fault";
                result.Reason = "固定出口连续两轮检测均不可用，已暂停受保护新连接（不借用其他订阅或同区节点）。";
                return result;
            }

            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = "固定/锁定出口状态正常，保持当前节点不变。";
            return result;
        }

        // 5. 应用候选池（StrictPool / PreferPool / AllAllowed）
        var pickSet = new HashSet<string>(route.CandidateNodeIds, StringComparer.OrdinalIgnoreCase);
        var inPool = eligible.Where(n => pickSet.Contains(n.NodeId)).ToList();

        List<SourceNodeRecord> activeCandidates;
        if (route.PoolMode == CandidatePoolMode.StrictPool)
        {
            // 严格池：空池绝不放宽
            activeCandidates = inPool;
            foreach (var n in eligible.Where(x => !pickSet.Contains(x.NodeId)))
                result.ExcludedReasons.Add($"{n.DisplayName}：不在严格手选候选池内");
        }
        else if (route.PoolMode == CandidatePoolMode.PreferPool)
        {
            activeCandidates = inPool.Count > 0 ? inPool : eligible;
        }
        else
        {
            activeCandidates = eligible;
        }

        result.EligibleNodeIds = activeCandidates.Select(n => n.NodeId).ToList();

        // 6. 检查用户临时/持久手动锁（自动择优不得反向覆盖）
        bool isManualLocked = !string.IsNullOrEmpty(route.ManualLockNodeId) &&
                              (!route.ManualLockUntilUtc.HasValue || route.ManualLockUntilUtc.Value > obs.NowUtc);

        bool curInActive = currentNode != null && activeCandidates.Any(n => n.NodeId == currentNode.NodeId);

        // 7. 硬故障分支：当前节点已被排除，或连续两轮多目标均失败（硬故障可越过一般择优冷却）
        if (!curInActive || obs.ConsecutiveFailureRounds >= 2)
        {
            if (obs.SingleSiteRestricted && curInActive)
            {
                result.Kind = SwitchDecisionKind.KeepCurrent;
                result.TargetNodeId = currentNode!.NodeId;
                result.Reason = "仅单站返回访问限制（401/403/429），其他对照目标正常，保持现有线路。";
                return result;
            }

            var backup = PickBestFaultBackup(activeCandidates, route.CurrentNodeId, obs);
            if (backup == null)
            {
                result.Kind = SwitchDecisionKind.PauseRoute;
                result.TriggerType = "Fault";
                result.Reason = route.PoolMode == CandidatePoolMode.StrictPool
                    ? "严格候选池内无其他可用备用节点，已保持边界并暂停新连接。"
                    : "允许的来源与地区范围内已无其他可用备用节点，已保持地区限制，未跨区借线。";
                return result;
            }

            result.Kind = SwitchDecisionKind.SwitchNode;
            result.TargetNodeId = backup.NodeId;
            result.TriggerType = "Fault";
            result.Reason = !curInActive
                ? $"当前节点已不在允许范围，已在允许边界内切换至「{backup.DisplayName}」。"
                : $"当前节点连续 {obs.ConsecutiveFailureRounds} 轮多目标检测失败，已在同边界内切换至可用备用「{backup.DisplayName}」。";
            return result;
        }

        // 单轮失败先观察不乱切
        if (obs.ConsecutiveFailureRounds == 1)
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = "仅出现 1 轮检测异常，尚未达到两轮硬故障门槛，继续观察。";
            return result;
        }

        // 8. 持续慢速择优分支（必须开启 FaultAndSustainedSlow）
        if (route.SwitchMode != AutoSwitchMode.FaultAndSustainedSlow)
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = "当前线路仅启用故障切换，运行正常保持不变。";
            return result;
        }

        if (isManualLocked && string.Equals(route.ManualLockNodeId, currentNode!.NodeId, StringComparison.OrdinalIgnoreCase))
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode.NodeId;
            result.Reason = route.ManualLockUntilUtc.HasValue
                ? $"已尊重用户手动锁定至 {route.ManualLockUntilUtc.Value.ToLocalTime():HH:mm}，跳过自动择优。"
                : "已尊重用户手动锁定，跳过自动择优。";
            return result;
        }

        if (obs.SingleSiteRestricted)
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = "检测到单站限速/限制（如 429），对照目标正常，不误判为线路故障。";
            return result;
        }

        if (!obs.HasActiveTransferDemand || !obs.HasComparableBaseline || !obs.BudgetAllowed)
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = !obs.HasActiveTransferDemand
                ? "当前无持续下载积压需求（可能处于空闲或客户端限速），不触发慢速换线。"
                : !obs.HasComparableBaseline
                    ? "缺少同条件可比对照样本，保持当前线路。"
                    : "当前受测速预算或按量网络限制，跳过主动择优换线。";
            return result;
        }

        // 冷却与 30 分钟频次防抖检查
        var cooldownSpan = TimeSpan.FromMinutes(Math.Max(1, route.CooldownMinutes));
        if (obs.RecentAutoSwitchTimesUtc.Any(t => (obs.NowUtc - t) < cooldownSpan))
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = $"处于 {route.CooldownMinutes} 分钟换线冷却期内，防止频繁抖动。";
            return result;
        }
        int switchesIn30Min = obs.RecentAutoSwitchTimesUtc.Count(t => (obs.NowUtc - t) < TimeSpan.FromMinutes(30));
        if (switchesIn30Min >= Math.Max(1, route.MaxAutoSwitchesPer30Min))
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = $"30 分钟内已达到自动择优上限 ({route.MaxAutoSwitchesPer30Min} 次)，已停止继续自动换线。";
            return result;
        }

        // 连续 3 个窗口必须均低于基线的 50%
        if (route.BaselineMBps <= 0 || obs.RecentThroughputMBps.Count < 3)
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = "有效采样窗口不足 3 个或尚未建立基线，暂不换线。";
            return result;
        }

        var last3 = obs.RecentThroughputMBps.TakeLast(3).ToList();
        double halfBaseline = route.BaselineMBps * 0.5;
        if (last3.Max() >= halfBaseline)
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = $"最近 3 个窗口存在正常速率 ({last3.Max():F1} MiB/s >= 基线一半 {halfBaseline:F1} MiB/s)，属于短时波动，不换线。";
            return result;
        }

        double currentMedian = ComputeMedian(last3);
        double requiredCandidateMin = currentMedian * 1.3;

        // 寻找同边界、未处暂避期且至少 2 个对照窗口均持续快于当前中位数 30% 的最佳候选
        SourceNodeRecord? bestSlowCandidate = null;
        double bestCandidateMedian = 0;

        foreach (var cand in activeCandidates)
        {
            if (string.Equals(cand.NodeId, currentNode!.NodeId, StringComparison.OrdinalIgnoreCase)) continue;
            if (obs.NodeBackoffUntilUtc.TryGetValue(cand.NodeId, out var until) && until > obs.NowUtc)
            {
                result.ExcludedReasons.Add($"{cand.DisplayName}：处于暂避冷却期内");
                continue;
            }
            if (!obs.CandidateThroughputSamples.TryGetValue(cand.NodeId, out var samples) || samples.Count < 2)
            {
                result.ExcludedReasons.Add($"{cand.DisplayName}：缺少至少 2 次同条件对照测速样本");
                continue;
            }
            var last2 = samples.TakeLast(2).ToList();
            if (last2.Min() < requiredCandidateMin)
            {
                result.ExcludedReasons.Add($"{cand.DisplayName}：对照优势不足 30% (最低 {last2.Min():F1} < 门槛 {requiredCandidateMin:F1} MiB/s)");
                continue;
            }
            double med = ComputeMedian(last2);
            if (bestSlowCandidate == null || med > bestCandidateMedian)
            {
                bestSlowCandidate = cand;
                bestCandidateMedian = med;
            }
        }

        if (bestSlowCandidate == null)
        {
            result.Kind = SwitchDecisionKind.KeepCurrent;
            result.TargetNodeId = currentNode!.NodeId;
            result.Reason = "当前线路较慢，但同边界内没有显著更快（持续优 30%）的合格备选，保留原线路。";
            return result;
        }

        result.Kind = SwitchDecisionKind.SwitchNode;
        result.TargetNodeId = bestSlowCandidate.NodeId;
        result.TriggerType = "SustainedSlow";
        result.Reason = $"当前节点连续 3 个需求窗口持续低速（中位数 {currentMedian:F1} MiB/s，基线 {route.BaselineMBps:F1} MiB/s），同边界备选「{bestSlowCandidate.DisplayName}」对照达到 {bestCandidateMedian:F1} MiB/s（提升 >=30%），已切换后续新连接。";
        return result;
    }

    private static HashSet<string> ResolveEffectiveRegions(RouteProfile route, out bool unknown)
    {
        unknown = false;
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (route.RegionMode == RegionConstraintMode.Any) return set;

        if (route.RegionMode == RegionConstraintMode.SameAsAnchor)
        {
            var anchor = RegionClassifier.NormalizeCode(route.AnchorRegionCode);
            if (string.IsNullOrEmpty(anchor) || anchor is "ANY" or "SAME")
            {
                unknown = true;
                return set;
            }
            set.Add(anchor);
            return set;
        }

        foreach (var raw in route.AllowedRegions)
        {
            var c = RegionClassifier.NormalizeCode(raw);
            if (!string.IsNullOrEmpty(c) && c != "ANY" && c != "SAME")
                set.Add(c);
        }
        if (set.Count == 0) unknown = true;
        return set;
    }

    private static SourceNodeRecord? PickBestFaultBackup(List<SourceNodeRecord> candidates, string currentId, RouteObservation obs)
    {
        var others = candidates.Where(n => !string.Equals(n.NodeId, currentId, StringComparison.OrdinalIgnoreCase)).ToList();
        if (others.Count == 0) return null;

        // 优先挑未在暂避期内且延迟有效最低的，全都在暂避期则兜底取可用备选
        var nonBackoff = others.Where(n => !obs.NodeBackoffUntilUtc.TryGetValue(n.NodeId, out var u) || u <= obs.NowUtc).ToList();
        var pool = nonBackoff.Count > 0 ? nonBackoff : others;
        return pool
            .OrderBy(n => n.LastDelayMs > 0 ? n.LastDelayMs : int.MaxValue)
            .FirstOrDefault();
    }

    private static double ComputeMedian(List<double> values)
    {
        var sorted = values.OrderBy(v => v).ToList();
        int n = sorted.Count;
        if (n == 0) return 0;
        return n % 2 == 1 ? sorted[n / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0;
    }
}
