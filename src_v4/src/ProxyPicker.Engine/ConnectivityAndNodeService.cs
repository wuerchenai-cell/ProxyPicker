using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Connectivity;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Engine
{
    /// <summary>
    /// T59 主策略组手动直控与可选全外网多目标连通性体检服务：
    /// - 唯一经由 KernelControlGateway 切组；
    /// - 已彻底退役按主组批量掐连接（ExplicitFlushPrimaryConnectionsAsync）与隐式 UnfixProxyGroup；
    /// - 换节点绝不断开既有长连接，让新连接走新节点，进行中会话零中断；
    /// - 自动换线默认关闭，须显式开启、连续 2 轮整线失败且遵守锁国红线与冷却，单服务 401/429 绝不误切。
    /// </summary>
    public sealed class ConnectivityAndNodeService
    {
        readonly IMihomoClient _mihomo;
        readonly IConfigStore _store;
        readonly KernelControlGateway _gateway;
        readonly AppStateStore _state;
        readonly IAuditSink _audit;
        readonly RoutingOrchestrator _routing;
        readonly IncidentRecorder _incidents;
        readonly Dictionary<string, DateTime> _temporarilyAvoidUntilUtc = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        int _consecutivePrimaryFailures;
        DateTime _lastFailoverUtc = DateTime.MinValue;

        public ConnectivityAndNodeService(
            IMihomoClient mihomo,
            IConfigStore store,
            KernelControlGateway gateway,
            AppStateStore state,
            IAuditSink audit,
            RoutingOrchestrator routing,
            IncidentRecorder incidents = null)
        {
            _mihomo = mihomo;
            _store = store;
            _gateway = gateway;
            _state = state;
            _audit = audit;
            _routing = routing;
            _incidents = incidents;
        }

        /// <summary>
        /// 直控用户选定主策略组的合法成员（绝不解固定自动组、绝不主动关闭任何既有长连接）。
        /// </summary>
        public async Task<KernelOpResult> SwitchPrimaryNodeAsync(string targetNode, CancellationToken ct = default, bool isAutomatic = false)
        {
            if (string.IsNullOrWhiteSpace(targetNode))
                return new KernelOpResult { Ok = false, Message = "节点名称不能为空" };
            string target = targetNode.Trim();
            var snap = _state.GetSnapshot();
            string group = snap.Kernel.PrimaryPolicyGroup;
            if (string.IsNullOrEmpty(group))
                return new KernelOpResult { Ok = false, Message = "未检测到 Clash 主策略组" };

            if (snap.Nodes.Count > 0 && !snap.Nodes.Any(n => string.Equals(n.Name, target, StringComparison.OrdinalIgnoreCase)))
                return new KernelOpResult { Ok = false, Message = "目标节点不属于当前主策略组「" + group + "」" };

            long rev = _routing.CurrentRevision;
            var res = await _gateway.RunSerializedAsync("SwitchPrimaryNode", token =>
            {
                var sw = _gateway.SwitchGroupInsideQueue(
                    isAutomatic ? "AutoFailover" : "UserSwitchNode",
                    isAutomatic ? "整线连续超时在锁区内平滑切换" : "用户手动切换主策略组节点",
                    rev, group, target, isAutomatic: isAutomatic, allowWhilePaused: !isAutomatic, timeoutMs: 4000, ct: token);
                if (!sw.Ok) return new KernelOpResult { Ok = false, FailedStep = "切换主策略组节点", Message = "切换线路失败：" + sw.Error };
                return new KernelOpResult { Ok = true, Message = "已切换至 " + target + "（新连接生效，进行中的长任务不断开）" };
            }, ct).ConfigureAwait(false);

            if (res.Ok)
            {
                _consecutivePrimaryFailures = 0;
                _audit?.Record("NODE", "切换主策略组（" + group + "）→ " + target + "（保留全部既有长连接，0 断连）");
                _incidents?.RecordEvent("NODE", "主策略组「" + group + "」切换至 " + target, "", "未主动断开任何既有长连接");
                _state.Update(s =>
                {
                    s.Kernel.PrimarySelectedTarget = target;
                    s.Kernel.PrimaryOutboundNode = target;
                    s.Kernel.PrimaryTimedOut = false;
                    foreach (var n in s.Nodes)
                        n.IsCurrent = string.Equals(n.Name, target, StringComparison.OrdinalIgnoreCase);
                });
                _ = MeasureCurrentPrimaryAsync(ct);
            }
            return res;
        }

        /// <summary>测量当前普通代理主线连通性（尊重暂停态与非 rule 模式；单服务 401/429 绝不触发整线换线）。</summary>
        public async Task<ChannelConnectivityReport> MeasureCurrentPrimaryAsync(CancellationToken ct = default)
        {
            var snap = _state.GetSnapshot();
            if (!snap.Kernel.Connected || string.IsNullOrEmpty(snap.Kernel.PrimaryOutboundNode)) return null;
            if (!string.IsNullOrEmpty(snap.Kernel.Mode) && !snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
            {
                _consecutivePrimaryFailures = 0;
                return null;
            }

            string outbound = snap.Kernel.PrimaryOutboundNode;
            var targets = RegionAndConnectivityPolicy.BuildFastFailoverTargets(snap.Settings.ProbePreset, snap.Settings.CustomProbeTargets);
            var report = await ProbeChannelTargetsAsync("普通代理", outbound, targets, 5000, ct).ConfigureAwait(false);

            // 若测量期间用户已经手动换了节点，丢弃迟到的旧节点测量结果
            var latestSnap = _state.GetSnapshot();
            if (!string.Equals(latestSnap.Kernel.PrimaryOutboundNode, outbound, StringComparison.OrdinalIgnoreCase))
                return report;

            bool wholeLineDown = report.PassedCount == 0;
            if (!wholeLineDown)
            {
                _consecutivePrimaryFailures = 0;
                int gMs = report.Services.FirstOrDefault(s => s.TargetId == "google")?.DelayMs ?? report.AverageDelayMs;
                _state.Update(s =>
                {
                    s.Kernel.PrimaryDelayMs = gMs;
                    s.Kernel.PrimaryTimedOut = false;
                    s.PrimaryConnectivity = report;
                });
            }
            else
            {
                _consecutivePrimaryFailures++;
                if (_consecutivePrimaryFailures >= 2)
                {
                    _temporarilyAvoidUntilUtc[outbound] = DateTime.UtcNow.AddMinutes(10);
                    _state.Update(s =>
                    {
                        s.Kernel.PrimaryDelayMs = -1;
                        s.Kernel.PrimaryTimedOut = true;
                        s.PrimaryConnectivity = report;
                    });

                    if (!latestSnap.Settings.RepairSuspended &&
                        latestSnap.Settings.AutoFailoverEnabled &&
                        (DateTime.UtcNow - _lastFailoverUtc).TotalSeconds >= 45)
                    {
                        _lastFailoverUtc = DateTime.UtcNow;
                        await SwitchToBestNodeInLockedRegionAsync(isAutoFailover: true, ct: ct).ConfigureAwait(false);
                    }
                }
            }
            return report;
        }

        /// <summary>在严格遵守「锁定国家（防跨国封号）」的前提下挑双通最快节点直切主组（0 断连）。</summary>
        public async Task<KernelOpResult> SwitchToBestNodeInLockedRegionAsync(bool isAutoFailover, CancellationToken ct = default)
        {
            var snap = _state.GetSnapshot();
            if (!snap.Kernel.Connected)
                return new KernelOpResult { Ok = false, Message = "代理软件尚未连接" };
            if (isAutoFailover && snap.Settings.RepairSuspended)
                return new KernelOpResult { Ok = false, Message = "当前已暂停分流，自动换线已跳过" };

            var physicals = snap.Nodes.Where(n => n != null && !n.IsGroup).Select(n => n.Name).ToList();
            string effCode, effLabel;
            var candidates = RegionAndConnectivityPolicy.FilterNodesByRegionLock(
                physicals,
                snap.Settings.AutoFailoverRegion,
                snap.Kernel.PrimaryOutboundNode,
                excludeCurrent: isAutoFailover,
                out effCode,
                out effLabel,
                snap.Settings.LearnedNodeRegions);

            if (candidates.Count == 0)
            {
                string msg = "所限地区「" + effLabel + "」下没有其他可选线路，保持原选择";
                _state.EmitToast("未执行跨区切换", msg, "warn");
                return new KernelOpResult { Ok = false, Message = msg };
            }

            var nowUtc = DateTime.UtcNow;
            var preferredCandidates = candidates.Where(c => !_temporarilyAvoidUntilUtc.TryGetValue(c, out var until) || until <= nowUtc).ToList();
            if (preferredCandidates.Count > 0) candidates = preferredCandidates;

            var fastTargets = RegionAndConnectivityPolicy.BuildFastFailoverTargets(snap.Settings.ProbePreset, snap.Settings.CustomProbeTargets);
            var reports = await ProbeNodesConcurrentAsync(candidates, fastTargets, 4500, maxParallel: 8, ct: ct).ConfigureAwait(false);
            UpdateNodeMetricsInStore(reports);

            var best = RegionAndConnectivityPolicy.PickBestCandidate(reports);
            if (best == null)
            {
                string msg = "「" + effLabel + "」内 " + candidates.Count + " 条线路均不可达，保持原选择";
                _state.EmitToast("所限地区线路均不可达", msg, "warn");
                return new KernelOpResult { Ok = false, Message = msg };
            }

            // 测速期间若用户已暂停或改了节点，自动换线让位丢弃过期结果
            var latestSnap = _state.GetSnapshot();
            if (isAutoFailover && (latestSnap.Settings.RepairSuspended ||
                !string.Equals(latestSnap.Kernel.PrimaryOutboundNode, snap.Kernel.PrimaryOutboundNode, StringComparison.OrdinalIgnoreCase)))
                return new KernelOpResult { Ok = false, Message = "探测期间用户已变更状态，已丢弃过期自动换线" };

            var sw = await SwitchPrimaryNodeAsync(best.OutboundNode, ct: ct, isAutomatic: isAutoFailover).ConfigureAwait(false);
            if (sw.Ok)
            {
                string tip = (isAutoFailover ? "断线自动换线" : "已切换至所测可用线路") + "（地区限制=" + effLabel + "）：" + best.OutboundNode + " · " + best.SummaryText;
                _audit?.Record("NODE", tip);
                _state.EmitToast(isAutoFailover ? "已自动换至可用线路" : "换线成功", tip, best.AllPassed ? "ok" : "warn");
            }
            return sw;
        }

        public async Task<int> BenchmarkAllNodesAsync(CancellationToken ct = default)
        {
            var snap = _state.GetSnapshot();
            var physicals = snap.Nodes.Where(n => n != null && !n.IsGroup).Select(n => n.Name).ToList();
            if (physicals.Count == 0) return 0;

            var targets = RegionAndConnectivityPolicy.BuildFastFailoverTargets(snap.Settings.ProbePreset, snap.Settings.CustomProbeTargets);
            var reports = await ProbeNodesConcurrentAsync(physicals, targets, 4500, maxParallel: 10, ct: ct).ConfigureAwait(false);
            UpdateNodeMetricsInStore(reports);

            int fullOk = reports.Count(r => r.AllPassed);
            string presetLabel = RegionAndConnectivityPolicy.PresetDisplayName(snap.Settings.ProbePreset);
            _audit?.Record("BENCH", "完成全部 " + physicals.Count + " 条线路测试（预设：" + presetLabel + "，全通 " + fullOk + " 条）");
            return fullOk;
        }

        /// <summary>手动测试所选服务预设连通性与内核规则核验（共用统一 KernelHealthAuditor，不改内核、不解暂停）。</summary>
        public async Task<AppHealthReport> RunFullConnectivityCheckAsync(CancellationToken ct = default)
        {
            var snap = _state.GetSnapshot();
            bool checkRules = snap.Kernel.Connected && !snap.Settings.RepairSuspended &&
                              (string.IsNullOrEmpty(snap.Kernel.Mode) || snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase));
            var report = checkRules
                ? _routing.AuditCurrentKernel(ct, requireSentinel: true, requireUdpGuard: true)
                : new AppHealthReport { AllHealthy = true, Summary = snap.Settings.RepairSuspended ? "当前已暂停分流（仅测试所选服务连通性）" : "当前非规则模式（仅测试所选服务连通性）" };

            var targets = RegionAndConnectivityPolicy.BuildProbeTargets(snap.Settings.ProbePreset, snap.Settings.CustomProbeTargets);
            string presetLabel = RegionAndConnectivityPolicy.PresetDisplayName(snap.Settings.ProbePreset);
            var tasks = new List<Task>();
            ChannelConnectivityReport primaryRep = null;
            var staticReps = new List<ChannelConnectivityReport>();

            if (snap.Kernel.Connected && !string.IsNullOrEmpty(snap.Kernel.PrimaryOutboundNode))
            {
                tasks.Add(Task.Run(async () =>
                {
                    primaryRep = await ProbeChannelTargetsAsync("普通代理", snap.Kernel.PrimaryOutboundNode, targets, 5500, ct).ConfigureAwait(false);
                }, ct));
            }

            var activeStatic = snap.StaticVault.GetActiveChannels();
            foreach (var ch in activeStatic)
            {
                var captured = ch;
                tasks.Add(Task.Run(async () =>
                {
                    var rep = await ProbeChannelTargetsAsync(captured.Name, captured.ClashProxyName, targets, 6500, ct).ConfigureAwait(false);
                    lock (staticReps) { staticReps.Add(rep); }
                }, ct));
            }

            await Task.WhenAll(tasks).ConfigureAwait(false);

            report.PrimaryConnectivity = primaryRep;
            report.StaticConnectivities = staticReps;

            if (primaryRep != null && !primaryRep.AllPassed)
                report.Issues.Add("普通代理当前节点「" + primaryRep.OutboundNode + "」：" + primaryRep.SummaryText);
            foreach (var sr in staticReps)
            {
                if (!sr.AllPassed)
                    report.Issues.Add("固定 IP「" + sr.ChannelName + "」：" + sr.SummaryText);
            }

            report.AllHealthy = report.Issues.Count == 0;
            report.Summary = report.AllHealthy
                ? ("规则核验与所选目标（" + presetLabel + "，" + targets.Count + " 项）均网络可达（不含账号权限与限额判断）")
                : ("发现 " + report.Issues.Count + " 项需要注意：" + report.Issues[0]);

            _state.Update(s =>
            {
                s.PrimaryConnectivity = primaryRep;
                s.LastHealthReport = report;
                if (primaryRep != null)
                {
                    int gMs = primaryRep.AverageDelayMs;
                    s.Kernel.PrimaryDelayMs = gMs;
                    s.Kernel.PrimaryTimedOut = !primaryRep.AllPassed && gMs <= 0;
                }
                foreach (var rt in s.StaticRuntimes)
                {
                    var hit = staticReps.FirstOrDefault(x => string.Equals(x.ChannelName, rt.ChannelName, StringComparison.OrdinalIgnoreCase));
                    if (hit != null)
                    {
                        rt.Connectivity = hit;
                        rt.DelayMs = hit.AverageDelayMs;
                        rt.TimedOut = !hit.AllPassed && rt.DelayMs <= 0;
                        if (rt.InKernel && rt.DelayMs > 0 && rt.HealthStage != StaticHealthStage.ExitVerified && rt.HealthStage != StaticHealthStage.ExitMismatch)
                            rt.HealthStage = StaticHealthStage.ChannelReachable;
                        else if (rt.TimedOut)
                            rt.HealthStage = StaticHealthStage.Unavailable;
                    }
                }
            });

            _audit?.Record("HEALTH", "所选服务测试完成（" + presetLabel + "）：" + report.Summary);
            return report;
        }

        public async Task<ChannelConnectivityReport> ProbeChannelTargetsAsync(
            string channelLabel,
            string proxyOrNodeName,
            IList<ConnectivityProbeTarget> targets,
            int timeoutMs,
            CancellationToken ct)
        {
            var results = new ServiceProbeResult[targets.Count];
            var tasks = new Task[targets.Count];
            for (int i = 0; i < targets.Count; i++)
            {
                int idx = i;
                var t = targets[i];
                tasks[i] = Task.Run(() =>
                {
                    results[idx] = _mihomo.ProbeProxyDelay(proxyOrNodeName, t, timeoutMs, ct);
                }, ct);
            }
            await Task.WhenAll(tasks).ConfigureAwait(false);
            return new ChannelConnectivityReport
            {
                ChannelName = channelLabel,
                OutboundNode = proxyOrNodeName,
                CheckedAtUtc = DateTime.UtcNow,
                Services = results.ToList()
            };
        }

        async Task<List<ChannelConnectivityReport>> ProbeNodesConcurrentAsync(
            List<string> nodeNames,
            List<ConnectivityProbeTarget> targets,
            int timeoutMs,
            int maxParallel,
            CancellationToken ct)
        {
            var sem = new SemaphoreSlim(Math.Max(1, maxParallel));
            var list = new List<ChannelConnectivityReport>();
            var tasks = nodeNames.Select(async node =>
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var rep = await ProbeChannelTargetsAsync(node, node, targets, timeoutMs, ct).ConfigureAwait(false);
                    lock (list) { list.Add(rep); }
                }
                finally { sem.Release(); }
            }).ToArray();

            await Task.WhenAll(tasks).ConfigureAwait(false);
            sem.Dispose();
            return list;
        }

        void UpdateNodeMetricsInStore(List<ChannelConnectivityReport> reports)
        {
            if (reports == null || reports.Count == 0) return;
            var map = reports.ToDictionary(r => r.OutboundNode, StringComparer.OrdinalIgnoreCase);
            _state.Update(s =>
            {
                foreach (var n in s.Nodes)
                {
                    ChannelConnectivityReport rep;
                    if (!map.TryGetValue(n.Name, out rep)) continue;
                    var firstOk = rep.Services.FirstOrDefault(x => x != null && x.Reachable && x.DelayMs > 0);
                    var c = rep.Services.FirstOrDefault(x => x != null && x.TargetId.Equals("chatgpt", StringComparison.OrdinalIgnoreCase));
                    n.DelayMs = rep.AverageDelayMs > 0 ? rep.AverageDelayMs : (firstOk != null ? firstOk.DelayMs : -1);
                    n.ChatGptReachable = c != null ? (bool?)c.Reachable : null;
                    n.ChatGptDelayMs = c != null && c.Reachable ? c.DelayMs : -1;
                    n.ServicesPassed = rep.PassedCount;
                    n.ServicesTotal = rep.TotalCount;
                }
            });
        }
    }
}
