using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Connectivity;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Yaml;

namespace ProxyPicker.Engine
{
    /// <summary>
    /// T59 专属固定 IP 通道管理与可选前置中转择优服务（全程 DPAPI 加密，绝不明文落盘）：
    /// - 严格守住 G04/J04：禁用、删除、损坏通道均保留应用原 StaticChannel 绑定，立即 Fail-Closed 阻断，绝不悄悄改成普通代理；
    /// - 重名重建通道永远生成新 ID，不会替已阻断的软件自动解封；
    /// - 离线/暂停/非规则模式/在线待核实分别给出 100% 诚实文案，绝不在 0 内核写入时宣称「实时生效」。
    /// </summary>
    public sealed class StaticTunnelService
    {
        readonly IMihomoClient _mihomo;
        readonly IConfigStore _store;
        readonly KernelControlGateway _gateway;
        readonly AppStateStore _state;
        readonly RoutingOrchestrator _routing;
        readonly ConnectivityAndNodeService _connectivity;
        readonly IAuditSink _audit;
        readonly IncidentRecorder _incidents;

        public StaticTunnelService(
            IMihomoClient mihomo,
            IConfigStore store,
            KernelControlGateway gateway,
            AppStateStore state,
            RoutingOrchestrator routing,
            ConnectivityAndNodeService connectivity,
            IAuditSink audit,
            IncidentRecorder incidents = null)
        {
            _mihomo = mihomo;
            _store = store;
            _gateway = gateway;
            _state = state;
            _routing = routing;
            _connectivity = connectivity;
            _audit = audit;
            _incidents = incidents;
        }

        public List<string> FindAppsBoundToChannel(string channelId)
        {
            string cid = string.IsNullOrWhiteSpace(channelId) ? StaticChannelProfile.DefaultChannelId : channelId.Trim();
            return _store.LoadRules()
                .Where(r => r != null && r.Channel == RouteChannel.StaticChannel &&
                            string.Equals(r.StaticChannelId, cid, StringComparison.OrdinalIgnoreCase))
                .Select(r => r.IsPathRule ? r.PathRegex : r.Exe)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        public async Task<KernelOpResult> SaveChannelAsync(StaticChannelProfile profile, CancellationToken ct = default)
        {
            if (profile == null) return new KernelOpResult { Ok = false, Message = "通道配置不能为空" };
            var vault = _store.LoadVault();
            string id = string.IsNullOrWhiteSpace(profile.Id) ? StaticChannelProfile.DefaultChannelId : profile.Id.Trim();
            profile.Id = id;

            int idx = vault.Channels.FindIndex(c => c != null && string.Equals(c.Id, id, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0) vault.Channels[idx] = profile.Clone();
            else vault.Channels.Add(profile.Clone());

            string err;
            if (!_store.SaveVault(vault, out err))
                return new KernelOpResult { Ok = false, FailedStep = "加密写入固定 IP 保险箱", Message = "加密保存固定 IP 失败：" + err };

            _state.Update(s =>
            {
                s.StaticVault = vault.Clone();
                s.VaultCorrupted = false;
                s.VaultError = "";
                // R04：修改固定 IP 通道配置后，立即撤销该通道旧的“出口已核实”结论，防止拿旧出口证据冒充新配置
                var oldRt = s.StaticRuntimes.FirstOrDefault(x => string.Equals(x.ChannelId, profile.Id, StringComparison.OrdinalIgnoreCase));
                if (oldRt != null)
                {
                    oldRt.HealthStage = StaticHealthStage.ConfiguredOnly;
                    oldRt.VerifiedExitHint = "";
                    oldRt.ObservedExitIp = "";
                    oldRt.ObservedExitExpectedIp = "";
                    oldRt.ObservedExitVerifier = "";
                    oldRt.ObservedExitAtUtc = null;
                    oldRt.ObservedChannelTraffic = false;
                }
            });
            _audit?.Record("STATIC", "已加密保存固定 IP 通道「" + profile.Name + "」（" + profile.MaskedEndpoint + "，启用=" + profile.Enabled + "）");
            _incidents?.RecordEvent("STATIC", "加密保存固定 IP 通道「" + profile.Name + "」（启用=" + profile.Enabled + "）", "", "未主动断开既有长连接");

            var snap = _state.GetSnapshot();
            if (snap.Settings.RepairSuspended)
                return new KernelOpResult { Ok = true, Message = "固定 IP 已加密保存为草稿（当前处于暂停态，恢复分流后生效）" };

            if (!snap.Kernel.Connected)
                return new KernelOpResult { Ok = true, Message = "固定 IP 已加密保存（当前 Clash 离线，待连上并核实后生效）" };

            if (!string.IsNullOrEmpty(snap.Kernel.Mode) && !snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
                return new KernelOpResult { Ok = true, Message = "固定 IP 已加密保存（Clash 当前不在规则模式，切回规则模式后生效）" };

            if (!_store.HasActiveRoutingIntent)
                return new KernelOpResult { Ok = true, Message = "固定 IP 已加密保存（尚未开启按软件分流，配置存在待绑定）" };

            var push = await _routing.PushRulesToKernelAsync(
                snap.SavedRules, snap.Settings.Mode,
                caller: "UserSaveStatic", reason: "更新固定 IP 通道配置",
                requireRuleMode: true, expectedRevision: 0, isAutomatic: false, ct: ct).ConfigureAwait(false);
            if (!push.Ok) return push;

            _ = MeasureAllActiveStaticAsync(ct);
            return new KernelOpResult { Ok = true, Message = "固定 IP 已加密保存并写入内核（待测通与核实实际出口）" };
        }

        /// <summary>一步粘贴添加通道：若默认通道已占用或被删，永远生成新的唯一 ID（J04：重名重建绝不替旧绑应用自动解封）。</summary>
        public async Task<KernelOpResult> QuickAddFromPasteAsync(string rawInput, CancellationToken ct = default)
        {
            StaticChannelProfile parsed;
            string parseErr;
            if (!RegionAndConnectivityPolicy.TryParseQuickStaticEndpoint(rawInput, out parsed, out parseErr))
                return new KernelOpResult { Ok = false, Message = parseErr };

            var vault = _store.LoadVault();
            var existingRules = _store.LoadRules();
            var existingDefault = vault.Channels.FirstOrDefault(c => c != null && string.Equals(c.Id, StaticChannelProfile.DefaultChannelId, StringComparison.OrdinalIgnoreCase));
            bool defaultHasRules = existingRules.Any(r => r != null && r.Channel == RouteChannel.StaticChannel &&
                string.Equals(r.StaticChannelId, StaticChannelProfile.DefaultChannelId, StringComparison.OrdinalIgnoreCase));

            if (existingDefault != null && string.IsNullOrWhiteSpace(existingDefault.Host) && !defaultHasRules)
            {
                parsed.Id = StaticChannelProfile.DefaultChannelId;
                parsed.Name = "独立固定IP";
            }
            else
            {
                parsed.Id = "static_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                parsed.Name = vault.Channels.All(c => string.IsNullOrWhiteSpace(c.Host)) ? "独立固定IP" : ("固定IP-" + (vault.Channels.Count + 1));
            }
            return await SaveChannelAsync(parsed, ct).ConfigureAwait(false);
        }

        /// <summary>
        /// T59 §3.1-#1 / G04 / J04：删除固定 IP 通道严禁把受绑软件悄悄改成普通代理！
        /// 保留软件原 StaticChannel 绑定与原 StaticChannelId，使其立即进入 Fail-Closed 阻断，直至用户显式改绑或改为普通代理。
        /// </summary>
        public async Task<KernelOpResult> DeleteChannelAsync(string channelId, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(channelId)) return new KernelOpResult { Ok = false, Message = "通道 ID 为空" };
            var vault = _store.LoadVault();
            int removedCnt = vault.Channels.RemoveAll(c => c != null && string.Equals(c.Id, channelId, StringComparison.OrdinalIgnoreCase));
            if (removedCnt == 0)
                return new KernelOpResult { Ok = false, Message = "未找到指定固定 IP 通道" };

            string err;
            if (!_store.SaveVault(vault, out err))
                return new KernelOpResult { Ok = false, FailedStep = "更新固定 IP 保险箱", Message = "删除固定 IP 通道失败（原保险箱未改）：" + err };

            var affectedApps = FindAppsBoundToChannel(channelId);
            _state.Update(s => s.StaticVault = vault.Clone());
            _audit?.Record("STATIC", "已删除固定 IP 通道：" + channelId + (affectedApps.Count > 0 ? ("（保留 " + affectedApps.Count + " 个受绑软件的固定 IP 绑定并阻断防串 IP）") : ""));
            _incidents?.RecordEvent("STATIC", "删除固定 IP 通道 " + channelId + (affectedApps.Count > 0 ? ("，受影响软件 " + string.Join("、", affectedApps) + " 将按 Fail-Closed 阻断") : ""), "", "未将受绑软件降级为普通代理");

            var snap = _state.GetSnapshot();
            if (snap.Settings.RepairSuspended)
                return new KernelOpResult { Ok = true, Message = "已删除固定 IP 通道草稿（当前处于暂停态；受绑软件保留绑定，恢复分流后将阻断）" };

            if (!snap.Kernel.Connected)
                return new KernelOpResult { Ok = true, Message = "已删除固定 IP 通道（当前 Clash 离线；受绑软件保留绑定，连上后将阻断）" };

            if (_store.HasActiveRoutingIntent && (string.IsNullOrEmpty(snap.Kernel.Mode) || snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase)))
            {
                var push = await _routing.PushRulesToKernelAsync(
                    snap.SavedRules, snap.Settings.Mode,
                    caller: "UserDeleteStatic", reason: "删除固定 IP 通道并阻断受绑应用",
                    requireRuleMode: true, expectedRevision: 0, isAutomatic: false, ct: ct).ConfigureAwait(false);
                if (!push.Ok) return push;
            }

            string suffix = affectedApps.Count > 0
                ? ("；已阻断 " + string.Join("、", affectedApps) + "（绝不降级为普通代理或直连）")
                : "";
            return new KernelOpResult { Ok = true, Message = "已删除固定 IP 通道" + suffix };
        }

        /// <summary>
        /// R04：唯一允许将固定 IP 通道标记为 ExitVerified（出口已核实）的显式入口——
        /// 必须由独立受控公网出口探测提供完整四要素（实测出口 IP、期望出口 IP、独立验证端来源、观测时间且未过期），缺一项或不一致即撤销旧结论并保持出口待验证。
        /// </summary>
        public bool RecordIndependentExitObservation(
            string channelId,
            string observedExitIp,
            string expectedExitIp,
            string verifierSource,
            DateTime observedAtUtc)
        {
            if (string.IsNullOrWhiteSpace(channelId)) return false;
            string obs = (observedExitIp ?? "").Trim();
            string exp = (expectedExitIp ?? "").Trim();
            string src = (verifierSource ?? "").Trim();
            bool fresh = (DateTime.UtcNow - observedAtUtc).TotalMinutes <= 10 && observedAtUtc <= DateTime.UtcNow.AddMinutes(1);
            bool hasAllEvidence = !string.IsNullOrEmpty(obs) && !string.IsNullOrEmpty(exp) && !string.IsNullOrEmpty(src) && fresh;
            bool exitMatched = hasAllEvidence && string.Equals(obs, exp, StringComparison.OrdinalIgnoreCase);
            bool exitExplicitMismatch = hasAllEvidence && !exitMatched;

            _state.Update(s =>
            {
                var rt = s.StaticRuntimes.FirstOrDefault(x => string.Equals(x.ChannelId, channelId, StringComparison.OrdinalIgnoreCase));
                if (rt == null) return;
                if (exitMatched && rt.InKernel)
                {
                    rt.HealthStage = StaticHealthStage.ExitVerified;
                    rt.ObservedExitIp = obs;
                    rt.ObservedExitExpectedIp = exp;
                    rt.ObservedExitVerifier = src;
                    rt.ObservedExitAtUtc = observedAtUtc;
                    rt.VerifiedExitHint = MaskObservedIp(obs) + "（经 " + src + " 独立核实）";
                }
                else if (exitExplicitMismatch && rt.InKernel)
                {
                    rt.HealthStage = StaticHealthStage.ExitMismatch;
                    rt.ObservedExitIp = obs;
                    rt.ObservedExitExpectedIp = exp;
                    rt.ObservedExitVerifier = src;
                    rt.ObservedExitAtUtc = observedAtUtc;
                    rt.VerifiedExitHint = "实测 " + MaskObservedIp(obs) + " 与配置预期不一致（" + src + "）";
                }
                else
                {
                    rt.HealthStage = rt.InKernel && rt.DelayMs > 0 ? StaticHealthStage.ChannelReachable : StaticHealthStage.ConfiguredOnly;
                    rt.ObservedExitIp = obs;
                    rt.ObservedExitExpectedIp = exp;
                    rt.ObservedExitVerifier = src;
                    rt.ObservedExitAtUtc = null;
                    rt.VerifiedExitHint = "";
                }
            });
            return exitMatched;
        }

        static string MaskObservedIp(string ip)
        {
            string h = (ip ?? "").Trim();
            string[] parts = h.Split('.');
            if (parts.Length == 4) return parts[0] + "." + parts[1] + ".*.*";
            return h.Length > 6 ? (h.Substring(0, 3) + "***" + h.Substring(h.Length - 3)) : h;
        }

        public Task MeasureAllActiveStaticAsync(CancellationToken ct = default)
        {
            return MeasureAllActiveStaticAsync(ct, isAutomatic: true);
        }

        public async Task MeasureAllActiveStaticAsync(CancellationToken ct, bool isAutomatic)
        {
            var snap = _state.GetSnapshot();
            if (!snap.Kernel.Connected) return;
            var active = snap.StaticVault.GetActiveChannels();
            if (active.Count == 0) return;

            var targets = RegionAndConnectivityPolicy.BuildFastFailoverTargets(snap.Settings.ProbePreset, snap.Settings.CustomProbeTargets);
            foreach (var ch in active)
            {
                var curRt = snap.StaticRuntimes.FirstOrDefault(x => string.Equals(x.ChannelId, ch.Id, StringComparison.OrdinalIgnoreCase));
                // 未推入内核时（例如暂停态或全局模式）绝不向内核测 404 并假报红字“超时”！
                if (curRt == null || !curRt.InKernel)
                {
                    _state.Update(s =>
                    {
                        var rt = s.StaticRuntimes.FirstOrDefault(x => string.Equals(x.ChannelId, ch.Id, StringComparison.OrdinalIgnoreCase));
                        if (rt != null)
                        {
                            rt.DelayMs = -1;
                            rt.TimedOut = false;
                            rt.HealthStage = StaticHealthStage.ConfiguredOnly;
                        }
                    });
                    continue;
                }

                var rep = await _connectivity.ProbeChannelTargetsAsync(ch.Name, ch.ClashProxyName, targets, 8000, ct).ConfigureAwait(false);
                int gMs = rep.Services.FirstOrDefault(x => x.TargetId == "google")?.DelayMs ?? rep.AverageDelayMs;
                bool ok = rep.PassedCount > 0;

                // 任意新订阅通用自愈：严格透传 isAutomatic 权限（后台自动体检走 isAutomatic=true 受队列暂停门禁保护，绝不越权绕过！）
                if (!ok && ch.HopMode == StaticHopMode.Auto && !_state.GetSnapshot().Settings.RepairSuspended)
                {
                    bool healed = await OptimizeAutoHopAsync(ch.Id, ct, isAutomatic: isAutomatic, onlyOnDeadHop: true).ConfigureAwait(false);
                    if (healed)
                    {
                        rep = await _connectivity.ProbeChannelTargetsAsync(ch.Name, ch.ClashProxyName, targets, 8000, ct).ConfigureAwait(false);
                        gMs = rep.Services.FirstOrDefault(x => x.TargetId == "google")?.DelayMs ?? rep.AverageDelayMs;
                        ok = rep.PassedCount > 0;
                    }
                }

                _state.Update(s =>
                {
                    var rt = s.StaticRuntimes.FirstOrDefault(x => string.Equals(x.ChannelId, ch.Id, StringComparison.OrdinalIgnoreCase));
                    if (rt == null)
                    {
                        rt = new StaticRuntimeStatus { ChannelId = ch.Id, ChannelName = ch.Name, Enabled = true, InKernel = true };
                        s.StaticRuntimes.Add(rt);
                    }
                    rt.DelayMs = ok ? gMs : -1;
                    rt.TimedOut = !ok;
                    rt.Connectivity = rep;
                    if (!rt.InKernel) rt.HealthStage = StaticHealthStage.ConfiguredOnly;
                    else if (!ok)
                    {
                        rt.HealthStage = StaticHealthStage.Unavailable;
                        rt.VerifiedExitHint = "";
                        rt.ObservedExitAtUtc = null;
                    }
                    else if (rt.HealthStage != StaticHealthStage.ExitVerified && rt.HealthStage != StaticHealthStage.ExitMismatch)
                    {
                        rt.HealthStage = StaticHealthStage.ChannelReachable;
                    }
                });
            }
        }

        /// <summary>可选前置中转择优（只动自有 PP-STATIC-HOP 跳板，绝不改用户固定落地；队列内复核授权与暂停态，切组失败或回读不一致绝不更新当前跳板）。</summary>
        public async Task<bool> OptimizeAutoHopAsync(string channelId, CancellationToken ct = default, bool isAutomatic = true, bool onlyOnDeadHop = false)
        {
            var snap = _state.GetSnapshot();
            if (!snap.Kernel.Connected) return false;
            if (snap.Settings.RepairSuspended) return false;
            if (isAutomatic && !onlyOnDeadHop && !snap.Settings.AutoFailoverEnabled) return false;
            var ch = snap.StaticVault.FindById(channelId);
            if (ch == null || !ch.IsUsable || ch.HopMode != StaticHopMode.Auto) return false;

            // 优先从 Clash 实时 /proxies 中读取 PP-STATIC-HOP 实际存在的合法候选成员（兼容多级地区子组订阅，保证绝不提交非法节点名！）
            var physicals = new List<string>();
            var pxRes = _mihomo.GetJson("/proxies", 2500, ct);
            if (pxRes.Ok && pxRes.Data != null)
            {
                var proxies = Core.Json.JsonCodec.Obj(pxRes.Data, "proxies");
                var hopObj = Core.Json.JsonCodec.Obj(proxies, ch.ClashHopGroupName);
                var hopAll = Core.Json.JsonCodec.Arr(hopObj, "all");
                if (hopAll != null)
                {
                    foreach (var it in hopAll)
                    {
                        string nm = it != null ? it.ToString() : "";
                        if (string.IsNullOrWhiteSpace(nm) || MihomoConfigPatcher.IsInfoOrMetadataProxyName(nm)) continue;
                        var pObj = Core.Json.JsonCodec.Obj(proxies, nm);
                        string pType = Core.Json.JsonCodec.Str(pObj, "type", "");
                        if (pType.Equals("Selector", StringComparison.OrdinalIgnoreCase) ||
                            pType.Equals("URLTest", StringComparison.OrdinalIgnoreCase) ||
                            pType.Equals("Fallback", StringComparison.OrdinalIgnoreCase) ||
                            pType.Equals("LoadBalance", StringComparison.OrdinalIgnoreCase) ||
                            pType.Equals("Direct", StringComparison.OrdinalIgnoreCase) ||
                            pType.Equals("Reject", StringComparison.OrdinalIgnoreCase))
                            continue;
                        physicals.Add(nm);
                        if (physicals.Count >= 24) break;
                    }
                }
            }
            if (physicals.Count == 0)
            {
                physicals = snap.Nodes
                    .Where(n => n != null && !n.IsGroup && !MihomoConfigPatcher.IsInfoOrMetadataProxyName(n.Name))
                    .Select(n => n.Name)
                    .Take(24)
                    .ToList();
            }
            if (physicals.Count == 0) return false;

            var googleTarget = new ConnectivityProbeTarget { Id = "google", DisplayName = "Google", Url = "https://www.gstatic.com/generate_204" };
            var results = new List<Tuple<string, int>>();
            var sem = new SemaphoreSlim(8);
            var tasks = physicals.Select(async node =>
            {
                await sem.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var r = _mihomo.ProbeProxyDelay(node, googleTarget, 3500, ct);
                    if (r.Reachable && r.DelayMs > 0)
                        lock (results) { results.Add(Tuple.Create(node, r.DelayMs)); }
                }
                finally { sem.Release(); }
            }).ToArray();

            await Task.WhenAll(tasks).ConfigureAwait(false);
            sem.Dispose();

            if (results.Count == 0) return false;
            var ordered = results.OrderBy(x => x.Item2).ToList();
            string bestHop = ordered[0].Item1;
            int bestHopMs = ordered[0].Item2;
            var topPool = ordered.Take(8).Select(x => x.Item1).ToList();

            // 闭环控制滞回防抖（Hysteresis）：周期性后台自动巡检时，若当前跳板在线且延迟健康（< 250ms），
            // 仅当新候选明显更优（绝对快 >= 35ms 且降幅 >= 25%）才切换跳板与落盘，杜绝 1–5ms 抖动导致每 10 分钟反复切跳板与无谓写盘！
            if (isAutomatic && !onlyOnDeadHop && !string.IsNullOrWhiteSpace(ch.AutoBestHopNode))
            {
                var curEntry = ordered.FirstOrDefault(x => string.Equals(x.Item1, ch.AutoBestHopNode, StringComparison.OrdinalIgnoreCase));
                if (curEntry != null && curEntry.Item2 > 0 && curEntry.Item2 < 250)
                {
                    int deltaMs = curEntry.Item2 - bestHopMs;
                    bool significantlyFaster = deltaMs >= 35 && bestHopMs <= (int)(curEntry.Item2 * 0.75);
                    if (!significantlyFaster)
                    {
                        return false;
                    }
                }
            }

            // 队列内原子复核暂停态、配置一致性、执行切组并回读核验：任一步失败绝不伪造成功或改写当前跳板！
            long rev = _routing.CurrentRevision;
            bool needSwitch = !string.Equals(ch.AutoBestHopNode, bestHop, StringComparison.OrdinalIgnoreCase);
            var switchResult = await _gateway.RunSerializedAsync("SwitchStaticHop", token =>
            {
                var curSnap = _state.GetSnapshot();
                if (curSnap.Settings.RepairSuspended)
                    return new KernelOpResult { Ok = false, FailedStep = "队列内暂停态复核", Message = "测速期间已暂停分流，已放弃切换前置跳板" };
                if (isAutomatic && !onlyOnDeadHop && !curSnap.Settings.AutoFailoverEnabled)
                    return new KernelOpResult { Ok = false, FailedStep = "队列内自动授权复核", Message = "自动换线授权已关闭，放弃切换前置跳板" };

                var curCh = _store.LoadVault().FindById(ch.Id);
                if (curCh == null || !curCh.IsUsable || curCh.HopMode != StaticHopMode.Auto ||
                    !string.Equals(curCh.Host, ch.Host, StringComparison.OrdinalIgnoreCase) || curCh.Port != ch.Port)
                    return new KernelOpResult { Ok = false, FailedStep = "通道配置变更复核", Message = "测速期间通道配置已变化，已丢弃过期优选结果" };

                if (needSwitch)
                {
                    var sw = _gateway.SwitchGroupInsideQueue("StaticAutoHop", "优选自有固定 IP 前置跳板（不改固定落地）", rev, ch.ClashHopGroupName, bestHop, isAutomatic: isAutomatic, allowWhilePaused: false, timeoutMs: 3500, ct: token);
                    if (!sw.Ok)
                        return new KernelOpResult { Ok = false, FailedStep = "切换自有跳板组", Message = "切换前置跳板被内核拒绝：" + sw.Error };

                    // 回读 /proxies 核实 PP-STATIC-HOP 当前选中节点确已切到 bestHop
                    var rb = _mihomo.GetJson("/proxies", 2500, token);
                    if (!rb.Ok || rb.Data == null)
                        return new KernelOpResult { Ok = false, FailedStep = "回读核验前置跳板", Message = "切组后回读 /proxies 失败，无法确认跳板已切换" };
                    var liveProxies = Core.Json.JsonCodec.Obj(rb.Data, "proxies");
                    var liveHopObj = Core.Json.JsonCodec.Obj(liveProxies, ch.ClashHopGroupName);
                    string actualNow = Core.Json.JsonCodec.Str(liveHopObj, "now", "");
                    if (!string.IsNullOrEmpty(actualNow) && !string.Equals(actualNow, bestHop, StringComparison.OrdinalIgnoreCase))
                        return new KernelOpResult { Ok = false, FailedStep = "回读核验前置跳板", Message = "回读跳板组实际选中为「" + actualNow + "」与目标不一致" };
                }
                return new KernelOpResult { Ok = true, Message = "前置跳板已切换并经回读核实" };
            }, ct).ConfigureAwait(false);

            if (!switchResult.Ok)
            {
                _audit?.Record("STATIC", "前置跳板未生效（已放弃更新当前跳板）：" + switchResult.Message);
                return false;
            }

            bool updatedApplied = false;
            string err;
            _store.UpdateStaticChannelAtomic(ch.Id, latest =>
            {
                if (!latest.IsUsable || latest.HopMode != StaticHopMode.Auto ||
                    !string.Equals(latest.Host, ch.Host, StringComparison.OrdinalIgnoreCase) ||
                    latest.Port != ch.Port)
                    return latest;
                latest.AutoBestHopNode = bestHop;
                latest.AutoBestDelayMs = bestHopMs;
                latest.AutoBestUpdatedAtTicks = DateTime.UtcNow.Ticks;
                latest.AutoBestHopPool = topPool;
                updatedApplied = true;
                return latest;
            }, out err);

            if (!updatedApplied) return false;

            _state.Update(s =>
            {
                var rt = s.StaticRuntimes.FirstOrDefault(x => string.Equals(x.ChannelId, ch.Id, StringComparison.OrdinalIgnoreCase));
                if (rt != null)
                {
                    rt.CurrentHopNode = bestHop;
                    // 更换跳板后撤销旧独立出口结论
                    if (needSwitch && rt.HealthStage == StaticHealthStage.ExitVerified)
                    {
                        rt.HealthStage = rt.InKernel && rt.DelayMs > 0 ? StaticHealthStage.ChannelReachable : StaticHealthStage.ConfiguredOnly;
                        rt.VerifiedExitHint = "";
                        rt.ObservedExitAtUtc = null;
                    }
                }
            });
            _audit?.Record("STATIC", "固定 IP 优选前置中转完成（" + ordered.Count + "/" + physicals.Count + " 可达，跳板延迟 " + bestHopMs + "ms）");
            return true;
        }
    }
}
