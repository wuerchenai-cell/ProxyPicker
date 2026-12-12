using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Json;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;

namespace ProxyPicker.Engine
{
    /// <summary>
    /// 实时 3 路网速采样、活跃连接错路识别，以及“随 Clash 同开同关”守望机（铁律：退出 ProxyPicker 绝不碰 Clash 窗口）。
    /// </summary>
    public sealed class TrafficAndCompanionService
    {
        readonly IMihomoClient _mihomo;
        readonly IProcessTreeScanner _procScanner;
        readonly AppStateStore _state;
        readonly IAuditSink _audit;

        Dictionary<string, long> _prevConnBytes = new Dictionary<string, long>(StringComparer.Ordinal);
        DateTime _lastSampleUtc = DateTime.MinValue;
        int _hostMissingRounds;

        public event Action HostClosedAutoExitRequested;
        public event Action<long, long, long> TrafficPointSampled;

        public TrafficAndCompanionService(
            IMihomoClient mihomo,
            IProcessTreeScanner procScanner,
            AppStateStore state,
            IAuditSink audit)
        {
            _mihomo = mihomo;
            _procScanner = procScanner;
            _state = state;
            _audit = audit;
        }

        /// <summary>每 1.5 秒轻量拉取内核实时连接与模式：计算三路瞬时网速 + 标记错路连接 + 同步 Clash 首页手动切线。</summary>
        public void PollOnce(CancellationToken ct = default)
        {
            var snap = _state.GetSnapshot();

            // 1. 若开启了随 Clash 同关，实时核验宿主是否仍在运行（连续 2 轮进程与内核双重离线才触发平滑跟随退出）
            if (snap.Settings.Companion.FollowEnabled && snap.Settings.Companion.FollowAutoExit &&
                !string.IsNullOrWhiteSpace(snap.Settings.Companion.FollowAppExe))
            {
                bool hostRunning = _procScanner.IsProcessRunning(snap.Settings.Companion.FollowAppExe);
                if (!hostRunning && !snap.Kernel.Connected)
                {
                    if (++_hostMissingRounds >= 2)
                    {
                        _audit?.Record("COMPANION", "检测到代理软件已关闭（" + snap.Settings.Companion.FollowAppExe + "），自动干净退出");
                        HostClosedAutoExitRequested?.Invoke();
                        return;
                    }
                }
                else
                {
                    _hostMissingRounds = 0;
                }
            }

            if (!snap.Kernel.Connected) return;

            var connRes = _mihomo.GetJson("/connections", 2000, ct);
            if (!connRes.Ok || connRes.Data == null) return;

            var arr = JsonCodec.Arr(connRes.Data, "connections") ?? new object[0];
            var nowUtc = DateTime.UtcNow;
            double dtSec = _lastSampleUtc == DateTime.MinValue ? 1.5 : Math.Max(0.4, Math.Min(5.0, (nowUtc - _lastSampleUtc).TotalSeconds));
            _lastSampleUtc = nowUtc;

            // R10：与应用规则编译使用完全一致的精确路径正则 + 裸进程名 + 固定通道 ID 判定，绝不排除路径规则！
            var ruleByExe = new Dictionary<string, AppRouteRule>(StringComparer.OrdinalIgnoreCase);
            var pathRules = new List<Tuple<System.Text.RegularExpressions.Regex, AppRouteRule>>();
            var pathRuleExeHints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in snap.SavedRules ?? new List<AppRouteRule>())
            {
                if (r == null) continue;
                if (r.IsPathRule)
                {
                    try
                    {
                        var rx = new System.Text.RegularExpressions.Regex(r.PathRegex.Trim(), System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                        pathRules.Add(Tuple.Create(rx, r));
                        string exeHint = ExtractExeNameHintFromRegex(r.PathRegex);
                        if (!string.IsNullOrEmpty(exeHint)) pathRuleExeHints.Add(exeHint);
                    }
                    catch (ArgumentException ex)
                    {
                        _audit?.Record("RULE_REGEX", "跳过无法编译的路径正则规则（" + r.PathRegex + "）：" + ex.Message);
                    }
                }
                else if (!string.IsNullOrWhiteSpace(r.Exe))
                {
                    ruleByExe[ProcessTreeRouter.NormalizeExe(r.Exe)] = r;
                }
            }

            // 把已学习到的专属运行时路径映射到对应主软件规则，保证与真实内核规则同口径
            var learnedPathRules = new List<Tuple<string, AppRouteRule>>();
            if (snap.Settings?.LearnedRuntimePaths != null)
            {
                foreach (var kv in snap.Settings.LearnedRuntimePaths)
                {
                    AppRouteRule ownerRule;
                    if (!ruleByExe.TryGetValue(ProcessTreeRouter.NormalizeExe(kv.Key), out ownerRule)) continue;
                    foreach (var lp in kv.Value ?? new List<string>())
                    {
                        if (!string.IsNullOrWhiteSpace(lp))
                            learnedPathRules.Add(Tuple.Create(lp.Trim(), ownerRule));
                    }
                }
            }

            bool isRuleMode = string.IsNullOrEmpty(snap.Kernel.Mode) || snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase);
            var nextMap = new Dictionary<string, long>(StringComparer.Ordinal);
            var liveList = new List<LiveConnectionItem>();
            long deltaPrimary = 0, deltaStatic = 0, deltaDirect = 0;

            foreach (var it in arr)
            {
                var o = JsonCodec.AsObject(it);
                if (o == null) continue;
                string id = JsonCodec.Str(o, "id", "");
                long up = JsonCodec.Long(o, "upload", 0);
                long dn = JsonCodec.Long(o, "download", 0);
                long total = up + dn;

                long prev;
                long delta = _prevConnBytes.TryGetValue(id, out prev) && total >= prev ? (total - prev) : 0;
                nextMap[id] = total;

                var meta = JsonCodec.Obj(o, "metadata");
                string proc = JsonCodec.Str(meta, "process", "");
                string procPath = JsonCodec.Str(meta, "processPath", "");
                string host = JsonCodec.Str(meta, "host", "");
                if (string.IsNullOrEmpty(host)) host = JsonCodec.Str(meta, "destinationIP", "");
                string net = JsonCodec.Str(meta, "network", "tcp");

                var chainsArr = JsonCodec.Arr(o, "chains") ?? new object[0];
                var chains = chainsArr.Where(c => c != null).Select(c => c.ToString()).ToList();

                string actualStaticProxy = chains.FirstOrDefault(c => c.StartsWith("PP-STATIC-", StringComparison.OrdinalIgnoreCase)) ?? "";
                bool isStatic = !string.IsNullOrEmpty(actualStaticProxy);
                bool isDirect = chains.Any(c => c.Equals("DIRECT", StringComparison.OrdinalIgnoreCase));
                bool isReject = chains.Any(c => c.StartsWith("REJECT", StringComparison.OrdinalIgnoreCase));

                if (!isReject)
                {
                    if (isStatic) deltaStatic += delta;
                    else if (isDirect) deltaDirect += delta;
                    else deltaPrimary += delta;
                }

                // R10：优先按完整 ProcessPath 匹配路径规则与专属运行时路径，再按裸进程名匹配；区分不同固定通道 ID！
                string normExe = ProcessTreeRouter.NormalizeExe(proc);
                string trimmedPath = (procPath ?? "").Trim();
                AppRouteRule matchedRule = null;
                bool uncertain = false;

                if (!string.IsNullOrEmpty(trimmedPath))
                {
                    foreach (var pr in pathRules)
                    {
                        if (pr.Item1.IsMatch(trimmedPath)) { matchedRule = pr.Item2; break; }
                    }
                    if (matchedRule == null)
                    {
                        foreach (var lr in learnedPathRules)
                        {
                            if (trimmedPath.Equals(lr.Item1, StringComparison.OrdinalIgnoreCase) ||
                                trimmedPath.StartsWith(lr.Item1.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
                            {
                                matchedRule = lr.Item2;
                                break;
                            }
                        }
                    }
                }
                else if (pathRuleExeHints.Contains(normExe))
                {
                    // 存在针对该 exe 的路径精确规则，但连接缺少 ProcessPath 证据 → 明确标不确定，不乱猜
                    uncertain = true;
                }

                if (matchedRule == null && !uncertain && !string.IsNullOrEmpty(normExe))
                    ruleByExe.TryGetValue(normExe, out matchedRule);

                RouteChannel expected = matchedRule != null ? matchedRule.Channel : RouteChannel.Direct;
                string expectedStaticId = (matchedRule != null && expected == RouteChannel.StaticChannel)
                    ? (string.IsNullOrWhiteSpace(matchedRule.StaticChannelId) ? StaticChannelProfile.DefaultChannelId : matchedRule.StaticChannelId)
                    : "";
                string expectedStaticProxy = "";
                if (!string.IsNullOrEmpty(expectedStaticId))
                {
                    var chSpec = snap.StaticVault?.FindById(expectedStaticId);
                    expectedStaticProxy = chSpec != null
                        ? chSpec.ClashProxyName
                        : (expectedStaticId.Equals(StaticChannelProfile.DefaultChannelId, StringComparison.OrdinalIgnoreCase)
                            ? StaticChannelProfile.DefaultProxyName
                            : ("PP-STATIC-OUT-" + expectedStaticId.ToUpperInvariant()));
                }

                string ruleName = JsonCodec.Str(o, "rule", "");
                string rulePayload = JsonCodec.Str(o, "rulePayload", "");
                string startRaw = JsonCodec.Str(o, "start", "");
                DateTime parsedStartUtc;
                DateTime? startTimeUtc = ConnectionClassifier.TryParseConnectionStartUtc(startRaw, out parsedStartUtc)
                    ? (DateTime?)parsedStartUtc
                    : null;
                bool routingActive = isRuleMode && snap.Kernel.RulesApplied && !snap.Settings.RepairSuspended;
                bool mismatched = ConnectionClassifier.EvaluateConnectionMismatch(
                    chains, host, rulePayload, expected, expectedStaticProxy, uncertain, routingActive);

                liveList.Add(new LiveConnectionItem
                {
                    Id = id,
                    Process = proc,
                    ProcessPath = procPath,
                    Host = host,
                    Network = net,
                    Rule = ruleName,
                    RulePayload = rulePayload,
                    Chains = chains,
                    UploadBytes = up,
                    DownloadBytes = dn,
                    ExpectedChannel = expected,
                    ExpectedStaticChannelId = expectedStaticId,
                    AttributionUncertain = uncertain,
                    IsMismatched = mismatched,
                    StartTimeUtc = startTimeUtc
                });
            }

            _prevConnBytes = nextMap;
            long pBps = (long)(deltaPrimary / dtSec);
            long sBps = (long)(deltaStatic / dtSec);
            long dBps = (long)(deltaDirect / dtSec);

            TrafficPointSampled?.Invoke(pBps, sBps, dBps);

            _state.Update(s =>
            {
                s.PrimaryBytesPerSec = pBps;
                s.StaticBytesPerSec = sBps;
                s.DirectBytesPerSec = dBps;

                // 统一消费唯一事实来源 ConnectionClassifier 与同实例规则生效时序基线（与 AppCatalog 100% 同源，杜绝分裂！）
                var preIds = s.PreSwitchConnectionIds != null && s.PreSwitchConnectionIds.Count > 0
                    ? new HashSet<string>(s.PreSwitchConnectionIds, StringComparer.Ordinal)
                    : null;
                var connIndex = ConnectionClassifier.BuildObservationIndex(liveList, s.Kernel.PolicyEffectiveAtUtc, preIds);
                var activeStaticProxyNames = connIndex.ActiveStaticProxyNames;
                s.Connections = liveList.Take(200).ToList();

                bool routingActiveNow = (string.IsNullOrEmpty(s.Kernel.Mode) || s.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
                    && s.Kernel.RulesApplied && !s.Settings.RepairSuspended;

                bool observedAnyManaged = false;
                foreach (var a in s.Apps)
                {
                    string expectedStaticProxy = "";
                    if (a.Channel == RouteChannel.StaticChannel)
                    {
                        var chSpec = s.StaticVault?.FindById(a.StaticChannelId);
                        string cid = string.IsNullOrWhiteSpace(a.StaticChannelId) ? StaticChannelProfile.DefaultChannelId : a.StaticChannelId.Trim();
                        expectedStaticProxy = chSpec != null
                            ? chSpec.ClashProxyName
                            : (cid.Equals(StaticChannelProfile.DefaultChannelId, StringComparison.OrdinalIgnoreCase)
                                ? StaticChannelProfile.DefaultProxyName
                                : ("PP-STATIC-OUT-" + cid.ToUpperInvariant()));
                    }
                    var obs = ConnectionClassifier.EvaluateForApp(
                        connIndex, a.Channel, a.Exe, a.FullPath, a.RulePathRegex, a.ChildExes,
                        expectedStaticProxy, s.Settings.Mode, routingActiveNow);
                    a.ActiveConnections = obs.ActiveConnections;
                    a.IsMismatched = obs.IsMismatched;
                    a.HasLegacyRouteConnection = obs.HasLegacyRouteConnection;
                    a.HasUnknownAgeConflict = obs.HasUnknownAgeConflict;
                    a.HasNewMismatch = obs.HasNewMismatch;
                    a.HasNewMatchedConnection = obs.HasNewMatchedConnection;
                    a.ObservedLegacyCount = obs.ObservedLegacyCount;
                    a.ObservedUnknownConflictCount = obs.ObservedUnknownConflictCount;
                    a.ObservedNewMismatchCount = obs.ObservedNewMismatchCount;
                    a.ObservedNewMatchedCount = obs.ObservedNewMatchedCount;
                    a.ObservationVerdict = obs.Verdict;
                    a.HasObservedConnection = obs.HasObservedConnection;
                    a.ObservedRouteText = obs.ObservedRouteText;
                    if (a.Channel != RouteChannel.Direct &&
                        (a.ObservationVerdict == AppObservationVerdict.MatchedExpected || a.ObservationVerdict == AppObservationVerdict.MixedLegacyAndMatched))
                        observedAnyManaged = true;
                }

                foreach (var rt in s.StaticRuntimes)
                {
                    var ch = s.StaticVault.FindById(rt.ChannelId);
                    if (ch != null && rt.InKernel && activeStaticProxyNames.Contains(ch.ClashProxyName))
                    {
                        // R04：观察到连接走过该固定通道只标 ObservedChannelTraffic=true，绝不未经独立公网出口探测就升格为 ExitVerified 或拿代理入口冒充公网出口！
                        rt.ObservedChannelTraffic = true;
                        if (rt.HealthStage == StaticHealthStage.ConfiguredOnly && rt.DelayMs > 0)
                            rt.HealthStage = StaticHealthStage.ChannelReachable;
                    }
                    // R04：已有的独立出口观测超过 10 分钟有效期自动撤销，退回“出口待验证”
                    if (rt.HealthStage == StaticHealthStage.ExitVerified)
                    {
                        bool expired = !rt.ObservedExitAtUtc.HasValue || (DateTime.UtcNow - rt.ObservedExitAtUtc.Value).TotalMinutes > 10;
                        bool incomplete = string.IsNullOrWhiteSpace(rt.ObservedExitIp) || string.IsNullOrWhiteSpace(rt.ObservedExitVerifier);
                        if (expired || incomplete)
                        {
                            rt.HealthStage = rt.InKernel && rt.DelayMs > 0 ? StaticHealthStage.ChannelReachable : StaticHealthStage.ConfiguredOnly;
                            rt.VerifiedExitHint = "";
                            rt.ObservedExitIp = "";
                            rt.ObservedExitVerifier = "";
                            rt.ObservedExitAtUtc = null;
                        }
                    }
                }

                if (s.Kernel.RulesApplied && !s.Settings.RepairSuspended &&
                    (s.Kernel.SyncState == RoutingSyncState.KernelConfirmed || s.Kernel.SyncState == RoutingSyncState.ObservedConnected))
                {
                    s.Kernel.SyncState = observedAnyManaged ? RoutingSyncState.ObservedConnected : RoutingSyncState.KernelConfirmed;
                }
            });
        }

        /// <summary>独立后台守望进程循环（--watch-companion）：仅在代理软件从“未运行→新启动”时静默拉起一次，用户手动退出后绝不反复复活；关闭随动后自动退出。</summary>
        public static void RunStandaloneCompanionWatcher(
            IConfigStore store,
            IProcessTreeScanner scanner,
            IWindowActivator activator,
            string selfExePath,
            string mainMutexName,
            string stopEventName,
            string userExitedEventName = null,
            int pollIntervalMs = 1800)
        {
            bool launchedForCurrentHostSession = IsMutexOpen(mainMutexName);
            int hostOfflineRounds = 0;

            using (var stopEv = new EventWaitHandle(false, EventResetMode.ManualReset, stopEventName))
            using (var userExitedEv = string.IsNullOrWhiteSpace(userExitedEventName)
                ? null
                : new EventWaitHandle(false, EventResetMode.AutoReset, userExitedEventName))
            {
                while (!stopEv.WaitOne(Math.Max(20, pollIntervalMs)))
                {
                    try
                    {
                        if (userExitedEv != null && userExitedEv.WaitOne(0))
                        {
                            // 用户明确手动退出了 ProxyPicker：锁定本轮宿主会话，只要 Clash 未关闭重开就绝不复活！
                            launchedForCurrentHostSession = true;
                        }

                        var st = store.LoadSettings();
                        if (!st.Companion.FollowEnabled || string.IsNullOrWhiteSpace(st.Companion.FollowAppExe))
                        {
                            // 用户已关闭随动开关，后台守望直接退出，绝不赖在后台
                            break;
                        }

                        bool isRunning = scanner.IsProcessRunning(st.Companion.FollowAppExe);
                        if (!isRunning)
                        {
                            // 代理软件已彻底关闭，重置边沿锁，等下次用户新开代理软件时再随动拉起一次
                            if (++hostOfflineRounds >= 2)
                                launchedForCurrentHostSession = false;
                            continue;
                        }

                        hostOfflineRounds = 0;
                        bool mainAlive = IsMutexOpen(mainMutexName);
                        if (mainAlive)
                        {
                            launchedForCurrentHostSession = true;
                            continue;
                        }

                        if (!launchedForCurrentHostSession)
                        {
                            activator.LaunchProcess(selfExePath, "--tray --from-companion");
                            launchedForCurrentHostSession = true;
                        }
                    }
                    catch (Exception ex)
                    {
                        System.Diagnostics.Trace.WriteLine("[ProxyPicker.Companion] " + ex.GetType().Name + ": " + ex.Message);
                    }
                }
            }
        }

        static string ExtractExeNameHintFromRegex(string pathRegex)
        {
            if (string.IsNullOrWhiteSpace(pathRegex)) return "";
            var m = System.Text.RegularExpressions.Regex.Match(pathRegex, @"([A-Za-z0-9._ -]+\\\.exe)\$?$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (!m.Success)
                m = System.Text.RegularExpressions.Regex.Match(pathRegex, @"([A-Za-z0-9._ -]+\.exe)\$?$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            return m.Success ? ProcessTreeRouter.NormalizeExe(m.Groups[1].Value.Replace(@"\.", ".")) : "";
        }

        static bool IsMutexOpen(string name)
        {
            try
            {
                using (var m = Mutex.OpenExisting(name))
                    return m != null;
            }
            catch (WaitHandleCannotBeOpenedException) { return false; }
            catch (UnauthorizedAccessException) { return true; }
        }
    }
}
