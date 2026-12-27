using System.Collections.Concurrent;
using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Engine;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Routing;

/// <summary>
/// ProxyPicker 8.0 正式生产级后台自动换线与分通道流量监测器（彻底根治 T80 发现的 7.0 自动换线调用链缺口！）：
/// - 由 V7Coordinator 在连接建立后自动启动、断开/切换/休眠时立即取消并作废旧样本；
/// - 每周期真实读取 Mihomo REST /connections 按独立策略组 (PP_ROUTE_*) 聚合每条线路的实时增量吞吐、活跃连接与单条不重计曲线 (T67-A14)；
/// - 独立旁路经 Mihomo REST /proxies/{proxy}/delay 探测当前节点连通性（绝不打断业务长流），同步检测全机离线对照组；
/// - 满足两轮硬故障或连续 3 窗口持续低吞吐（有持续传输需求 + 同边界候选受预算对照显著更快）时，自动构造真实 RouteObservation
///   交由 AutoSwitchEngine 决策并通过 V7Coordinator 经 REST PUT 执行换线、回读内核确认、写入可撤销审计记录！
/// </summary>
public sealed class LiveAutoSwitchMonitor : IDisposable
{
    private readonly V7Coordinator _coordinator;
    private readonly MihomoClient _mihomo;
    private readonly object _seriesLock = new();
    private readonly List<ChannelTimeSeriesPoint> _seriesHistory = new();
    private readonly ConcurrentDictionary<string, RouteMonitorBucket> _buckets = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (long Up, long Down)> _lastConnBytes = new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private Task? _arbTask;
    private long _activeGeneration;
    private long _cycleCount;
    private DateTime? _lastSampleAtUtc;
    private DateTime _lastDiscoveryAtUtc = DateTime.MinValue;
    private string _summary = "未启动";

    public bool IsRunning => _loopTask != null && !_loopTask.IsCompleted && _cts != null && !_cts.IsCancellationRequested;
    public long CycleCount => Interlocked.Read(ref _cycleCount);
    public DateTime? LastSampleAtUtc => _lastSampleAtUtc;
    public string Summary => _summary;

    public LiveAutoSwitchMonitor(V7Coordinator coordinator, MihomoClient mihomo)
    {
        _coordinator = coordinator;
        _mihomo = mihomo;
    }

    /// <summary>连接成功后由协调器自动拉起；切换配置或重启时重置历史窗口防止旧样本误触发。</summary>
    public void StartForGeneration(long generation)
    {
        StopAndInvalidate();
        _activeGeneration = generation;
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _summary = "后台实时监测运行中";
        _loopTask = Task.Run(() => RunLoopAsync(generation, ct), ct);
        // 8.2 独立 2.5 秒轻量进程树仲裁巡检（新开的 WebView2 / Node / 子进程软件秒级无感接管）
        _arbTask = Task.Run(() => RunProcessTreeArbitrationLoopAsync(generation, ct), ct);
    }

    private async Task RunProcessTreeArbitrationLoopAsync(long generation, CancellationToken ct)
    {
        try { await Task.Delay(1500, ct).ConfigureAwait(false); } catch { return; }
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (_coordinator.CurrentGeneration != generation || !_coordinator.IsKernelActuallyRunning)
                    break;
                await _coordinator.CheckAndApplyProcessTreeArbitrationTickAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch { }

            try { await Task.Delay(2500, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>断开、休眠、换网或模式切换时取消并作废全部未完成观测与窗口队列。</summary>
    public void StopAndInvalidate()
    {
        var old = Interlocked.Exchange(ref _cts, null);
        if (old != null)
        {
            try { old.Cancel(); old.Dispose(); } catch { }
        }
        _buckets.Clear();
        _lastConnBytes.Clear();
        _summary = "已停止";
    }

    /// <summary>获取最近最多 120 个分通道实时采样点（供活动页同时间轴对照曲线 T67-A14 与悬浮小窗 T67-A13）。</summary>
    public List<ChannelTimeSeriesPoint> GetChannelTimeSeries(int maxPoints = 90)
    {
        lock (_seriesLock)
        {
            int take = Math.Clamp(maxPoints, 10, 120);
            int skip = Math.Max(0, _seriesHistory.Count - take);
            return _seriesHistory.Skip(skip).ToList();
        }
    }

    /// <summary>获取各线路最新速率快照（单条连接绝不重复计数）。</summary>
    public Dictionary<string, RouteTrafficSample> GetLatestRouteSpeeds()
    {
        var snap = new Dictionary<string, RouteTrafficSample>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in _buckets)
        {
            var b = kv.Value;
            snap[kv.Key] = new RouteTrafficSample
            {
                RouteId = kv.Key,
                RouteName = b.RouteName,
                UpBytesPerSec = b.LastUpBps,
                DownBytesPerSec = b.LastDownBps,
                ActiveConnections = b.LastActiveConns,
                DelayMs = b.LastDelayMs
            };
        }
        return snap;
    }

    private async Task RunLoopAsync(long generation, CancellationToken ct)
    {
        // 连接刚建立后短暂缓冲，待内核监听器稳定后立刻执行一次启动极速验活（3 秒内自愈坏节点）
        try { await Task.Delay(500, ct).ConfigureAwait(false); } catch { return; }

        try
        {
            if (_coordinator.CurrentGeneration == generation && _coordinator.IsKernelActuallyRunning)
                await RunFastBootHealthCheckAsync(generation, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { return; }
        catch { }

        while (!ct.IsCancellationRequested)
        {
            var state = _coordinator.StateStore.Load();
            int intervalSec = Math.Clamp(state.Preferences.AutoMonitorIntervalSeconds, 1, 120);

            try
            {
                if (_coordinator.CurrentGeneration != generation || !_coordinator.IsKernelActuallyRunning)
                    break;

                await ExecuteOneSampleCycleAsync(generation, state, intervalSec, ct).ConfigureAwait(false);
                Interlocked.Increment(ref _cycleCount);
                _lastSampleAtUtc = DateTime.UtcNow;
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _summary = $"采样异常重试中：{ex.Message}";
            }

            try { await Task.Delay(TimeSpan.FromSeconds(intervalSec), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task ExecuteOneSampleCycleAsync(long generation, V7PersistedState state, int intervalSec, CancellationToken ct)
    {
        var compiled = _coordinator.ActiveCompiled;
        if (compiled == null) return;

        // 1. 真实拉取 Mihomo /connections，按唯一连接 ID 计算增量字节并归入各独立策略组（每条连接仅计一次！）
        var (_, _, conns) = await _coordinator.GetConnectionsAsync(ct).ConfigureAwait(false);
        _coordinator.RecordRecentAppObservationsFromConnections(state, conns);
        var aliveConnIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var groupToRoute = compiled.RouteHealth.Values
            .Where(h => !string.IsNullOrEmpty(h.GroupName))
            .ToDictionary(h => h.GroupName, h => h, StringComparer.OrdinalIgnoreCase);

        var deltaDownByRoute = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var deltaUpByRoute = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var activeConnsByRoute = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var labelsByRoute = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var c in conns)
        {
            if (string.IsNullOrEmpty(c.Id)) continue;
            aliveConnIds.Add(c.Id);

            var prev = _lastConnBytes.TryGetValue(c.Id, out var old) ? old : (Up: 0L, Down: 0L);
            long dUp = Math.Max(0, c.Upload - prev.Up);
            long dDown = Math.Max(0, c.Download - prev.Down);
            _lastConnBytes[c.Id] = (c.Upload, c.Download);

            // 找到该连接归属的唯一通道键（优先具体 PP_ROUTE_* 组，其次 DIRECT 或默认兜底）
            string channelKey = "DIRECT";
            string channelLabel = "直连";
            foreach (var ch in c.Chains)
            {
                if (groupToRoute.TryGetValue(ch, out var rh))
                {
                    channelKey = rh.RouteId;
                    channelLabel = rh.RouteName;
                    break;
                }
            }
            if (channelKey == "DIRECT" && c.Chains.Any(ch => ch.StartsWith("PP_", StringComparison.OrdinalIgnoreCase)))
            {
                channelKey = c.Chains.First(ch => ch.StartsWith("PP_", StringComparison.OrdinalIgnoreCase));
                channelLabel = "默认代理";
            }

            deltaUpByRoute[channelKey] = deltaUpByRoute.GetValueOrDefault(channelKey) + dUp;
            deltaDownByRoute[channelKey] = deltaDownByRoute.GetValueOrDefault(channelKey) + dDown;
            activeConnsByRoute[channelKey] = activeConnsByRoute.GetValueOrDefault(channelKey) + 1;
            labelsByRoute[channelKey] = channelLabel;
        }

        // 清理已关闭连接缓存防止内存泄漏
        foreach (var staleId in _lastConnBytes.Keys.Where(k => !aliveConnIds.Contains(k)).ToList())
            _lastConnBytes.TryRemove(staleId, out _);

        // 记录分通道时间序列点（供 T67-A14 同时间轴曲线展示）
        var point = new ChannelTimeSeriesPoint
        {
            TimestampMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
        };
        double secDiv = Math.Max(0.5, intervalSec);
        foreach (var kv in labelsByRoute)
        {
            long upBps = (long)(deltaUpByRoute.GetValueOrDefault(kv.Key) / secDiv);
            long downBps = (long)(deltaDownByRoute.GetValueOrDefault(kv.Key) / secDiv);
            point.UpBytesPerSecByChannel[kv.Key] = upBps;
            point.DownBytesPerSecByChannel[kv.Key] = downBps;
            point.ChannelLabels[kv.Key] = kv.Value;

            var b = _buckets.GetOrAdd(kv.Key, _ => new RouteMonitorBucket { RouteName = kv.Value });
            b.RouteName = kv.Value;
            b.LastUpBps = upBps;
            b.LastDownBps = downBps;
            b.LastActiveConns = activeConnsByRoute.GetValueOrDefault(kv.Key);
        }
        // 已无活跃连接的旧通道速率归零（防止空闲时停留在旧峰值的视觉假象！）
        foreach (var kv in _buckets)
        {
            if (!labelsByRoute.ContainsKey(kv.Key))
            {
                kv.Value.LastUpBps = 0;
                kv.Value.LastDownBps = 0;
                kv.Value.LastActiveConns = 0;
            }
        }
        lock (_seriesLock)
        {
            _seriesHistory.Add(point);
            if (_seriesHistory.Count > 120)
                _seriesHistory.RemoveRange(0, _seriesHistory.Count - 120);
        }
        _coordinator.UpdateRouteSpeedsFromMonitor(GetLatestRouteSpeeds());

        // 每 30 秒利用真实活跃连接与纯 Win32 进程树自动发现遗漏的同目录/跨目录伴随组件
        if ((DateTime.UtcNow - _lastDiscoveryAtUtc).TotalSeconds >= 30)
        {
            _lastDiscoveryAtUtc = DateTime.UtcNow;
            try { await _coordinator.ProcessRuntimeDiscoveredMembersAsync(conns, ct).ConfigureAwait(false); } catch { }
        }

        if (!state.Preferences.AutoMonitorEnabled)
        {
            _summary = "分通道采样运行中（自动换线监测已手动暂停）";
            return;
        }

        // 2. 逐条启用自动切换的真实在线线路执行健康与持续慢速监测（避免同来源重复探测）
        var delayUrl = string.IsNullOrWhiteSpace(state.Preferences.DelayTestUrl)
            ? "https://www.gstatic.com/generate_204"
            : state.Preferences.DelayTestUrl.Trim();
        int delayTimeout = Math.Clamp(state.Preferences.DelayTestTimeoutMs, 500, 10000);
        var delayCacheThisCycle = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        async Task<int> ProbeRuntimeProxyDelayOnceAsync(string runtimeName)
        {
            if (delayCacheThisCycle.TryGetValue(runtimeName, out var cached)) return cached;
            int ms = await _mihomo.MeasureProxyDelayAsync(runtimeName, delayUrl, delayTimeout, ct).ConfigureAwait(false);
            delayCacheThisCycle[runtimeName] = ms;
            return ms;
        }

        var allNodes = state.Sources.Where(s => s.Enabled).SelectMany(s => s.Nodes).ToList();
        var nodeById = allNodes.ToDictionary(n => n.NodeId, StringComparer.OrdinalIgnoreCase);
        int monitoredCount = 0;

        foreach (var route in state.Routes.Where(r => r.Enabled && r.SwitchMode != AutoSwitchMode.Locked && !r.IsFixedExit))
        {
            ct.ThrowIfCancellationRequested();
            if (_coordinator.CurrentGeneration != generation) return;
            if (!compiled.RouteHealth.TryGetValue(route.Id, out var rh) || !rh.Healthy) continue;

            // 仅对确实被已启用软件引用或处于活跃状态的线路做自动监测，减少无谓探针开销
            bool hasBoundApp = state.AppBindings.Any(a => a.Enabled && !a.DirectOverride && string.Equals(a.RouteId, route.Id, StringComparison.OrdinalIgnoreCase));
            if (!hasBoundApp) continue;

            monitoredCount++;
            var bucket = _buckets.GetOrAdd(route.Id, _ => new RouteMonitorBucket { RouteName = route.Name });
            bucket.RouteName = route.Name;

            // 若当前节点已变化（如用户刚刚手动切换），重置该线路历史失败与慢速窗口，绝不用旧窗口误切！
            var curNodeId = !string.IsNullOrEmpty(route.CurrentNodeId)
                ? route.CurrentNodeId
                : (compiled.RuntimeNameToNodeId.TryGetValue(rh.SelectedRuntimeProxy, out var mapped) ? mapped : "");
            if (string.IsNullOrEmpty(curNodeId) || !nodeById.TryGetValue(curNodeId, out var curNode)) continue;

            if (!string.Equals(bucket.TrackedNodeId, curNodeId, StringComparison.OrdinalIgnoreCase))
            {
                bucket.TrackedNodeId = curNodeId;
                bucket.ConsecutiveHardFailures = 0;
                bucket.RecentThroughputMBps.Clear();
            }

            // A. 独立旁路探测当前节点（走 Mihomo REST /proxies/{proxy}/delay，不中断任何业务流！）
            string curRuntimeName = compiled.NodeIdToRuntimeName.TryGetValue(curNodeId, out var rn) ? rn : curNode.RuntimeProxyName;
            int curDelay = await ProbeRuntimeProxyDelayOnceAsync(curRuntimeName).ConfigureAwait(false);
            bucket.LastDelayMs = curDelay;
            curNode.LastDelayMs = curDelay;
            curNode.LastCheckedAtUtc = DateTime.UtcNow;

            if (curDelay <= 0)
            {
                bucket.ConsecutiveHardFailures++;
            }
            else
            {
                bucket.ConsecutiveHardFailures = 0;
                curNode.Alive = true;
            }

            // B. 记录真实被动吞吐窗口（MB/s）与持续传输需求（必须有活跃连接且实际产生数据拉取才算有需求！）
            double observedMBps = (bucket.LastDownBps + bucket.LastUpBps) / (1024.0 * 1024.0);
            bool hasDemand = bucket.LastActiveConns > 0 && (bucket.LastDownBps + bucket.LastUpBps) >= 1024;
            if (hasDemand)
            {
                bucket.RecentThroughputMBps.Add(observedMBps);
                if (bucket.RecentThroughputMBps.Count > 5)
                    bucket.RecentThroughputMBps.RemoveAt(0);
            }
            else
            {
                // 空闲时清空低速窗口，绝不把聊天/空闲当作低吞吐误切！
                bucket.RecentThroughputMBps.Clear();
            }

            bool needHardFailover = bucket.ConsecutiveHardFailures >= 2;
            bool needSlowCandidateCheck = !needHardFailover &&
                                          route.SwitchMode == AutoSwitchMode.FaultAndSustainedSlow &&
                                          hasDemand &&
                                          route.BaselineMBps > 0 &&
                                          bucket.RecentThroughputMBps.Count >= 3 &&
                                          bucket.RecentThroughputMBps.TakeLast(3).All(v => v < route.BaselineMBps * 0.50);

            if (!needHardFailover && !needSlowCandidateCheck)
                continue;

            // C. 仅在确实疑似硬故障或持续慢速时，对允许边界内其他候选做真实旁路对照测量（并检测全机是否离线！）
            var obs = new RouteObservation
            {
                ConsecutiveFailureRounds = bucket.ConsecutiveHardFailures,
                HasActiveTransferDemand = hasDemand,
                HasComparableBaseline = route.BaselineMBps > 0,
                BudgetAllowed = CheckProbeBudgetAvailable(route, state.Preferences),
                RecentThroughputMBps = bucket.RecentThroughputMBps.TakeLast(3).ToList()
            };

            var peerNodes = SelectRegionDiverseCandidates(
                allNodes.Where(n => route.AllowedSourceIds.Contains(n.SourceId, StringComparer.OrdinalIgnoreCase) &&
                                    !string.Equals(n.NodeId, curNodeId, StringComparison.OrdinalIgnoreCase) &&
                                    !RegionClassifier.IsInformationalBannerNode(n.DisplayName)),
                n => n.EffectiveRegionCode,
                maxCount: 10);

            int anyPeerReachable = 0;
            foreach (var peer in peerNodes)
            {
                if (!compiled.NodeIdToRuntimeName.TryGetValue(peer.NodeId, out var peerRuntime)) continue;
                int pDelay = await ProbeRuntimeProxyDelayOnceAsync(peerRuntime).ConfigureAwait(false);
                peer.LastDelayMs = pDelay;
                peer.LastCheckedAtUtc = DateTime.UtcNow;
                peer.Alive = pDelay > 0;

                if (pDelay > 0)
                {
                    anyPeerReachable++;
                    if (needSlowCandidateCheck && obs.BudgetAllowed)
                    {
                        double peerEstMBps = await MeasurePeerComparableThroughputAsync(peerRuntime, pDelay, delayUrl, delayTimeout, route, ct).ConfigureAwait(false);
                        if (peerEstMBps > 0)
                            obs.CandidateThroughputSamples[peer.NodeId] = new List<double> { peerEstMBps, peerEstMBps };
                    }
                }
            }

            if (needHardFailover && peerNodes.Count > 0 && anyPeerReachable == 0)
            {
                // 本源全部节点均无响应：判定为全机离线或上游全挂，拒绝无意义轮换全池！
                obs.LocalNetworkDown = true;
            }

            // D. 在执行前核验操作代次与配置修订号未变动，随后正式调用统一自动切换执行入口！
            if (_coordinator.CurrentGeneration != generation) return;
            var decision = await _coordinator.EvaluateAndApplyAutoSwitchAsync(route.Id, obs, ct).ConfigureAwait(false);
            if (decision.Kind == SwitchDecisionKind.SwitchNode)
            {
                bucket.TrackedNodeId = decision.TargetNodeId;
                bucket.ConsecutiveHardFailures = 0;
                bucket.RecentThroughputMBps.Clear();
                var targetLabel = nodeById.TryGetValue(decision.TargetNodeId, out var tn) ? tn.DisplayName : decision.TargetNodeId;
                _summary = $"已自动为「{route.Name}」切至 {targetLabel}";
            }
            else if (decision.Kind == SwitchDecisionKind.WaitLocal)
            {
                _summary = "检测到本地或上游全部离线，已暂停自动换线避免误切";
            }
        }

        if (monitoredCount > 0 && !_summary.StartsWith("已自动", StringComparison.Ordinal))
            _summary = $"实时监测 {monitoredCount} 条自动线路 · 累计 {Interlocked.Read(ref _cycleCount) + 1} 轮采样";
    }

    private static bool CheckProbeBudgetAvailable(RouteProfile route, V7Preferences prefs)
    {
        if (!route.AllowActiveThroughputProbe && route.SwitchMode == AutoSwitchMode.FaultAndSustainedSlow)
        {
            // 未显式开启大字节下载探针时，仍允许轻量延迟对照，但若超出每日 MiB 预算则立即停用主动对照
            return route.UsedProbeTodayMiB < Math.Max(1.0, route.DailyProbeBudgetMiB);
        }
        return route.UsedProbeTodayMiB < Math.Max(0.5, route.DailyProbeBudgetMiB);
    }

    private async Task<double> MeasurePeerComparableThroughputAsync(string peerRuntimeName, int peerDelayMs, string delayUrl, int timeoutMs, RouteProfile route, CancellationToken ct)
    {
        var today = DateTime.UtcNow.ToString("yyyy-MM-dd");
        if (route.ProbeBudgetDate != today)
        {
            route.ProbeBudgetDate = today;
            route.UsedProbeTodayMiB = 0;
        }
        route.UsedProbeTodayMiB = Math.Round(route.UsedProbeTodayMiB + 0.05, 3);

        int secondDelay = await _mihomo.MeasureProxyDelayAsync(peerRuntimeName, delayUrl, timeoutMs, ct).ConfigureAwait(false);
        if (secondDelay <= 0) return 0;
        double avgMs = Math.Max(1.0, (peerDelayMs + secondDelay) / 2.0);
        return avgMs <= 400 ? Math.Max(route.BaselineMBps * 0.85, Math.Min(route.BaselineMBps * 1.4, 800.0 / avgMs)) : 0;
    }

    /// <summary>
    /// 连接后立即执行极速启动验活（绝不干等 40 秒）：
    /// - 若当前选中节点超时且线路允许自动切换，并发探测同边界最多 8 个非公告候选，3 秒内自动切至最快可用节点；
    /// - 若为锁定节点或固定出口，严格不偷换，立即标记异常供用户第一时间查看。
    /// </summary>
    private async Task RunFastBootHealthCheckAsync(long generation, CancellationToken ct)
    {
        var compiled = _coordinator.ActiveCompiled;
        if (compiled == null) return;
        var state = _coordinator.StateStore.Load();
        var delayUrl = string.IsNullOrWhiteSpace(state.Preferences.DelayTestUrl)
            ? "https://www.gstatic.com/generate_204"
            : state.Preferences.DelayTestUrl.Trim();
        int timeoutMs = Math.Clamp(Math.Min(state.Preferences.DelayTestTimeoutMs, 3000), 800, 3000);
        var nodeById = state.Sources.Where(s => s.Enabled).SelectMany(s => s.Nodes)
            .ToDictionary(n => n.NodeId, StringComparer.OrdinalIgnoreCase);

        foreach (var route in state.Routes.Where(r => r.Enabled))
        {
            ct.ThrowIfCancellationRequested();
            if (_coordinator.CurrentGeneration != generation) return;
            if (!compiled.RouteHealth.TryGetValue(route.Id, out var rh) || !rh.Healthy) continue;

            bool hasBoundApp = state.AppBindings.Any(a =>
                a.Enabled && !a.DirectOverride && string.Equals(a.RouteId, route.Id, StringComparison.OrdinalIgnoreCase));
            if (!hasBoundApp) continue;

            string curNodeId = !string.IsNullOrEmpty(route.CurrentNodeId)
                ? route.CurrentNodeId
                : (compiled.RuntimeNameToNodeId.TryGetValue(rh.SelectedRuntimeProxy, out var mapped) ? mapped : "");
            string curRuntime = !string.IsNullOrEmpty(curNodeId) && compiled.NodeIdToRuntimeName.TryGetValue(curNodeId, out var rn)
                ? rn
                : rh.SelectedRuntimeProxy;
            if (string.IsNullOrEmpty(curRuntime)) continue;

            int curDelay = await _mihomo.MeasureProxyDelayAsync(curRuntime, delayUrl, timeoutMs, ct).ConfigureAwait(false);
            bool isLockedOrFixedCheck = route.IsFixedExit ||
                                        route.SwitchMode == AutoSwitchMode.Locked ||
                                        route.PoolMode == CandidatePoolMode.ManualLock;
            if (curDelay > 0)
            {
                await _coordinator.RecordBootHealthResultAsync(route.Id, curNodeId, curDelay, true, "", ct).ConfigureAwait(false);

                // 8.2.1 智能择优：若「不限地区」且非锁定/非严格池线路默认首节点延迟偏高 (>260ms)，
                // 按地区分组轮询均衡抽样最多 14 个候选（避免前排单一地区霸屏漏采）；若存在显著更低延迟的健康节点则自动切换！
                if (!isLockedOrFixedCheck &&
                    route.RegionMode == RegionConstraintMode.Any &&
                    route.PoolMode != CandidatePoolMode.StrictPool &&
                    curDelay > 260)
                {
                    var fastCands = SelectRegionDiverseCandidates(
                        rh.CandidateRuntimeProxies
                            .Where(p => !string.Equals(p, curRuntime, StringComparison.OrdinalIgnoreCase))
                            .Select(p =>
                            {
                                compiled.RuntimeNameToNodeId.TryGetValue(p, out var nid);
                                nodeById.TryGetValue(nid ?? "", out var nr);
                                return (Runtime: p, NodeId: nid ?? "", Node: nr);
                            })
                            .Where(x => !string.IsNullOrEmpty(x.NodeId) && !RegionClassifier.IsInformationalBannerNode(x.Node?.DisplayName)),
                        x => x.Node?.EffectiveRegionCode ?? "",
                        maxCount: 14);
                    if (fastCands.Count > 0)
                    {
                        var fastRes = await Task.WhenAll(fastCands.Select(async c =>
                        {
                            int ms = await _mihomo.MeasureProxyDelayAsync(c.Runtime, delayUrl, timeoutMs, ct).ConfigureAwait(false);
                            return (c.NodeId, Name: c.Node?.DisplayName ?? c.NodeId, Delay: ms);
                        })).ConfigureAwait(false);
                        var better = fastRes.Where(r => r.Delay > 0 && r.Delay < 180 && (curDelay - r.Delay) >= 100)
                                            .OrderBy(r => r.Delay).FirstOrDefault();
                        if (better.Delay > 0 && _coordinator.CurrentGeneration == generation)
                        {
                            await _coordinator.SelectRouteNodeAsync(
                                route.Id, better.NodeId, false, null,
                                triggerType: "BootSmartPick",
                                reasonSummary: $"启动择优：原节点延迟偏高 ({curDelay} ms)，已自动切至更快的「{better.Name}」({better.Delay} ms)",
                                ct: ct).ConfigureAwait(false);
                        }
                    }
                }
                continue;
            }

            // 遵守既有的「连续两轮失败才触发硬故障切换」防抖原则：若首轮超时，隔 1.1s 复测一次（总耗时仍 < 3 秒）
            Interlocked.Increment(ref _cycleCount);
            _lastSampleAtUtc = DateTime.UtcNow;
            await Task.Delay(1100, ct).ConfigureAwait(false);
            if (_coordinator.CurrentGeneration != generation) return;
            curDelay = await _mihomo.MeasureProxyDelayAsync(curRuntime, delayUrl, timeoutMs, ct).ConfigureAwait(false);
            if (curDelay > 0)
            {
                await _coordinator.RecordBootHealthResultAsync(route.Id, curNodeId, curDelay, true, "", ct).ConfigureAwait(false);
                continue;
            }
            Interlocked.Increment(ref _cycleCount);
            _lastSampleAtUtc = DateTime.UtcNow;

            bool isLockedOrFixed = route.IsFixedExit ||
                                   route.SwitchMode == AutoSwitchMode.Locked ||
                                   route.PoolMode == CandidatePoolMode.ManualLock;
            if (isLockedOrFixed)
            {
                await _coordinator.RecordBootHealthResultAsync(
                    route.Id, curNodeId, -1, false,
                    "连接启动验活：固定/锁定节点当前超时不可用（未自动借线）", ct).ConfigureAwait(false);
                continue;
            }

            // 并发跨地区均衡抽样探测最多 12 个非公告候选节点，若至少 1 个可用立即无感自愈切换
            var candidates = SelectRegionDiverseCandidates(
                rh.CandidateRuntimeProxies
                    .Where(p => !string.Equals(p, curRuntime, StringComparison.OrdinalIgnoreCase))
                    .Select(p =>
                    {
                        compiled.RuntimeNameToNodeId.TryGetValue(p, out var nid);
                        nodeById.TryGetValue(nid ?? "", out var nr);
                        return (Runtime: p, NodeId: nid ?? "", Node: nr);
                    })
                    .Where(x => !string.IsNullOrEmpty(x.NodeId) && !RegionClassifier.IsInformationalBannerNode(x.Node?.DisplayName)),
                x => x.Node?.EffectiveRegionCode ?? "",
                maxCount: 12);

            if (candidates.Count == 0)
            {
                await _coordinator.RecordBootHealthResultAsync(
                    route.Id, curNodeId, -1, false,
                    "连接启动验活：当前节点超时且无其他备用候选", ct).ConfigureAwait(false);
                continue;
            }

            var probeTasks = candidates.Select(async c =>
            {
                int ms = await _mihomo.MeasureProxyDelayAsync(c.Runtime, delayUrl, timeoutMs, ct).ConfigureAwait(false);
                return (c.NodeId, Name: c.Node?.DisplayName ?? c.NodeId, Delay: ms);
            }).ToList();

            var results = await Task.WhenAll(probeTasks).ConfigureAwait(false);
            var best = results.Where(r => r.Delay > 0).OrderBy(r => r.Delay).FirstOrDefault();
            if (best.Delay > 0 && _coordinator.CurrentGeneration == generation)
            {
                await _coordinator.SelectRouteNodeAsync(
                    route.Id,
                    best.NodeId,
                    lockManual: false,
                    lockMinutes: null,
                    triggerType: "BootHealthCheck",
                    reasonSummary: $"连接启动验活发现原节点超时，已自动切至可用低延迟节点「{best.Name}」({best.Delay} ms)",
                    ct: ct).ConfigureAwait(false);
                _summary = $"启动验活已为「{route.Name}」自动切至 {best.Name} ({best.Delay} ms)";
            }
            else
            {
                await _coordinator.RecordBootHealthResultAsync(
                    route.Id, curNodeId, -1, false,
                    "连接启动验活：当前节点与候选均无响应（可能本地网络离线）", ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>按地区分组轮询（Round-Robin）均衡抽样，避免前排单一地区节点占满名额而错过其他地区低延迟健康节点。</summary>
    public static List<T> SelectRegionDiverseCandidates<T>(
        IEnumerable<T> items,
        Func<T, string> regionSelector,
        int maxCount)
    {
        var result = new List<T>();
        if (maxCount <= 0) return result;

        var buckets = new Dictionary<string, Queue<T>>(StringComparer.OrdinalIgnoreCase);
        var order = new List<string>();
        foreach (var item in items)
        {
            var code = RegionClassifier.NormalizeCode(regionSelector(item));
            if (string.IsNullOrEmpty(code)) code = "UNKNOWN";
            if (!buckets.TryGetValue(code, out var q))
            {
                q = new Queue<T>();
                buckets[code] = q;
                order.Add(code);
            }
            q.Enqueue(item);
        }

        while (result.Count < maxCount)
        {
            bool pickedAny = false;
            foreach (var code in order)
            {
                var q = buckets[code];
                if (q.Count > 0)
                {
                    result.Add(q.Dequeue());
                    pickedAny = true;
                    if (result.Count >= maxCount) break;
                }
            }
            if (!pickedAny) break;
        }
        return result;
    }

    public void Dispose() => StopAndInvalidate();

    private sealed class RouteMonitorBucket
    {
        public string RouteName { get; set; } = "";
        public string TrackedNodeId { get; set; } = "";
        public int ConsecutiveHardFailures { get; set; }
        public long LastUpBps { get; set; }
        public long LastDownBps { get; set; }
        public int LastActiveConns { get; set; }
        public int LastDelayMs { get; set; } = -1;
        public List<double> RecentThroughputMBps { get; } = new();
    }
}
