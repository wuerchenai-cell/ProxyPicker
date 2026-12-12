using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Connectivity;
using ProxyPicker.Core.Json;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Security;
using ProxyPicker.Core.Yaml;

namespace ProxyPicker.Engine
{
    /// <summary>
    /// ProxyPicker v4.0 精简运行时总门面：
    /// 彻底摒弃 3600 行上帝类，仅负责协调 5 个独立领域服务与轻量级后台定时器；
    /// 全程纯内存官方 API 协作（零 Clash 磁盘侵入），退出干净还原原始 Clash 状态。
    /// </summary>
    public sealed class ProxyPickerRuntime : IDisposable
    {
        readonly IMihomoClient _mihomo;
        readonly IConfigStore _store;
        readonly IProcessTreeScanner _procScanner;
        readonly IWindowActivator _activator;
        readonly IAutostartStore _autostart;
        readonly IAuditSink _audit;
        readonly LogRedactor _redactor;
        readonly string _selfExePath;

        readonly KernelWriteQueue _writeQueue = new KernelWriteQueue();
        readonly CancellationTokenSource _cts = new CancellationTokenSource();

        RuntimeScheduler _scheduler;
        string _lastLiveAppSignature = "";
        int _disposed;

        public AppStateStore State { get; } = new AppStateStore();
        public KernelControlGateway Gateway { get; }
        public IncidentRecorder Incidents { get; }
        public RoutingOrchestrator Routing { get; }
        public ConnectivityAndNodeService Connectivity { get; }
        public StaticTunnelService StaticTunnel { get; }
        public TrafficAndCompanionService Traffic { get; }
        public RuntimeScheduler Scheduler => _scheduler;

        public event Action HostClosedAutoExitRequested;
        public event Action<long, long, long> TrafficPointSampled;

        public ProxyPickerRuntime(
            IMihomoClient mihomo,
            IConfigStore store,
            IProcessTreeScanner procScanner,
            IWindowActivator activator,
            IAutostartStore autostart,
            IAuditSink audit,
            LogRedactor redactor,
            string selfExePath)
        {
            _mihomo = mihomo;
            _store = store;
            _procScanner = procScanner;
            _activator = activator;
            _autostart = autostart;
            _audit = audit;
            _redactor = redactor;
            _selfExePath = selfExePath ?? "";

            Gateway = new KernelControlGateway(mihomo, _writeQueue, () => State.GetSnapshot().Settings.RepairSuspended);
            Incidents = new IncidentRecorder(redactor);
            Routing = new RoutingOrchestrator(mihomo, store, procScanner, Gateway, State, audit, Incidents);
            Connectivity = new ConnectivityAndNodeService(mihomo, store, Gateway, State, audit, Routing, Incidents);
            StaticTunnel = new StaticTunnelService(mihomo, store, Gateway, State, Routing, Connectivity, audit, Incidents);
            Traffic = new TrafficAndCompanionService(mihomo, procScanner, State, audit);

            Traffic.HostClosedAutoExitRequested += () => HostClosedAutoExitRequested?.Invoke();
            Traffic.TrafficPointSampled += (p, s, d) => TrafficPointSampled?.Invoke(p, s, d);
        }

        public async Task InitializeAsync(bool startBackgroundTimers = true)
        {
            // 1. 读取现有配置（严格区分 NoLedger / EmptyList / Loaded / ReadError 四态与保险箱损坏态）
            var settings = _store.LoadSettings();
            var rules = _store.LoadRules();
            var vault = _store.LoadVault();
            _redactor?.RegisterVault(vault);

            State.Update(s =>
            {
                s.Settings = settings;
                s.SavedRules = rules;
                s.StaticVault = vault;
                s.IntentState = _store.LastRulesLoadState;
                s.RulesError = _store.LastRulesError;
                s.SettingsState = _store.LastSettingsLoadState;
                s.SettingsError = _store.LastSettingsError;
                s.VaultCorrupted = _store.LastVaultCorrupted;
                s.VaultError = _store.LastVaultError;
                s.CompanionWatcherAlive = _autostart?.IsCompanionWatcherRunning() ?? false;
            });

            // 2. 探测 Clash 并刷新完整实时视图
            await RefreshAllAsync(forceDiscovery: true).ConfigureAwait(false);

            // 2b. R03：若上次暂停/退出时因控制接口失联留下未完成撤销，控制恢复后仅补做未完成的撤销并核验干净
            var snap = State.GetSnapshot();
            if (snap.Kernel.Connected && snap.Settings.RepairSuspended && snap.Settings.PendingRestoreOnReconnect &&
                _store.LastSettingsLoadState != SettingsLoadState.ReadError)
            {
                var comp = await Routing.RestoreCleanKernelAsync(markSuspended: true, ct: _cts.Token).ConfigureAwait(false);
                if (comp.Ok)
                    await RefreshAllAsync(forceDiscovery: false).ConfigureAwait(false);
                snap = State.GetSnapshot();
            }

            // 3. R01 / R02 / R08 严格四重门禁：
            //    - 仅当已有有效保存账本（NoLedger 首次打开绝不自动建账本、绝不接管内核，写次数=0！）
            //    - 名单与设置均未损坏（ReadError 绝不自动覆写内核或推定恢复！）
            //    - 非暂停态、Clash 在线且已在 rule 模式，才自动按已保存名单接管
            if (snap.Kernel.Connected &&
                _store.HasSavedRulesFile &&
                _store.LastRulesLoadState != IntentLoadState.ReadError &&
                _store.LastSettingsLoadState != SettingsLoadState.ReadError &&
                !snap.Settings.RepairSuspended &&
                (string.IsNullOrEmpty(snap.Kernel.Mode) || snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase)))
            {
                var push = await Routing.PushRulesToKernelAsync(
                    snap.SavedRules, snap.Settings.Mode,
                    caller: "BootAutoApply", reason: "启动接管按软件分流",
                    requireRuleMode: true, expectedRevision: 0, isAutomatic: true, ct: _cts.Token).ConfigureAwait(false);
                if (push.Ok)
                {
                    _audit?.Record("BOOT", "启动自动应用分流与固定 IP 成功（内核完整核验通过）");
                    Incidents.RecordEvent("BOOT", "启动接管按软件分流已获内核完整核验（" + snap.SavedRules.Count + " 项规则）", "", "未主动断开既有长连接");
                    await RefreshAllAsync(forceDiscovery: false).ConfigureAwait(false);
                }
            }

            // 4. 自动启动轻量连通性首测（异常明确记审计，绝不静默丢弃）
            _ = Task.Run(async () =>
            {
                try
                {
                    await Connectivity.MeasureCurrentPrimaryAsync(_cts.Token).ConfigureAwait(false);
                    await StaticTunnel.MeasureAllActiveStaticAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    _audit?.Record("BOOT_PROBE", "启动首次连通性探测异常：" + ex.Message);
                }
            });

            if (startBackgroundTimers) StartScheduler();
        }

        void StartScheduler()
        {
            if (_scheduler != null) return;
            var sched = new RuntimeScheduler(_audit, tickMs: 300);
            sched.RegisterJob(
                "TrafficPoll",
                initialDelay: TimeSpan.FromMilliseconds(1500),
                interval: TimeSpan.FromMilliseconds(1500),
                action: ct =>
                {
                    Traffic.PollOnce(ct);
                    return Task.CompletedTask;
                },
                maxBackoff: TimeSpan.FromSeconds(15));

            sched.RegisterJob(
                "SyncAndRecover",
                initialDelay: TimeSpan.FromMilliseconds(1800),
                interval: TimeSpan.FromMilliseconds(1800),
                action: async ct =>
                {
                    await SyncLightweightStateAsync().ConfigureAwait(false);
                    await Routing.CheckAndRecoverOrExpandAsync(ct).ConfigureAwait(false);
                },
                maxBackoff: TimeSpan.FromSeconds(30));

            sched.RegisterJob(
                "HealthMeasure",
                initialDelay: TimeSpan.FromSeconds(35),
                interval: TimeSpan.FromSeconds(35),
                action: async ct =>
                {
                    await Connectivity.MeasureCurrentPrimaryAsync(ct).ConfigureAwait(false);
                    await StaticTunnel.MeasureAllActiveStaticAsync(ct).ConfigureAwait(false);
                },
                maxBackoff: TimeSpan.FromMinutes(3));

            sched.RegisterJob(
                "StaticHopOptimize",
                initialDelay: TimeSpan.FromMinutes(2),
                interval: TimeSpan.FromMinutes(10),
                action: async ct =>
                {
                    var snap = State.GetSnapshot();
                    if (snap.Settings.RepairSuspended) return;
                    var active = snap.StaticVault.GetActiveChannels();
                    foreach (var ch in active)
                        await StaticTunnel.OptimizeAutoHopAsync(ch.Id, ct).ConfigureAwait(false);
                },
                maxBackoff: TimeSpan.FromMinutes(15));

            _scheduler = sched;
            sched.Start(_cts.Token);
        }

        /// <summary>全量刷新 Clash 内核状态、策略组、节点、固定 IP 存活态与进程树软件列表。</summary>
        public async Task RefreshAllAsync(bool forceDiscovery = false)
        {
            await Task.Run(() =>
            {
                var settings = _store.LoadSettings();
                var multiDiscovery = _mihomo as IMultiClientDiscoveryClient;
                if (multiDiscovery != null)
                    multiDiscovery.SetPreferredClientKey(settings.PreferredClientKey);
                var env = _mihomo.RefreshEnvironment(forceDiscovery);
                var availableClients = multiDiscovery != null
                    ? multiDiscovery.GetAvailableClients(forceDiscovery)
                    : (env.IsAvailable ? new List<ClientEnvironment> { env.Clone() } : new List<ClientEnvironment>());
                var savedRules = _store.LoadRules();
                var vault = _store.LoadVault();
                var prevSnap = State.GetSnapshot();

                var ks = new KernelSnapshot
                {
                    ClientName = env.ClientName,
                    ClientExe = env.ClientExe,
                    ClientExePath = env.ClientExePath,
                    ConfigPath = env.ConfigPath,
                    AvailableClients = availableClients
                };

                var nodes = new List<ProxyNodeInfo>();
                var staticRuntimes = new List<StaticRuntimeStatus>();
                var verRes = _mihomo.GetJson("/version", 2500, _cts.Token);

                if (verRes.Ok && verRes.Data != null)
                {
                    ks.Connected = true;
                    ks.Version = JsonCodec.Str(verRes.Data, "version", "");
                    ks.KernelInstanceKey = BuildKernelInstanceKey(env, ks.Version);
                    bool sameInstanceAsPrev = prevSnap.Kernel.Connected &&
                        string.Equals(prevSnap.Kernel.KernelInstanceKey, ks.KernelInstanceKey, StringComparison.OrdinalIgnoreCase);
                    if (sameInstanceAsPrev)
                        ks.PolicyEffectiveAtUtc = prevSnap.Kernel.PolicyEffectiveAtUtc;

                    var cfgRes = _mihomo.GetJson("/configs", 2500, _cts.Token);
                    if (cfgRes.Ok && cfgRes.Data != null)
                    {
                        ks.Mode = JsonCodec.Str(cfgRes.Data, "mode", "rule");
                        ks.FindProcessMode = JsonCodec.Str(cfgRes.Data, "find-process-mode", "");
                        ks.TunEnabled = JsonCodec.Bool(JsonCodec.Obj(cfgRes.Data, "tun"), "enable", false);
                        ks.DnsEnabled = JsonCodec.Bool(JsonCodec.Obj(cfgRes.Data, "dns"), "enable", false);
                    }

                    // 识别所有可手选 Selector 策略组，优先尊重用户记住的 PreferredPrimaryGroup（不再假定一定叫 🚀 节点选择）
                    string rawBaseYaml = !string.IsNullOrEmpty(env.ConfigPath) && File.Exists(env.ConfigPath)
                        ? ReadFileHeadSafe(env.ConfigPath)
                        : "";
                    string primaryGroup = !string.IsNullOrEmpty(rawBaseYaml)
                        ? MihomoConfigPatcher.ExtractPrimaryPolicyGroup(rawBaseYaml)
                        : "";
                    var bogusOrInfoNames = !string.IsNullOrEmpty(rawBaseYaml)
                        ? MihomoConfigPatcher.ExtractInfoOrBogusProxyNameSet(rawBaseYaml)
                        : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    var pxRes = _mihomo.GetJson("/proxies", 3000, _cts.Token);
                    var liveProxyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    if (pxRes.Ok && pxRes.Data != null)
                    {
                        var proxies = JsonCodec.Obj(pxRes.Data, "proxies");
                        if (proxies != null)
                        {
                            var selectorGroups = new List<string>();
                            foreach (var kv in proxies)
                            {
                                liveProxyNames.Add(kv.Key);
                                if (kv.Key.Equals("GLOBAL", StringComparison.OrdinalIgnoreCase) || MihomoConfigPatcher.IsManagedName(kv.Key)) continue;
                                var o = JsonCodec.AsObject(kv.Value);
                                if (JsonCodec.Str(o, "type", "").Equals("Selector", StringComparison.OrdinalIgnoreCase))
                                    selectorGroups.Add(kv.Key);
                            }
                            ks.AvailableSelectorGroups = selectorGroups;

                            if (!string.IsNullOrWhiteSpace(settings.PreferredPrimaryGroup) &&
                                selectorGroups.Any(g => string.Equals(g, settings.PreferredPrimaryGroup, StringComparison.OrdinalIgnoreCase)))
                                primaryGroup = selectorGroups.First(g => string.Equals(g, settings.PreferredPrimaryGroup, StringComparison.OrdinalIgnoreCase));
                            else if (string.IsNullOrEmpty(primaryGroup) || !proxies.ContainsKey(primaryGroup))
                                primaryGroup = selectorGroups.FirstOrDefault() ?? PickFallbackPrimaryGroup(proxies);

                            ks.PrimaryPolicyGroup = primaryGroup;
                            string activeGroup = ks.Mode.Equals("global", StringComparison.OrdinalIgnoreCase) ? "GLOBAL" : primaryGroup;
                            var pgObj = JsonCodec.Obj(proxies, activeGroup);
                            ks.PrimarySelectedTarget = JsonCodec.Str(pgObj, "now", "");
                            ks.PrimaryOutboundNode = ResolveLeafNode(proxies, activeGroup);

                            // 构造主策略组可选节点列表（自动隐藏「剩余流量/套餐到期/官网」及伪地址占位假节点，若全部被滤空则安全回退显示）
                            var prevNodeMap = prevSnap.Nodes.ToDictionary(n => n.Name, StringComparer.OrdinalIgnoreCase);
                            var mainObj = JsonCodec.Obj(proxies, primaryGroup);
                            var allArr = JsonCodec.Arr(mainObj, "all") ?? new object[0];
                            var candidateNodeList = new List<ProxyNodeInfo>();
                            var skippedInfoNodes = new List<ProxyNodeInfo>();
                            foreach (var it in allArr)
                            {
                                string nm = it != null ? it.ToString() : "";
                                if (string.IsNullOrWhiteSpace(nm) || MihomoConfigPatcher.IsManagedName(nm) ||
                                    nm.Equals("DIRECT", StringComparison.OrdinalIgnoreCase) || nm.Equals("REJECT", StringComparison.OrdinalIgnoreCase))
                                    continue;
                                var pObj = JsonCodec.Obj(proxies, nm);
                                string pType = JsonCodec.Str(pObj, "type", "");
                                bool isGrp = pType.Equals("URLTest", StringComparison.OrdinalIgnoreCase) ||
                                             pType.Equals("Fallback", StringComparison.OrdinalIgnoreCase) ||
                                             pType.Equals("Selector", StringComparison.OrdinalIgnoreCase) ||
                                             pType.Equals("LoadBalance", StringComparison.OrdinalIgnoreCase);
                                string code = isGrp ? "" : RegionAndConnectivityPolicy.ParseRegionCode(nm, settings.LearnedNodeRegions);

                                ProxyNodeInfo prevN;
                                prevNodeMap.TryGetValue(nm, out prevN);

                                var info = new ProxyNodeInfo
                                {
                                    Name = nm,
                                    Type = pType,
                                    IsGroup = isGrp,
                                    GroupCurrentNode = isGrp ? ResolveLeafNode(proxies, nm) : "",
                                    DelayMs = prevN != null ? prevN.DelayMs : ExtractLatestHistoryDelay(pObj),
                                    ChatGptDelayMs = prevN != null ? prevN.ChatGptDelayMs : -1,
                                    ChatGptReachable = prevN != null ? prevN.ChatGptReachable : null,
                                    ServicesPassed = prevN != null ? prevN.ServicesPassed : 0,
                                    ServicesTotal = prevN != null ? prevN.ServicesTotal : 0,
                                    IsCurrent = string.Equals(nm, ks.PrimarySelectedTarget, StringComparison.OrdinalIgnoreCase),
                                    IsCandidate = settings.CandidateNodes.Contains(nm, StringComparer.OrdinalIgnoreCase),
                                    RegionCode = code,
                                    RegionLabel = isGrp ? "自动" : (string.IsNullOrEmpty(code) ? "" : RegionAndConnectivityPolicy.RegionDisplayName(code))
                                };
                                bool isInfoPlaceholder = !isGrp && !info.IsCurrent &&
                                    (bogusOrInfoNames.Contains(nm) || MihomoConfigPatcher.IsInfoOrMetadataProxyName(nm));
                                if (isInfoPlaceholder) skippedInfoNodes.Add(info);
                                else candidateNodeList.Add(info);
                            }
                            nodes.AddRange(candidateNodeList.Count > 0 ? candidateNodeList : skippedInfoNodes);

                            // 实时检查每个固定 IP 通道在内核里真活着没有！（R04：换订阅/换跳板/过期自动撤销旧 ExitVerified）
                            bool subscriptionOrPrimaryChanged =
                                !string.Equals(prevSnap.Kernel.PrimaryPolicyGroup, ks.PrimaryPolicyGroup, StringComparison.OrdinalIgnoreCase) ||
                                !string.Equals(prevSnap.Kernel.ConfigPath, ks.ConfigPath, StringComparison.OrdinalIgnoreCase);
                            var prevRtMap = prevSnap.StaticRuntimes.ToDictionary(x => x.ChannelId, StringComparer.OrdinalIgnoreCase);
                            foreach (var ch in vault.Channels)
                            {
                                if (ch == null) continue;
                                StaticRuntimeStatus prevRt;
                                prevRtMap.TryGetValue(ch.Id, out prevRt);
                                bool inKernel = liveProxyNames.Contains(ch.ClashProxyName);
                                string curHop = "";
                                if (liveProxyNames.Contains(ch.ClashHopGroupName))
                                    curHop = JsonCodec.Str(JsonCodec.Obj(proxies, ch.ClashHopGroupName), "now", ch.AutoBestHopNode);
                                else if (ch.HopMode == StaticHopMode.Pin) curHop = ch.PinnedHopNode;
                                else if (ch.HopMode == StaticHopMode.Follow) curHop = ks.PrimaryOutboundNode;

                                bool hopChanged = prevRt != null && !string.Equals(prevRt.CurrentHopNode ?? "", curHop ?? "", StringComparison.OrdinalIgnoreCase);
                                bool validPrevExit = inKernel && prevRt != null &&
                                    prevRt.HealthStage == StaticHealthStage.ExitVerified &&
                                    !subscriptionOrPrimaryChanged && !hopChanged &&
                                    !string.IsNullOrWhiteSpace(prevRt.ObservedExitIp) &&
                                    !string.IsNullOrWhiteSpace(prevRt.ObservedExitVerifier) &&
                                    prevRt.ObservedExitAtUtc.HasValue &&
                                    (DateTime.UtcNow - prevRt.ObservedExitAtUtc.Value).TotalMinutes <= 10;

                                StaticHealthStage stage = StaticHealthStage.NotConfigured;
                                if (!string.IsNullOrWhiteSpace(ch.Host))
                                {
                                    if (!ch.Enabled) stage = StaticHealthStage.ConfiguredOnly;
                                    else if (!inKernel) stage = StaticHealthStage.ConfiguredOnly;
                                    else if (validPrevExit) stage = StaticHealthStage.ExitVerified;
                                    else if (prevRt != null && prevRt.DelayMs > 0) stage = StaticHealthStage.ChannelReachable;
                                    else if (prevRt != null && prevRt.TimedOut) stage = StaticHealthStage.Unavailable;
                                    else stage = StaticHealthStage.ConfiguredOnly;
                                }

                                staticRuntimes.Add(new StaticRuntimeStatus
                                {
                                    ChannelId = ch.Id,
                                    ChannelName = ch.Name,
                                    Enabled = ch.IsUsable,
                                    InKernel = inKernel,
                                    HealthStage = stage,
                                    ObservedChannelTraffic = inKernel && prevRt != null && prevRt.ObservedChannelTraffic,
                                    VerifiedExitHint = validPrevExit ? prevRt.VerifiedExitHint : "",
                                    ObservedExitIp = validPrevExit ? prevRt.ObservedExitIp : "",
                                    ObservedExitExpectedIp = validPrevExit ? prevRt.ObservedExitExpectedIp : "",
                                    ObservedExitVerifier = validPrevExit ? prevRt.ObservedExitVerifier : "",
                                    ObservedExitAtUtc = validPrevExit ? prevRt.ObservedExitAtUtc : null,
                                    CurrentHopNode = curHop,
                                    DelayMs = inKernel && prevRt != null ? prevRt.DelayMs : -1,
                                    TimedOut = inKernel && prevRt != null && prevRt.TimedOut,
                                    Connectivity = inKernel ? prevRt?.Connectivity : null
                                });
                            }
                        }
                    }

                    // 扫描真实进程树并执行统一 KernelHealthAuditor 完整核验（T59 G09：彻底退役“有哨兵即报绿”！）
                    var liveProcsForAudit = _procScanner.CaptureProcessTree();
                    var expansionForAudit = ProcessTreeRouter.ExpandRulesWithProcessTree(
                        savedRules, liveProcsForAudit, settings.KnownAppPaths, settings.LearnedRuntimePaths);

                    AppHealthReport refreshAudit = null;
                    var rRes = _mihomo.GetJson("/rules", 2500, _cts.Token);
                    if (rRes.Ok && rRes.Data != null)
                    {
                        var rArr = JsonCodec.Arr(rRes.Data, "rules") ?? new object[0];
                        ks.RuleCount = rArr.Length;
                        bool sentinelFound = false;
                        int scan = Math.Min(20, rArr.Length);
                        for (int i = 0; i < scan; i++)
                        {
                            var o = JsonCodec.AsObject(rArr[i]);
                            if (o != null && string.Equals(JsonCodec.Str(o, "payload", ""), MihomoConfigPatcher.MemorySentinelDomain, StringComparison.OrdinalIgnoreCase))
                            {
                                sentinelFound = true;
                                break;
                            }
                        }

                        if (_store.LastRulesLoadState == IntentLoadState.ReadError || _store.LastSettingsLoadState == SettingsLoadState.ReadError)
                        {
                            ks.RulesApplied = false;
                            ks.SyncState = RoutingSyncState.Error;
                        }
                        else if (settings.RepairSuspended)
                        {
                            ks.RulesApplied = false;
                            ks.SyncState = (settings.PendingRestoreOnReconnect && sentinelFound)
                                ? RoutingSyncState.Error
                                : RoutingSyncState.Suspended;
                        }
                        else if (!ks.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
                        {
                            ks.RulesApplied = false;
                            ks.SyncState = RoutingSyncState.Idle;
                        }
                        else if (_store.HasActiveRoutingIntent)
                        {
                            if (!sentinelFound)
                            {
                                ks.RulesApplied = false;
                                ks.SyncState = RoutingSyncState.AwaitingRecovery;
                            }
                            else
                            {
                                // 哨兵仍在也必须做全量核验（防 G09：删除 helper / 改 REJECT / 错序 / 撤 UDP 防护 / 塞入未选代理规则！）
                                refreshAudit = Routing.AuditKernelWithExpanded(
                                    savedRules, expansionForAudit.ExpandedRules, settings.Mode, vault, ks.PrimaryPolicyGroup,
                                    requireSentinel: true, requireUdpGuard: true, ct: _cts.Token);
                                ks.RulesApplied = refreshAudit.AllHealthy;
                                if (refreshAudit.AllHealthy)
                                {
                                    bool anyObserved = prevSnap.Apps != null && prevSnap.Apps.Any(a =>
                                        a.Channel != RouteChannel.Direct &&
                                        (a.ObservationVerdict == AppObservationVerdict.MatchedExpected || a.ObservationVerdict == AppObservationVerdict.MixedLegacyAndMatched));
                                    ks.SyncState = anyObserved ? RoutingSyncState.ObservedConnected : RoutingSyncState.KernelConfirmed;
                                    ks.LastConfirmedAtLocal = DateTime.Now;
                                }
                                else
                                {
                                    ks.SyncState = RoutingSyncState.Error;
                                }
                            }
                        }
                        else
                        {
                            ks.RulesApplied = false;
                            ks.SyncState = RoutingSyncState.Idle;
                        }
                    }
                    ks.PrimaryDelayMs = prevSnap.Kernel.PrimaryDelayMs;
                    ks.PrimaryTimedOut = prevSnap.Kernel.PrimaryTimedOut;
                    if (ks.LastConfirmedAtLocal == null) ks.LastConfirmedAtLocal = prevSnap.Kernel.LastConfirmedAtLocal;

                    var liveConns = prevSnap.Connections ?? new List<LiveConnectionItem>();
                    var connRes = _mihomo.GetJson("/connections", 2000, _cts.Token);
                    if (connRes.Ok && connRes.Data != null)
                    {
                        var parsedConns = new List<LiveConnectionItem>();
                        var carr = JsonCodec.Arr(connRes.Data, "connections");
                        if (carr != null)
                        {
                            foreach (var raw in carr)
                            {
                                var co = JsonCodec.AsObject(raw);
                                if (co == null) continue;
                                var meta = JsonCodec.Obj(co, "metadata");
                                var chains = new List<string>();
                                var chArr = JsonCodec.Arr(co, "chains");
                                if (chArr != null)
                                    foreach (var ch in chArr)
                                        if (ch != null) chains.Add(ch.ToString());
                                string connHost = JsonCodec.Str(meta, "host", "");
                                if (string.IsNullOrEmpty(connHost)) connHost = JsonCodec.Str(meta, "destinationIP", "");
                                string startRaw = JsonCodec.Str(co, "start", "");
                                DateTime parsedStartUtc;
                                DateTime? startTimeUtc = ConnectionClassifier.TryParseConnectionStartUtc(startRaw, out parsedStartUtc)
                                    ? (DateTime?)parsedStartUtc
                                    : null;
                                parsedConns.Add(new LiveConnectionItem
                                {
                                    Id = JsonCodec.Str(co, "id", ""),
                                    Process = JsonCodec.Str(meta, "process", ""),
                                    ProcessPath = JsonCodec.Str(meta, "processPath", ""),
                                    Host = connHost,
                                    Network = JsonCodec.Str(meta, "network", ""),
                                    Rule = JsonCodec.Str(co, "rule", ""),
                                    RulePayload = JsonCodec.Str(co, "rulePayload", ""),
                                    UploadBytes = JsonCodec.Long(co, "upload", 0),
                                    DownloadBytes = JsonCodec.Long(co, "download", 0),
                                    Chains = chains,
                                    StartTimeUtc = startTimeUtc
                                });
                            }
                        }
                        liveConns = parsedConns;
                    }

                    bool sameInst = prevSnap.Kernel.Connected &&
                        string.Equals(prevSnap.Kernel.KernelInstanceKey, ks.KernelInstanceKey, StringComparison.OrdinalIgnoreCase);
                    var effectivePreIds = sameInst && ks.RulesApplied && prevSnap.PreSwitchConnectionIds != null
                        ? new HashSet<string>(prevSnap.PreSwitchConnectionIds, StringComparer.Ordinal)
                        : null;
                    bool routingActiveNow = (string.IsNullOrEmpty(ks.Mode) || ks.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
                        && ks.RulesApplied && !settings.RepairSuspended;
                    var apps = BuildAppViewListWithMetadata(
                        savedRules, liveProcsForAudit, settings, liveConns, forceRefreshInstalled: forceDiscovery,
                        policyEffectiveAtUtc: sameInst ? ks.PolicyEffectiveAtUtc : null,
                        preSwitchConnectionIds: effectivePreIds,
                        staticVault: vault,
                        routingActive: routingActiveNow);
                    _lastLiveAppSignature = ComputeLiveAppSignature(liveProcsForAudit);

                    // 收集因通道未启用/删除/损坏而被 Fail-Closed 阻断的应用
                    var blockedList = new List<string>();
                    foreach (var r in savedRules.Where(x => x != null && x.Channel == RouteChannel.StaticChannel))
                    {
                        var ch = vault.FindById(r.StaticChannelId);
                        if (ch == null || !ch.IsUsable)
                        {
                            string tag = r.IsPathRule ? r.PathRegex : r.Exe;
                            if (!string.IsNullOrEmpty(tag) && !blockedList.Contains(tag, StringComparer.OrdinalIgnoreCase))
                                blockedList.Add(tag);
                        }
                    }

                    State.Update(s =>
                    {
                        s.Kernel = ks;
                        s.Settings = settings;
                        s.SavedRules = savedRules;
                        s.StaticVault = vault;
                        s.IntentState = _store.LastRulesLoadState;
                        s.RulesError = _store.LastRulesError;
                        s.SettingsState = _store.LastSettingsLoadState;
                        s.SettingsError = _store.LastSettingsError;
                        s.VaultCorrupted = _store.LastVaultCorrupted;
                        s.VaultError = _store.LastVaultError;
                        s.Nodes = nodes;
                        s.StaticRuntimes = staticRuntimes;
                        s.Connections = liveConns;
                        if (!sameInst || !ks.RulesApplied)
                            s.PreSwitchConnectionIds.Clear();
                        s.Apps = apps;
                        s.SharedRuntimeWarnings = expansionForAudit.SharedRuntimeWarnings;
                        s.BlockedStaticApps = blockedList;
                        if (refreshAudit != null)
                        {
                            refreshAudit.PrimaryConnectivity = s.LastHealthReport?.PrimaryConnectivity;
                            refreshAudit.StaticConnectivities = s.LastHealthReport?.StaticConnectivities ?? new List<ChannelConnectivityReport>();
                            s.LastHealthReport = refreshAudit;
                        }
                        s.CompanionWatcherAlive = _autostart?.IsCompanionWatcherRunning() ?? false;
                        if (_store.LastRulesLoadState == IntentLoadState.ReadError)
                        {
                            s.StatusMessage = string.IsNullOrEmpty(_store.LastRulesError) ? "本地软件名单损坏（已停止自动覆写内核以防固定 IP 降级直连）" : _store.LastRulesError;
                            s.StatusTone = "danger";
                        }
                        else if (_store.LastSettingsLoadState == SettingsLoadState.ReadError)
                        {
                            s.StatusMessage = string.IsNullOrEmpty(_store.LastSettingsError) ? "本地设置文件损坏（已保留原件并禁止自动恢复接管）" : _store.LastSettingsError;
                            s.StatusTone = "danger";
                        }
                        else if (!ks.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
                        {
                            s.StatusMessage = "Clash 当前在「" + (ks.Mode.Equals("global", StringComparison.OrdinalIgnoreCase) ? "全局模式" : "直连模式") + "」，按软件分流暂未接管";
                            s.StatusTone = "accent";
                        }
                        else if (settings.RepairSuspended)
                        {
                            s.StatusMessage = ks.SyncState == RoutingSyncState.Error
                                ? "暂停意图已保存，但恢复未确认（原托管规则可能仍在生效）"
                                : "已暂停，由 Clash 管理（应用名单已保留，暂停期间修改仅存草稿）";
                            s.StatusTone = ks.SyncState == RoutingSyncState.Error ? "danger" : "info";
                        }
                        else if (_store.LastRulesLoadState == IntentLoadState.NoLedger)
                        {
                            s.StatusMessage = settings.Mode == SplitMode.Compat
                                ? "尚未启用按软件分流：选择需要管理的应用，或点击「启用按软件分流」（未设置的应用跟随订阅）"
                                : "尚未启用按软件分流：选择需要管理的应用，或点击「启用按软件分流」（未设置的应用默认直连）";
                            s.StatusTone = "info";
                        }
                        else if (ks.SyncState == RoutingSyncState.Error && refreshAudit != null && !refreshAudit.AllHealthy)
                        {
                            s.StatusMessage = "规则未确认：内核回读发现不一致（" + refreshAudit.Summary + "）";
                            s.StatusTone = "danger";
                        }
                        else if (!ks.RulesApplied)
                        {
                            s.StatusMessage = "待内核确认：尚未在代理内核中读到完整规则";
                            s.StatusTone = "warn";
                        }
                        else if (blockedList.Count > 0)
                        {
                            s.StatusMessage = "固定出口不可用：已阻止 " + string.Join("、", blockedList) + " 的新连接（未降级为直连或普通代理）";
                            s.StatusTone = "danger";
                        }
                        else
                        {
                            int activeCount = savedRules.Count(r => r.Channel != RouteChannel.Direct);
                            if (activeCount == 0)
                            {
                                s.StatusMessage = settings.Mode == SplitMode.Compat
                                    ? "规则已应用 · 未设置的应用跟随订阅"
                                    : "规则已应用 · 未设置的应用默认直连";
                            }
                            else
                            {
                                string restHint = settings.Mode == SplitMode.Compat ? "（其余跟随订阅）" : "（其余默认直连）";
                                s.StatusMessage = "规则已应用 · 已管理 " + activeCount + " 个应用" + restHint;
                            }
                            s.StatusTone = "ok";
                        }
                    });
                    return;
                }
                else
                {
                    ks.Connected = false;
                    ks.SyncState = RoutingSyncState.WaitingForClash;
                    ks.Error = string.IsNullOrWhiteSpace(verRes.Error) ? "未检测到运行中的 Clash 内核" : verRes.Error;
                }

                // 离线分支：依然扫描本机进程与已安装软件
                var liveProcs = _procScanner.CaptureProcessTree();
                var appsOffline = BuildAppViewListWithMetadata(savedRules, liveProcs, settings, prevSnap.Connections, forceRefreshInstalled: forceDiscovery,
                    policyEffectiveAtUtc: null, preSwitchConnectionIds: null, staticVault: vault, routingActive: false);
                _lastLiveAppSignature = ComputeLiveAppSignature(liveProcs);

                State.Update(s =>
                {
                    s.Kernel = ks;
                    s.PreSwitchConnectionIds.Clear();
                    s.Settings = settings;
                    s.SavedRules = savedRules;
                    s.StaticVault = vault;
                    s.IntentState = _store.LastRulesLoadState;
                    s.RulesError = _store.LastRulesError;
                    s.SettingsState = _store.LastSettingsLoadState;
                    s.SettingsError = _store.LastSettingsError;
                    s.VaultCorrupted = _store.LastVaultCorrupted;
                    s.VaultError = _store.LastVaultError;
                    s.Nodes = nodes;
                    s.StaticRuntimes = staticRuntimes;
                    s.Apps = appsOffline;
                    s.CompanionWatcherAlive = _autostart?.IsCompanionWatcherRunning() ?? false;
                    s.StatusMessage = "等待 Clash：未检测到运行中的代理内核";
                    s.StatusTone = "warn";
                });
            }, _cts.Token).ConfigureAwait(false);
        }

        async Task SyncLightweightStateAsync()
        {
            var prev = State.GetSnapshot();
            var cfg = _mihomo.GetJson("/configs", 2000, _cts.Token);
            if (!cfg.Ok || cfg.Data == null)
            {
                if (prev.Kernel.Connected)
                {
                    State.Update(s => { s.Kernel.Connected = false; s.StatusMessage = "与 Clash 内核断开连接"; s.StatusTone = "warn"; });
                }
                SyncLiveAppsIfProcessesChanged();
                return;
            }

            string liveMode = JsonCodec.Str(cfg.Data, "mode", "rule");
            bool modeChanged = !string.Equals(liveMode, prev.Kernel.Mode, StringComparison.OrdinalIgnoreCase);
            bool reconnected = !prev.Kernel.Connected;

            if (reconnected || modeChanged)
            {
                if (reconnected) Incidents.RecordEvent("RECOVER", "Clash 内核重新上线或重启完成");
                if (modeChanged) Incidents.RecordEvent("MODE", "Clash 运行模式由「" + prev.Kernel.Mode + "」变为「" + liveMode + "」");
                await RefreshAllAsync(reconnected).ConfigureAwait(false);
                var latest = State.GetSnapshot();
                // R03：若此前暂停/退出因控制失联未能撤销旧托管规则，控制恢复后优先补做未完成的撤销并核验干净
                if (latest.Settings.RepairSuspended && latest.Settings.PendingRestoreOnReconnect &&
                    _store.LastSettingsLoadState != SettingsLoadState.ReadError)
                {
                    await Routing.RestoreCleanKernelAsync(markSuspended: true, ct: _cts.Token).ConfigureAwait(false);
                    await RefreshAllAsync(false).ConfigureAwait(false);
                    return;
                }
                // 严格尊重暂停态、损坏保护与首次开启门禁：仅当未暂停、无读盘错误且处于规则模式时才自动重推
                if (liveMode.Equals("rule", StringComparison.OrdinalIgnoreCase) && _store.HasActiveRoutingIntent && !latest.Settings.RepairSuspended)
                {
                    await Routing.PushRulesToKernelAsync(
                        latest.SavedRules, latest.Settings.Mode,
                        caller: "ModeChangeRecover", reason: "Clash 切回规则模式自动恢复分流",
                        requireRuleMode: true, expectedRevision: 0, isAutomatic: true, ct: _cts.Token).ConfigureAwait(false);
                    await RefreshAllAsync(false).ConfigureAwait(false);
                }
                return;
            }

            // 同步用户在 Clash 首页手动切了 🚀 节点选择
            if (!string.IsNullOrEmpty(prev.Kernel.PrimaryPolicyGroup))
            {
                var px = _mihomo.GetJson("/proxies", 2000, _cts.Token);
                if (px.Ok && px.Data != null)
                {
                    var proxies = JsonCodec.Obj(px.Data, "proxies");
                    var gObj = JsonCodec.Obj(proxies, prev.Kernel.PrimaryPolicyGroup);
                    string sel = JsonCodec.Str(gObj, "now", "");
                    string leaf = ResolveLeafNode(proxies, prev.Kernel.PrimaryPolicyGroup);
                    if (!string.IsNullOrEmpty(sel) && !string.Equals(sel, prev.Kernel.PrimarySelectedTarget, StringComparison.OrdinalIgnoreCase))
                    {
                        State.Update(s =>
                        {
                            s.Kernel.PrimarySelectedTarget = sel;
                            s.Kernel.PrimaryOutboundNode = leaf;
                            foreach (var n in s.Nodes)
                                n.IsCurrent = string.Equals(n.Name, sel, StringComparison.OrdinalIgnoreCase);
                        });
                        _ = Connectivity.MeasureCurrentPrimaryAsync(_cts.Token);
                    }
                }
            }

            // 实时热感知新打开/关闭的桌面软件（稳态采样仅 ~5ms，仅当活跃软件集合签名发生变化时才更新 s.Apps，0 空闲重绘开销）
            SyncLiveAppsIfProcessesChanged();
        }

        /// <summary>检测活跃桌面进程与可见窗口集合是否变化；仅在发生变化时轻量重建 s.Apps，实现“打开任意软件立即出现在列表中”。</summary>
        public bool SyncLiveAppsIfProcessesChanged()
        {
            var snap = State.GetSnapshot();
            if (snap == null) return false;
            var liveProcs = _procScanner.CaptureProcessTree();
            string sig = ComputeLiveAppSignature(liveProcs);
            if (string.Equals(sig, _lastLiveAppSignature, StringComparison.Ordinal))
                return false;

            _lastLiveAppSignature = sig;
            var preIds = snap.PreSwitchConnectionIds != null && snap.PreSwitchConnectionIds.Count > 0
                ? new HashSet<string>(snap.PreSwitchConnectionIds, StringComparer.Ordinal)
                : null;
            bool routingActiveNow = snap.Kernel.Connected &&
                (string.IsNullOrEmpty(snap.Kernel.Mode) || snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase)) &&
                snap.Kernel.RulesApplied && !snap.Settings.RepairSuspended;
            var apps = BuildAppViewListWithMetadata(snap.SavedRules, liveProcs, snap.Settings, snap.Connections, forceRefreshInstalled: false,
                policyEffectiveAtUtc: snap.Kernel.PolicyEffectiveAtUtc, preSwitchConnectionIds: preIds, staticVault: snap.StaticVault, routingActive: routingActiveNow);
            State.Update(s => { s.Apps = apps; });
            return true;
        }

        List<AppViewItem> BuildAppViewListWithMetadata(
            IList<AppRouteRule> savedRules,
            IList<ProcessSnapshot> liveProcs,
            AppSettingsData settings,
            IList<LiveConnectionItem> connections,
            bool forceRefreshInstalled,
            DateTime? policyEffectiveAtUtc = null,
            ISet<string> preSwitchConnectionIds = null,
            StaticChannelVault staticVault = null,
            bool routingActive = true)
        {
            var metaProvider = _procScanner as IInstalledAppMetadataProvider;
            Dictionary<string, InstalledAppDescriptor> descriptors = metaProvider != null
                ? metaProvider.ScanInstalledAppDescriptors(forceRefreshInstalled)
                : null;
            Dictionary<string, string> installed = descriptors != null
                ? descriptors.Where(kv => !string.IsNullOrWhiteSpace(kv.Value?.FullPath)).ToDictionary(kv => kv.Key, kv => kv.Value.FullPath, StringComparer.OrdinalIgnoreCase)
                : _procScanner.ScanInstalledApps();
            Func<string, string> peResolver = metaProvider != null ? (Func<string, string>)metaProvider.TryGetPeFriendlyName : null;
            var hidden = new HashSet<string>(settings?.HiddenApps ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
            return AppCatalog.BuildAppViewList(savedRules, liveProcs, installed, settings?.KnownAppPaths, connections, hidden, settings?.CustomApps, descriptors, peResolver,
                policyEffectiveAtUtc, preSwitchConnectionIds, staticVault, settings != null ? settings.Mode : SplitMode.Whitelist, routingActive);
        }

        static string BuildKernelInstanceKey(ClientEnvironment env, string version) =>
            (env?.ClientExe ?? "") + "|" + (env?.PipeName ?? "") + "|" + (env?.ControllerUrl ?? "") + "|" + (version ?? "");

        static string ComputeLiveAppSignature(IList<ProcessSnapshot> liveProcs)
        {
            if (liveProcs == null || liveProcs.Count == 0) return "";
            var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in liveProcs)
            {
                if (p == null || p.Pid <= 4 || ProcessAttributionEngine.IsOsBoundaryProcess(p)) continue;
                string exe = ProcessTreeRouter.NormalizeExe(p.Exe);
                if (string.IsNullOrEmpty(exe)) continue;
                string root = ProcessTreeRouter.ResolveLogicalInstallRoot(p.FullPath);
                keys.Add(exe + "|" + root + (p.HasVisibleWindow ? "|W" : ""));
            }
            return string.Join(";", keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase));
        }

        /// <summary>响应系统睡眠唤醒事件：立刻刷新内核并检查恢复纯内存规则（尊重暂停态）。</summary>
        public async Task HandleSystemResumeAsync()
        {
            _audit?.Record("POWER", "检测到系统从睡眠唤醒，正在核验并恢复纯内存分流状态");
            Incidents.RecordEvent("POWER", "系统从睡眠唤醒，开始核验内核与纯内存分流状态");
            await RefreshAllAsync(forceDiscovery: true).ConfigureAwait(false);
            var latest = State.GetSnapshot();
            if (!latest.Settings.RepairSuspended)
                await Routing.CheckAndRecoverOrExpandAsync(_cts.Token).ConfigureAwait(false);
        }

        /// <summary>「记录刚才的问题」一键冻结本地最近 15 分钟脱敏事件与五问诊断快照。</summary>
        public IncidentReport CaptureIncidentReport(string userNote = "")
        {
            var snap = State.GetSnapshot();
            string incidentsDir = string.IsNullOrWhiteSpace(_store?.DataDir)
                ? ""
                : Path.Combine(_store.DataDir, "incidents");
            var rep = Incidents.CaptureIncident(snap, incidentsDir, userNote);
            State.Update(s => s.LastIncidentReport = rep.Clone());
            _audit?.Record("INCIDENT", "已生成脱敏故障快照：" + rep.HeadlineSummary);
            return rep;
        }

        /// <summary>R08：新用户首次显式开启按软件分流（空白名单默认全直连）的唯一显式入口。</summary>
        public async Task<KernelOpResult> EnableRoutingNowAsync(CancellationToken ct = default)
        {
            var snap = State.GetSnapshot();
            return await Routing.SaveAndApplyAsync(snap.SavedRules ?? new List<AppRouteRule>(), snap.Settings.Mode, closeChangedAppConnections: false, ct: ct, allowResumeFromPaused: false).ConfigureAwait(false);
        }

        /// <summary>R02：当 settings.json 损坏时，由用户显式确认将其重建为安全暂停态（绝不自动接管内核）。</summary>
        public async Task<KernelOpResult> ResetCorruptedSettingsToPausedAsync(CancellationToken ct = default)
        {
            var safe = new AppSettingsData { Mode = SplitMode.Whitelist, RepairSuspended = true };
            string err;
            if (!_store.SaveSettings(safe, out err))
                return new KernelOpResult { Ok = false, FailedStep = "重置损坏设置文件", Message = "重置 settings.json 失败：" + err };
            await RefreshAllAsync(false).ConfigureAwait(false);
            return new KernelOpResult { Ok = true, Message = "已安全重建设置为暂停态（保留你的软件名单，确认无误后再点恢复分流）" };
        }

        /// <summary>R11：切换并持久化记住用户选中的主策略组——把“已保存偏好”和“已在内核应用”拆开，内核拒绝推送时绝不返回成功！</summary>
        public async Task<bool> SelectPrimaryPolicyGroupAsync(string groupName)
        {
            var res = await SelectPrimaryPolicyGroupDetailedAsync(groupName).ConfigureAwait(false);
            return res.Ok;
        }

        public async Task<KernelOpResult> SelectPrimaryPolicyGroupDetailedAsync(string groupName, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(groupName))
                return new KernelOpResult { Ok = false, FailedStep = "参数校验", Message = "策略组名称不能为空" };
            string trimmed = groupName.Trim();
            if (!UpdateSettings(s => s.PreferredPrimaryGroup = trimmed))
                return new KernelOpResult { Ok = false, FailedStep = "保存主策略组偏好", Message = "写入本地设置失败" };

            await RefreshAllAsync(false).ConfigureAwait(false);
            var snap = State.GetSnapshot();
            if (snap.Settings.RepairSuspended)
                return new KernelOpResult { Ok = true, Message = "已保存主策略组偏好「" + trimmed + "」（当前暂停，恢复分流后生效）" };
            if (!snap.Kernel.Connected)
                return new KernelOpResult { Ok = true, Message = "已保存主策略组偏好「" + trimmed + "」（当前 Clash 离线，连上后生效）" };
            if (!_store.HasActiveRoutingIntent)
                return new KernelOpResult { Ok = true, Message = "已保存主策略组偏好「" + trimmed + "」（尚未开启按软件分流）" };
            if (!string.IsNullOrEmpty(snap.Kernel.Mode) && !snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
                return new KernelOpResult { Ok = true, Message = "已保存主策略组偏好「" + trimmed + "」（当前非规则模式，切回规则后生效）" };

            var push = await Routing.PushRulesToKernelAsync(
                snap.SavedRules, snap.Settings.Mode,
                caller: "UserSelectPrimaryGroup", reason: "用户更换主策略组",
                requireRuleMode: true, expectedRevision: 0, isAutomatic: false, ct: ct).ConfigureAwait(false);

            if (!push.Ok)
            {
                State.Update(s =>
                {
                    s.Kernel.SyncState = RoutingSyncState.Error;
                    s.StatusMessage = "主策略组偏好已保存，但推送到 Clash 内核失败：" + push.Message;
                    s.StatusTone = "danger";
                });
                return new KernelOpResult
                {
                    Ok = false,
                    PartialSuccess = true,
                    FailedStep = string.IsNullOrWhiteSpace(push.FailedStep) ? "推送主策略组到内核" : push.FailedStep,
                    Message = "已保存主策略组偏好「" + trimmed + "」，但推送到 Clash 内核未完成：" + push.Message
                };
            }

            await RefreshAllAsync(false).ConfigureAwait(false);
            return new KernelOpResult { Ok = true, Message = "已切换主策略组为「" + trimmed + "」并经内核回读确认" };
        }

        public bool UpdateSettings(Action<AppSettingsData> mutator)
        {
            var st = _store.LoadSettings();
            mutator?.Invoke(st);
            st.StaticFailClosedBlock = true; // T59 铁律：绝不允许降级
            string err;
            if (!_store.SaveSettings(st, out err)) return false;
            State.Update(s => s.Settings = st.Clone());
            return true;
        }

        /// <summary>用户显式在首页点击「切回规则并恢复分流」：先将 Clash 切回 rule，再解除暂停并按原名单接管。</summary>
        public async Task<KernelOpResult> SwitchToRuleAndResumeAsync()
        {
            long rev = Routing.CurrentRevision;
            var modeRes = await Gateway.RunSerializedAsync("PatchRuleModeAndResume", token =>
            {
                var p = Gateway.PatchModeInsideQueue("UserSwitchModeAndResume", "用户主动切回规则模式并恢复按软件分流", rev, "rule", 4000, token);
                return new KernelOpResult { Ok = p.Ok, FailedStep = p.Ok ? "" : "切换 Clash 运行模式", Message = p.Ok ? "已切回规则模式" : p.Error };
            }, _cts.Token).ConfigureAwait(false);
            if (!modeRes.Ok) return modeRes;

            var resumeRes = await Routing.ResumeSavedRoutingAsync(_cts.Token).ConfigureAwait(false);
            await RefreshAllAsync(false).ConfigureAwait(false);
            if (resumeRes.Ok)
                _ = StaticTunnel.MeasureAllActiveStaticAsync(_cts.Token);
            return resumeRes;
        }

        public async Task<KernelOpResult> SwitchClashModeToRuleAsync()
        {
            long rev = Routing.CurrentRevision;
            var r = await Gateway.RunSerializedAsync("PatchRuleMode", token =>
            {
                var p = Gateway.PatchModeInsideQueue("UserSwitchMode", "用户主动将 Clash 切回规则模式", rev, "rule", 4000, token);
                return new KernelOpResult { Ok = p.Ok, FailedStep = p.Ok ? "" : "切换 Clash 运行模式", Message = p.Ok ? "已切回按软件分流（规则模式）" : p.Error };
            }, _cts.Token).ConfigureAwait(false);

            if (r.Ok)
            {
                var snap = State.GetSnapshot();
                if (_store.HasActiveRoutingIntent && !snap.Settings.RepairSuspended)
                    await Routing.PushRulesToKernelAsync(
                        snap.SavedRules, snap.Settings.Mode,
                        caller: "UserSwitchRuleMode", reason: "用户切回规则模式立即接管",
                        requireRuleMode: true, expectedRevision: 0, isAutomatic: false, ct: _cts.Token).ConfigureAwait(false);
                await RefreshAllAsync(false).ConfigureAwait(false);
            }
            return r;
        }

        public bool OpenClashWindow()
        {
            var k = State.GetSnapshot().Kernel;
            return _activator.ActivateRunningProcessWindow(
                string.IsNullOrEmpty(k.ClientExe) ? "clash-verge.exe" : k.ClientExe,
                k.ClientExePath);
        }

        public bool ConfigureCompanionFollow(bool enable)
        {
            var snap = State.GetSnapshot();
            string exe = string.IsNullOrEmpty(snap.Kernel.ClientExe) ? "clash-verge.exe" : snap.Kernel.ClientExe;
            string path = snap.Kernel.ClientExePath ?? "";
            string name = string.IsNullOrEmpty(snap.Kernel.ClientName) ? "Clash Verge Rev" : snap.Kernel.ClientName;

            bool ok = UpdateSettings(s =>
            {
                s.Companion.FollowEnabled = enable;
                s.Companion.FollowAutoExit = true;
                s.Companion.FollowWatchAtLogon = enable;
                s.Companion.FollowAppExe = exe;
                s.Companion.FollowAppPath = path;
                s.Companion.FollowAppName = name;
            });
            if (!ok) return false;

            if (enable)
            {
                _autostart?.SetCompanionWatcher(true, _selfExePath);
                _autostart?.EnsureCompanionWatcherRunning(_selfExePath);
            }
            else
            {
                _autostart?.SetCompanionWatcher(false, _selfExePath);
                _autostart?.StopCompanionWatcher();
            }
            State.Update(s => s.CompanionWatcherAlive = _autostart?.IsCompanionWatcherRunning() ?? false);
            _audit?.Record("COMPANION", enable ? ("已开启随 " + name + " 同开同关") : "已关闭随代理软件同开同关");
            return true;
        }

        /// <summary>显式加密导出固定 IP 保险箱（用于换机/重装系统迁移；口令 PBKDF2+AES256+HMAC 保护）。</summary>
        public KernelOpResult ExportPortableVaultToFile(string filePath, string passphrase)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                return new KernelOpResult { Ok = false, FailedStep = "参数校验", Message = "请指定导出文件路径" };
            byte[] blob;
            string err;
            if (!_store.ExportPortableVault(passphrase, out blob, out err))
                return new KernelOpResult { Ok = false, FailedStep = "加密导出保险箱", Message = err };
            try
            {
                string dir = Path.GetDirectoryName(filePath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.WriteAllBytes(filePath, blob);
                _audit?.Record("VAULT", "已加密导出固定 IP 迁移包");
                return new KernelOpResult { Ok = true, Message = "已加密导出固定 IP 迁移包（请妥善保管口令，换机后可加密导入）" };
            }
            catch (Exception ex)
            {
                return new KernelOpResult { Ok = false, FailedStep = "写入导出文件", Message = ex.Message };
            }
        }

        /// <summary>从跨机加密迁移包导入固定 IP 保险箱：错口令或篡改验签失败时绝不覆盖原件；暂停态导入不写内核。</summary>
        public async Task<KernelOpResult> ImportPortableVaultFromFileAsync(string filePath, string passphrase, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                return new KernelOpResult { Ok = false, FailedStep = "读取迁移包", Message = "找不到指定的迁移包文件" };
            byte[] blob;
            try { blob = File.ReadAllBytes(filePath); }
            catch (Exception ex) { return new KernelOpResult { Ok = false, FailedStep = "读取迁移包", Message = ex.Message }; }

            string err;
            if (!_store.ImportPortableVault(blob, passphrase, out err))
                return new KernelOpResult { Ok = false, FailedStep = "解密并验签迁移包", Message = err };

            var vault = _store.LoadVault();
            _redactor?.RegisterVault(vault);
            State.Update(s =>
            {
                s.StaticVault = vault;
                s.VaultCorrupted = false;
                s.VaultError = "";
            });
            _audit?.Record("VAULT", "已成功导入加密固定 IP 迁移包（" + vault.Channels.Count + " 个通道）");

            var snap = State.GetSnapshot();
            if (snap.Settings.RepairSuspended)
                return new KernelOpResult { Ok = true, Message = "固定 IP 迁移包已导入（当前仍处于暂停态，恢复分流后生效）" };
            if (!snap.Kernel.Connected)
                return new KernelOpResult { Ok = true, Message = "固定 IP 迁移包已导入，当前 Clash 离线，连上后将自动推送" };

            var push = await Routing.PushRulesToKernelAsync(
                snap.SavedRules, snap.Settings.Mode,
                caller: "UserImportVault", reason: "用户导入加密固定 IP 迁移包后同步内核",
                requireRuleMode: false, expectedRevision: 0, isAutomatic: false, ct: ct).ConfigureAwait(false);
            if (!push.Ok)
            {
                return new KernelOpResult
                {
                    Ok = false,
                    PartialSuccess = true,
                    FailedStep = string.IsNullOrWhiteSpace(push.FailedStep) ? "推送新保险箱到 Clash 内核" : push.FailedStep,
                    Message = "固定 IP 迁移包已写入本机保险箱（未丢失），但推送到 Clash 内核未完成：" + push.Message
                };
            }
            return new KernelOpResult { Ok = true, Message = "固定 IP 迁移包已导入并经内核核验生效" };
        }

        /// <summary>T60：多代理客户端并存时显式切换并持久化所选客户端。</summary>
        public async Task<KernelOpResult> SelectProxyClientAsync(string clientKey, CancellationToken ct = default)
        {
            string key = (clientKey ?? "").Trim();
            if (!UpdateSettings(s => s.PreferredClientKey = key))
                return new KernelOpResult { Ok = false, FailedStep = "保存客户端偏好", Message = "保存代理客户端选择失败" };

            var multi = _mihomo as IMultiClientDiscoveryClient;
            if (multi != null) multi.SetPreferredClientKey(key);
            await RefreshAllAsync(forceDiscovery: true).ConfigureAwait(false);
            var snap = State.GetSnapshot();
            return new KernelOpResult
            {
                Ok = snap.Kernel.Connected,
                FailedStep = snap.Kernel.Connected ? "" : "连接所选代理客户端",
                Message = snap.Kernel.Connected
                    ? ("已切换到代理客户端：" + snap.Kernel.ClientName)
                    : ("已保存客户端选择，但尚未连接到 " + snap.Kernel.ClientName)
            };
        }

        /// <summary>T60：更新并持久化连通性测试业务预设与自定义目标。</summary>
        public bool UpdateProbePreset(ProbePresetKind preset, IList<string> customTargets = null)
        {
            var cleaned = (customTargets ?? new List<string>())
                .Where(x => !string.IsNullOrWhiteSpace(x))
                .Select(x => x.Trim())
                .Take(12)
                .ToList();
            return UpdateSettings(s =>
            {
                s.ProbePreset = preset;
                if (customTargets != null) s.CustomProbeTargets = cleaned;
            });
        }

        /// <summary>T60：控制接口失联后提供一键重新检查并补完成待恢复撤销动作。</summary>
        public async Task<KernelOpResult> RecheckPendingRestoreAsync(CancellationToken ct = default)
        {
            await RefreshAllAsync(forceDiscovery: true).ConfigureAwait(false);
            var snap = State.GetSnapshot();
            if (!snap.Kernel.Connected)
                return new KernelOpResult { Ok = false, FailedStep = "代理客户端仍未连接", Message = "仍未连接到代理客户端控制接口，请先确认代理客户端已启动" };

            var res = await Routing.RestoreCleanKernelAsync(markSuspended: snap.Settings.RepairSuspended, ct: ct).ConfigureAwait(false);
            await RefreshAllAsync(forceDiscovery: false).ConfigureAwait(false);
            return res;
        }

        /// <summary>生成脱敏诊断文本（供 CLI --diag 及用户排障复制）。</summary>
        public string BuildDiagnosticSummary()
        {
            var s = State.GetSnapshot();
            var sb = new System.Text.StringBuilder();
            sb.AppendLine("=== ProxyPicker v" + ProductInfo.Version + " (" + ProductInfo.BuildId + ") 诊断报告 ===");
            sb.AppendLine("时间: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendLine("代理软件: " + s.Kernel.ClientName + (s.Kernel.Connected ? (" (mihomo " + s.Kernel.Version + ")") : " (未连接)") +
                          (s.Kernel.AvailableClients != null && s.Kernel.AvailableClients.Count > 1 ? (" | 检测到 " + s.Kernel.AvailableClients.Count + " 个可用客户端") : ""));
            sb.AppendLine("运行模式: " + s.Kernel.Mode + " | TUN=" + s.Kernel.TunEnabled + " | 规则数=" + s.Kernel.RuleCount + " | 同步态=" + s.Kernel.SyncState);
            sb.AppendLine("主策略组: " + s.Kernel.PrimaryPolicyGroup + " → " + s.Kernel.PrimarySelectedTarget + "（落点: " + s.Kernel.PrimaryOutboundNode + "）");
            sb.AppendLine("自动切换地区限制: " + s.Settings.AutoFailoverRegion + " | 自动换线=" + s.Settings.AutoFailoverEnabled + " | 测试预设=" + RegionAndConnectivityPolicy.PresetDisplayName(s.Settings.ProbePreset));
            sb.AppendLine("本地名单: " + s.SavedRules.Count + " 项 | 暂停态=" + s.Settings.RepairSuspended + " | 待补撤销=" + s.Settings.PendingRestoreOnReconnect + " | 未设置规则=" + (s.Settings.Mode == SplitMode.Compat ? "跟随订阅" : "默认直连"));
            sb.AppendLine("固定出口通道: " + s.StaticVault.GetActiveChannels().Count + " 启用 / 内核存活=" + s.StaticRuntimes.Count(x => x.InKernel));
            sb.AppendLine("同开同关: 启用=" + s.Settings.Companion.FollowEnabled + " | 守望在线=" + s.CompanionWatcherAlive);
            if (s.PrimaryConnectivity != null)
                sb.AppendLine("所选服务连通测试: " + s.PrimaryConnectivity.SummaryText);
            if (_scheduler != null)
            {
                var failedJobs = _scheduler.GetTelemetrySnapshot().Where(j => j.ConsecutiveFailures > 0).ToList();
                sb.AppendLine("调度器状态: " + _scheduler.Phase + (failedJobs.Count == 0
                    ? "（全部任务健康）"
                    : ("（异常任务：" + string.Join("; ", failedJobs.Select(j => j.Name + " x" + j.ConsecutiveFailures)) + "）")));
            }
            return _redactor != null ? _redactor.Apply(sb.ToString()) : sb.ToString();
        }

        /// <summary>优雅退出：立刻取消并等待单一调度器安全停机、干净还原 Clash 原样；还原失败时明确返回失败阶段与原因，绝不假报「已干净恢复」。</summary>
        public async Task<KernelOpResult> ShutdownAsync(bool triggeredByHostExit)
        {
            if (_scheduler != null)
                await _scheduler.StopAsync(1500).ConfigureAwait(false);
            KernelOpResult result = new KernelOpResult { Ok = true, Message = "已干净退出" };
            try
            {
                if (!triggeredByHostExit)
                {
                    using (var exitCts = new CancellationTokenSource(4500))
                    {
                        result = await Routing.RestoreCleanKernelAsync(markSuspended: false, ct: exitCts.Token).ConfigureAwait(false);
                    }
                    if (result.Ok)
                        _audit?.Record("SHUTDOWN", "退出 ProxyPicker：已干净还原 Clash 原始状态（软件名单与固定 IP 配置安全保留）");
                    else
                        _audit?.Record("SHUTDOWN", "退出还原失败（阶段：" + result.FailedStep + "）：" + result.Message);
                }
            }
            catch (Exception ex)
            {
                _audit?.RecordError(ex, "退出还原内核异常");
                result = new KernelOpResult { Ok = false, FailedStep = "退出还原内核异常", Message = ex.Message };
            }
            finally
            {
                try { _cts.Cancel(); }
                catch (ObjectDisposedException) { }
            }
            return result;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _scheduler?.Dispose();
            _scheduler = null;
            try { _cts.Cancel(); } catch (ObjectDisposedException) { }
            try { _writeQueue.Dispose(); } catch (ObjectDisposedException) { }
            try { _cts.Dispose(); } catch (ObjectDisposedException) { }
        }

        static string PickFallbackPrimaryGroup(Dictionary<string, object> proxies)
        {
            foreach (var kv in proxies)
            {
                if (kv.Key.Equals("GLOBAL", StringComparison.OrdinalIgnoreCase) || MihomoConfigPatcher.IsManagedName(kv.Key)) continue;
                var o = JsonCodec.AsObject(kv.Value);
                if (JsonCodec.Str(o, "type", "").Equals("Selector", StringComparison.OrdinalIgnoreCase))
                    return kv.Key;
            }
            return "Proxy";
        }

        static string ResolveLeafNode(Dictionary<string, object> proxies, string start)
        {
            string cur = start ?? "";
            for (int depth = 0; depth < 8 && !string.IsNullOrEmpty(cur); depth++)
            {
                var o = JsonCodec.Obj(proxies, cur);
                string next = JsonCodec.Str(o, "now", "");
                if (string.IsNullOrEmpty(next) || next.Equals(cur, StringComparison.OrdinalIgnoreCase)) break;
                cur = next;
            }
            return cur;
        }

        static int ExtractLatestHistoryDelay(Dictionary<string, object> proxyObj)
        {
            var hist = JsonCodec.Arr(proxyObj, "history");
            if (hist == null || hist.Length == 0) return -1;
            var last = JsonCodec.AsObject(hist[hist.Length - 1]);
            int d = JsonCodec.Int(last, "delay", -1);
            return d > 0 ? d : -1;
        }

        string ReadFileHeadSafe(string path)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, System.Text.Encoding.UTF8))
                    return sr.ReadToEnd();
            }
            catch (IOException ex)
            {
                _audit?.Record("CONFIG_READ", "读取代理配置文件失败：" + ex.Message);
                return "";
            }
            catch (UnauthorizedAccessException ex)
            {
                _audit?.Record("CONFIG_READ", "读取代理配置文件无权限：" + ex.Message);
                return "";
            }
        }
    }
}
