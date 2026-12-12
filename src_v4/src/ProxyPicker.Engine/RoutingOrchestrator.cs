using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Json;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Security;
using ProxyPicker.Core.Yaml;

namespace ProxyPicker.Engine
{
    /// <summary>
    /// T59 分流规则与纯内存内核协调器：
    /// - 所有内核写操作唯一经由 KernelControlGateway 串行执行并登记审计；
    /// - 严格守住暂停边界：暂停态修改名单/清空名单仅存草稿，内核写次数为 0，仅显式恢复才重新接管；
    /// - 写后核验、后台刷新、一键体检统一使用 KernelHealthAuditor（退役“只看哨兵即报绿”）；
    /// - PUT 超时/响应丢失先读回内核确认，绝不盲目回滚造成磁盘与内核永久失步。
    /// </summary>
    public sealed class RoutingOrchestrator
    {
        readonly IMihomoClient _mihomo;
        readonly IConfigStore _store;
        readonly IProcessTreeScanner _procScanner;
        readonly KernelControlGateway _gateway;
        readonly AppStateStore _state;
        readonly IAuditSink _audit;
        readonly IncidentRecorder _incidents;
        readonly object _cacheGate = new object();

        List<AppRouteRule> _lastExpandedRules = new List<AppRouteRule>();
        HashSet<string> _lastSharedRuntimePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string _lastExpandedSignature = "";
        long _intentRevision;

        public long CurrentRevision => Interlocked.Read(ref _intentRevision);

        public RoutingOrchestrator(
            IMihomoClient mihomo,
            IConfigStore store,
            IProcessTreeScanner procScanner,
            KernelControlGateway gateway,
            AppStateStore state,
            IAuditSink audit,
            IncidentRecorder incidents = null)
        {
            _mihomo = mihomo;
            _store = store;
            _procScanner = procScanner;
            _gateway = gateway;
            _state = state;
            _audit = audit;
            _incidents = incidents;
        }

        /// <summary>
        /// 保存软件分流名单（常规入口）：
        /// 暂停期间绝不解除暂停，仅写入本地草稿且内核写次数为 0。
        /// </summary>
        public Task<KernelOpResult> SaveAndApplyAsync(
            IList<AppRouteRule> newRules,
            SplitMode mode,
            bool closeChangedAppConnections = false,
            CancellationToken ct = default)
        {
            return SaveAndApplyAsync(newRules, mode, closeChangedAppConnections, ct, allowResumeFromPaused: false);
        }

        /// <summary>
        /// 保存软件分流名单完整入口：
        /// - 若当前处于暂停态且非显式恢复（allowResumeFromPaused == false），仅保存磁盘草稿，0 次内核写入，绝不偷偷解除暂停！
        /// - 正常态赋予单调递增意图代次，串行下发内核并按统一 KernelHealthAuditor 完整核验。
        /// </summary>
        public async Task<KernelOpResult> SaveAndApplyAsync(
            IList<AppRouteRule> newRules,
            SplitMode mode,
            bool closeChangedAppConnections,
            CancellationToken ct,
            bool allowResumeFromPaused)
        {
            long rev = Interlocked.Increment(ref _intentRevision);
            var prevRules = _store.LoadRules();
            var prevSettings = _store.LoadSettings();

            // R07：入口强拦截任何受保护代理载体或当前客户端进程，禁止将其保存进代理/固定 IP 规则造成网络自环
            string activeClientExe = _state.GetSnapshot().Kernel.ClientExe;
            foreach (var r in newRules ?? new List<AppRouteRule>())
            {
                if (r == null) continue;
                if (r.Channel == RouteChannel.Direct && string.IsNullOrWhiteSpace(r.CustomPolicy)) continue;
                bool isCarrier = r.IsPathRule
                    ? AppCatalog.IsProtectedCarrierPathRule(r.PathRegex, activeClientExe)
                    : AppCatalog.IsProtectedCarrierExe(r.Exe, activeClientExe);
                if (isCarrier)
                {
                    string name = r.IsPathRule ? r.PathRegex : ProcessTreeRouter.NormalizeExe(r.Exe);
                    _audit?.Record("GUARD", "已拦截将代理载体/客户端进程加入代理名单：" + name);
                    return new KernelOpResult
                    {
                        Ok = false,
                        FailedStep = "载体进程防自环保护",
                        Message = "禁止代理受保护的代理软件或网络载体进程（" + name + "），该进程必须保持直连以防自环断网",
                        Revision = rev
                    };
                }
            }

            var nextRules = (newRules ?? new List<AppRouteRule>())
                .Where(r => r != null && (r.Channel != RouteChannel.Direct || !string.IsNullOrWhiteSpace(r.CustomPolicy)))
                .Select(r => r.Clone())
                .ToList();

            bool stayPaused = prevSettings.RepairSuspended && !allowResumeFromPaused;
            var nextSettings = prevSettings.Clone();
            nextSettings.Mode = mode;
            nextSettings.RepairSuspended = stayPaused;
            if (!stayPaused) nextSettings.PendingRestoreOnReconnect = false;

            string saveErr;
            if (!_store.SaveRules(nextRules, out saveErr))
            {
                _incidents?.RecordEvent("ERROR", "保存软件名单到磁盘失败：" + saveErr);
                _state.Update(s =>
                {
                    s.Kernel.SyncState = RoutingSyncState.Error;
                    s.StatusMessage = "保存软件名单失败（磁盘保留上次状态）：" + saveErr;
                    s.StatusTone = "danger";
                });
                return new KernelOpResult { Ok = false, FailedStep = "写入本地名单文件", Message = "保存软件名单失败（磁盘未改变）：" + saveErr, Revision = rev };
            }
            if (!_store.SaveSettings(nextSettings, out saveErr))
            {
                string rbErr;
                bool rbOk = _store.SaveRules(prevRules, out rbErr);
                _incidents?.RecordEvent("ERROR", "保存模式设置失败：" + saveErr + (rbOk ? "（名单已回滚）" : "（名单回滚亦失败）"));
                _state.Update(s =>
                {
                    s.Kernel.SyncState = RoutingSyncState.Error;
                    s.StatusMessage = rbOk ? ("保存设置失败（磁盘名单已回滚）：" + saveErr) : ("保存设置失败且名单回滚失败：" + rbErr);
                    s.StatusTone = "danger";
                });
                return new KernelOpResult
                {
                    Ok = false,
                    FailedStep = "写入本地设置文件",
                    Message = "保存模式设置失败：" + saveErr,
                    RollbackFailed = !rbOk,
                    RollbackDetail = rbOk ? "" : ("名单回滚也失败：" + rbErr),
                    Revision = rev
                };
            }

            if (Interlocked.Read(ref _intentRevision) != rev)
                return new KernelOpResult { Ok = true, Message = "已被更新的选择 (#" + CurrentRevision + ") 取代", Revision = rev };

            // T59 §3.1-#2 / G01 / G07：暂停期间修改软件名单或清空，仅保存草稿，绝对零内核写入、绝不解除暂停！
            if (stayPaused)
            {
                _state.Update(s =>
                {
                    s.IntentRevision = rev;
                    s.SavedRules = nextRules;
                    SyncStateAppsWithRules(s, nextRules);
                    s.Settings = nextSettings;
                    s.IntentState = nextRules.Count == 0 ? IntentLoadState.EmptyList : IntentLoadState.Loaded;
                    s.Kernel.SyncState = RoutingSyncState.Suspended;
                    s.Kernel.RulesApplied = false;
                    s.StatusMessage = "已保存草稿（当前仍处于暂停态，点「恢复分流」后使用）";
                    s.StatusTone = "info";
                });
                _audit?.Record("DRAFT", "暂停态保存软件名单草稿（" + nextRules.Count + " 项，0 次内核写入）");
                _incidents?.RecordEvent("DRAFT", "暂停态修改名单仅保存草稿（" + nextRules.Count + " 项），未接触 Clash 内核", "", "未主动断开任何连接");
                return new KernelOpResult { Ok = true, Message = "已保存草稿，恢复分流后使用（当前仍暂停，未写入内核）", Revision = rev };
            }

            var newlyUnchecked = ComputeNewlyUncheckedExes(prevRules, nextRules);

            _state.Update(s =>
            {
                s.IntentRevision = rev;
                s.SavedRules = nextRules;
                SyncStateAppsWithRules(s, nextRules);
                s.Settings = nextSettings;
                s.IntentState = nextRules.Count == 0 ? IntentLoadState.EmptyList : IntentLoadState.Loaded;
                s.Kernel.SyncState = RoutingSyncState.SavedPendingKernel;
                if (newlyUnchecked.Count == 1)
                {
                    s.RecentlyUncheckedExe = newlyUnchecked[0];
                    s.RecentlyUncheckedName = AppCatalog.DisplayNameFor(newlyUnchecked[0]);
                }
                else
                {
                    s.RecentlyUncheckedExe = "";
                    s.RecentlyUncheckedName = "";
                }
                s.StatusMessage = "名单已保存 (#" + rev + ")，正在推送并向 Clash 内核完整核验…";
                s.StatusTone = "info";
            });

            // T59 第 3 节：保存规则与重连连接彻底拆开，默认绝不顺带关闭连接
            var applyRes = await PushRulesToKernelAsync(
                nextRules,
                mode,
                caller: allowResumeFromPaused ? "UserResume" : "UserSaveRules",
                reason: allowResumeFromPaused ? "用户显式恢复分流" : "用户保存软件名单",
                requireRuleMode: false,
                expectedRevision: rev,
                isAutomatic: false,
                ct: ct).ConfigureAwait(false);
            applyRes.Revision = rev;

            if (Interlocked.Read(ref _intentRevision) != rev)
                return new KernelOpResult { Ok = true, Message = "已有更新的选择 (#" + CurrentRevision + ")，忽略旧次结果", Revision = rev };

            if (!applyRes.Ok)
            {
                // 若是客户端离线或非 rule 模式，保留磁盘新意图为“已保存待生效”，不静默回滚丢弃用户修改
                if (applyRes.FailedStep == "等待 Clash 就绪" || applyRes.FailedStep == "非规则模式")
                {
                    _state.Update(s =>
                    {
                        s.Kernel.SyncState = applyRes.FailedStep == "等待 Clash 就绪" ? RoutingSyncState.WaitingForClash : RoutingSyncState.Idle;
                        s.Kernel.RulesApplied = false;
                        s.StatusMessage = applyRes.Message;
                        s.StatusTone = "warn";
                    });
                    return applyRes;
                }

                string rbRuleErr, rbSetErr;
                bool rb1 = _store.SaveRules(prevRules, out rbRuleErr);
                bool rb2 = _store.SaveSettings(prevSettings, out rbSetErr);
                bool rbFailed = !rb1 || !rb2;
                applyRes.RollbackFailed = rbFailed;
                _state.Update(s =>
                {
                    var effectiveRules = rb1 ? prevRules : nextRules;
                    s.SavedRules = effectiveRules;
                    SyncStateAppsWithRules(s, effectiveRules);
                    s.Settings = rb2 ? prevSettings : nextSettings;
                    s.Kernel.SyncState = RoutingSyncState.Error;
                    s.Kernel.RulesApplied = false;
                    s.StatusMessage = rbFailed
                        ? ("推送失败且磁盘回滚失败（重启后将加载未回滚状态）：" + applyRes.Message)
                        : ("推送失败，磁盘已回滚为旧名单：" + applyRes.Message);
                    s.StatusTone = "danger";
                });
                if (rbFailed)
                {
                    applyRes.RollbackDetail = (rb1 ? "" : ("名单恢复失败：" + rbRuleErr + "；")) + (rb2 ? "" : ("设置恢复失败：" + rbSetErr));
                    _audit?.Record("APPLY", "推送内核失败且磁盘回滚失败：" + applyRes.Message + " | " + applyRes.RollbackDetail);
                    _incidents?.RecordEvent("ERROR", "推送内核失败且磁盘回滚失败：" + applyRes.Message);
                }
                else
                {
                    _audit?.Record("APPLY", "推送内核失败，磁盘已自动回滚旧名单：" + applyRes.Message);
                    _incidents?.RecordEvent("ERROR", "推送内核失败，已回滚旧名单：" + applyRes.Message);
                }
                return applyRes;
            }

            string modeHint = mode == SplitMode.Compat ? "兼容模式（未设置的应用跟随订阅）" : "白名单模式（未设置的应用默认直连）";
            string desc = nextRules.Count == 0
                ? (mode == SplitMode.Compat
                    ? "已清空应用规则并经内核确认：未设置的应用跟随订阅"
                    : "已清空应用规则并经内核确认：未设置的应用默认直连")
                : ("规则已应用并经内核回读确认（" + nextRules.Count + " 项 · " + modeHint + "）");
            _audit?.Record("APPLY", desc);
            _incidents?.RecordEvent("APPLY", desc, newlyUnchecked.Count == 1 ? newlyUnchecked[0] : "", "未主动断开任何既有长连接");
            return applyRes;
        }

        /// <summary>R09：连接页单行精确定向重连——严格复核当下仍在线且归属确证的唯一连接 ID，绝不波及不同目录同名进程或其他连接！</summary>
        public async Task<KernelOpResult> CloseVerifiedSingleConnectionAsync(LiveConnectionItem selectedConnection, CancellationToken ct = default)
        {
            if (selectedConnection == null || string.IsNullOrWhiteSpace(selectedConnection.Id))
                return new KernelOpResult { Ok = false, FailedStep = "参数校验", Message = "未选中有效连接，拒绝关闭" };

            long rev = CurrentRevision;
            var op = await _gateway.RunSerializedAsync("CloseVerifiedSingleConnection", token =>
            {
                var liveProcs = _procScanner.CaptureProcessTree();
                var conns = FetchLiveConnections(token);
                HashSet<string> shared;
                lock (_cacheGate) { shared = new HashSet<string>(_lastSharedRuntimePaths, StringComparer.OrdinalIgnoreCase); }

                LiveConnectionItem verifiedLive;
                string rejectReason;
                if (!ProcessTreeRouter.VerifySingleConnectionForClose(selectedConnection, conns, liveProcs, shared, out verifiedLive, out rejectReason))
                {
                    return new KernelOpResult { Ok = false, FailedStep = "连接归属复核", Message = rejectReason, Revision = rev };
                }

                string verifiedApp = !string.IsNullOrWhiteSpace(verifiedLive.ProcessPath)
                    ? verifiedLive.ProcessPath
                    : ProcessTreeRouter.NormalizeExe(verifiedLive.Process);
                var r = _gateway.CloseVerifiedConnectionInsideQueue(
                    "UserCloseSingleConnection",
                    "用户连接页定向关闭单条确证连接（" + verifiedLive.Id + "）",
                    rev,
                    verifiedLive.Id,
                    verifiedApp,
                    1500,
                    token);
                return new KernelOpResult
                {
                    Ok = r.Ok,
                    FailedStep = r.Ok ? "" : "关闭单条连接",
                    Message = r.Ok ? ("已仅关闭选中连接 " + verifiedLive.Id + "，未影响其他软件或同名进程") : ("关闭连接失败：" + r.Error),
                    Revision = rev
                };
            }, ct).ConfigureAwait(false);

            _audit?.Record("RECONNECT", "单行连接定向关闭 (" + selectedConnection.Id + ")：" + op.Message);
            _incidents?.RecordEvent("RECONNECT", op.Message, selectedConnection.Process ?? "", op.Ok ? ("仅关闭连接 " + selectedConnection.Id) : "未断开任何连接");
            return op;
        }

        /// <summary>用户显式要求仅重连指定软件的已确证归属连接（缺失路径、同名多目录歧义或共享运行时连接一律拒绝盲关）。</summary>
        public Task<int> ExplicitReconnectAppsAsync(ISet<string> targetExes, CancellationToken ct = default)
        {
            return ExplicitReconnectAppsAsync(targetExes, targetFullPaths: null, ct: ct);
        }

        public async Task<int> ExplicitReconnectAppsAsync(ISet<string> targetExes, ISet<string> targetFullPaths, CancellationToken ct = default)
        {
            bool hasPaths = targetFullPaths != null && targetFullPaths.Any(x => !string.IsNullOrWhiteSpace(x));
            if (!hasPaths && (targetExes == null || targetExes.Count == 0)) return 0;
            int closed = 0;
            int skippedUnknownOrShared = 0;
            string targetsLabel = hasPaths
                ? string.Join("、", targetFullPaths.Where(x => !string.IsNullOrWhiteSpace(x)).Select(Path.GetFileName))
                : string.Join("、", targetExes);
            long rev = CurrentRevision;

            await _gateway.RunSerializedAsync("ExplicitReconnectApps", token =>
            {
                var liveProcs = _procScanner.CaptureProcessTree();
                var conns = FetchLiveConnections(token);
                HashSet<string> shared;
                lock (_cacheGate) { shared = new HashSet<string>(_lastSharedRuntimePaths, StringComparer.OrdinalIgnoreCase); }

                var verifiedIds = ProcessTreeRouter.FindConnectionsToCloseForExplicitApp(conns, targetExes, liveProcs, shared, targetFullPaths);
                var verifiedSet = new HashSet<string>(verifiedIds, StringComparer.Ordinal);
                var targetNorm = targetExes != null
                    ? new HashSet<string>(targetExes.Select(ProcessTreeRouter.NormalizeExe), StringComparer.OrdinalIgnoreCase)
                    : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var c in conns)
                {
                    if (c == null || string.IsNullOrWhiteSpace(c.Id)) continue;
                    if (verifiedSet.Contains(c.Id))
                    {
                        var r = _gateway.CloseVerifiedConnectionInsideQueue(
                            "UserExplicitReconnect",
                            "用户显式请求仅重连 " + targetsLabel,
                            rev,
                            c.Id,
                            !string.IsNullOrWhiteSpace(c.ProcessPath) ? c.ProcessPath : ProcessTreeRouter.NormalizeExe(c.Process),
                            1500,
                            token);
                        if (r.Ok) closed++;
                    }
                    else if (targetNorm.Contains(ProcessTreeRouter.NormalizeExe(c.Process)))
                    {
                        skippedUnknownOrShared++;
                    }
                }
                return new KernelOpResult { Ok = true, Message = "已定向重连 " + closed + " 条确证连接" + (skippedUnknownOrShared > 0 ? ("（另有 " + skippedUnknownOrShared + " 条因缺少路径、同名歧义或共用运行时拒绝盲关）") : "") };
            }, ct).ConfigureAwait(false);

            _state.Update(s =>
            {
                if (!string.IsNullOrEmpty(s.RecentlyUncheckedExe) && targetExes != null && targetExes.Contains(s.RecentlyUncheckedExe))
                {
                    s.RecentlyUncheckedExe = "";
                    s.RecentlyUncheckedName = "";
                }
            });
            _audit?.Record("RECONNECT", "显式重连 " + targetsLabel + "：断开确证连接 " + closed + " 条，跳过未知/共享/歧义 " + skippedUnknownOrShared + " 条");
            _incidents?.RecordEvent("RECONNECT", "用户显式请求仅重连 " + targetsLabel, targetExes?.FirstOrDefault() ?? "",
                closed > 0 ? ("已按用户指令断开确证连接 " + closed + " 条") : "无确证专属连接被断开（未知/共享/同名歧义连接已保护）");
            return closed;
        }

        /// <summary>
        /// 按最新真进程树与当前订阅构造纯内存配置，经由单一 KernelControlGateway 推送并按统一 KernelHealthAuditor 完整回读核验。
        /// </summary>
        public async Task<KernelOpResult> PushRulesToKernelAsync(
            IList<AppRouteRule> savedRules,
            SplitMode mode,
            string caller = "RoutingOrchestrator",
            string reason = "推送内存分流规则",
            bool requireRuleMode = true,
            long expectedRevision = 0,
            bool isAutomatic = true,
            CancellationToken ct = default)
        {
            return await _gateway.RunSerializedAsync("PushRulesToKernel:" + caller, token =>
            {
                if (expectedRevision > 0 && Interlocked.Read(ref _intentRevision) != expectedRevision)
                    return new KernelOpResult { Ok = true, Message = "已有更新的变更代次，跳过过期推送", Revision = expectedRevision };

                var settings = _store.LoadSettings();
                if (isAutomatic && settings.RepairSuspended)
                    return new KernelOpResult { Ok = true, Message = "当前处于暂停态，已跳过自动推送" };

                var env = _mihomo.RefreshEnvironment(false);
                if (string.IsNullOrWhiteSpace(env.ConfigPath) || !File.Exists(env.ConfigPath))
                    return new KernelOpResult { Ok = false, FailedStep = "等待 Clash 就绪", Message = "等待 Clash：未定位到运行中的代理软件配置文件（名单已保存，待就绪后生效）" };

                var cfgJson = _mihomo.GetJson("/configs", 3000, token);
                if (!cfgJson.Ok || cfgJson.Data == null)
                    return new KernelOpResult { Ok = false, FailedStep = "等待 Clash 就绪", Message = "等待 Clash：无法连接内核（名单已保存，待连上后生效）" };

                string liveMode = JsonCodec.Str(cfgJson.Data, "mode", "rule");
                if (!liveMode.Equals("rule", StringComparison.OrdinalIgnoreCase))
                {
                    if (requireRuleMode)
                        return new KernelOpResult { Ok = true, Message = "当前处于 " + liveMode + " 模式，已跳过规则推送" };
                    return new KernelOpResult { Ok = false, FailedStep = "非规则模式", Message = "Clash 当前在「" + liveMode + "」模式（名单已保存，请先主动切回规则模式）" };
                }

                // 推送前快照非托管策略组与当前活跃连接 ID 基线（仅在同内核实例用于区分“切换前旧连接”与“生效后新连接”）
                var savedSelections = CaptureNonManagedGroupSelections(token);
                var preSwitchConnIds = FetchLiveConnections(token)
                    .Where(c => c != null && !string.IsNullOrWhiteSpace(c.Id))
                    .Select(c => c.Id)
                    .Distinct(StringComparer.Ordinal)
                    .ToList();

                var liveProcs = _procScanner.CaptureProcessTree();
                var vault = _store.LoadVault();
                // 真机同步关键顺序：先将当前活跃进程的最新路径（如自动升级后的 WindowsApps/MSIX 包路径）更新到 settings.KnownAppPaths，
                // 再执行 ExpandRulesWithProcessTree，确保推入内核的规则与随后落盘 settings.json、State 内存快照及 RefreshAllAsync 回读核验 100% 一致！
                bool livePathsChanged = UpdateKnownAppPathsInMemory(settings, savedRules, liveProcs);
                var expansion = ProcessTreeRouter.ExpandRulesWithProcessTree(
                    savedRules, liveProcs, settings.KnownAppPaths, settings.LearnedRuntimePaths);
                var expandedRules = expansion.ExpandedRules;
                PersistDiscoveredPathsIfChanged(settings, livePathsChanged, expansion.NewlyLearnedExclusiveRuntimes);

                string baseYaml = ReadFileSharedUtf8(env.ConfigPath);
                bool hadUnclosed;
                string cleanCheck = MihomoConfigPatcher.BuildCleanRestorePayload(baseYaml, liveMode, out hadUnclosed, stripUnmarkedLegacy: false);
                if (hadUnclosed)
                    return new KernelOpResult { Ok = false, FailedStep = "基线标记完整性校验", Message = "订阅文件中存在未闭合的历史托管标记，为防误删用户配置已停止写入" };

                var blockedStaticApps = new List<string>();
                string activePrimaryLeaf = _state.GetSnapshot().Kernel.PrimaryOutboundNode;
                var extraCarriers = string.IsNullOrWhiteSpace(env.ClientExe) ? null : new[] { env.ClientExe };
                string payload = MihomoConfigPatcher.BuildRuntimePayload(
                    cleanCheck, expandedRules, mode, vault, liveMode,
                    enableUdpGuard: true,
                    preferredPrimaryGroup: settings.PreferredPrimaryGroup,
                    staticFailClosedBlock: true, // T59 铁律：始终 Fail-Closed，绝不降级
                    outBlockedStaticApps: blockedStaticApps,
                    unavailableStaticChannelIds: null,
                    activePrimaryOutboundNode: activePrimaryLeaf,
                    extraProtectedCarrierExes: extraCarriers);

                var putRes = _gateway.PutConfigInsideQueue(caller, reason, expectedRevision > 0 ? expectedRevision : CurrentRevision, payload, isAutomatic, allowWhilePaused: false, timeoutMs: 9000, ct: token);

                // T59 G07：PUT 超时或响应丢失（StatusCode == 0）时，不盲目认定未写入，先回读内核实况核验！
                bool putTimedOut = !putRes.Ok && putRes.StatusCode == 0;
                if (!putRes.Ok && !putTimedOut)
                {
                    // T59 第 3 节：绝不删掉 UDP 防护再重试宣称成功！若内核拒收 AND UDP 防护，明确告知保护不可保证！
                    bool udpUnsupported = (putRes.Error ?? "").IndexOf("AND", StringComparison.OrdinalIgnoreCase) >= 0;
                    string errMsg = udpUnsupported
                        ? ("保护不可保证：当前 Clash 内核不支持固定 IP 的 UDP 防穿透规则，已拒绝降级提交（" + putRes.Error + "）")
                        : ("Clash 内核拒绝配置：" + putRes.Error);
                    _state.Update(s =>
                    {
                        if (udpUnsupported && !s.UnprotectedCoverageWarnings.Contains(errMsg))
                            s.UnprotectedCoverageWarnings.Add(errMsg);
                    });
                    return new KernelOpResult { Ok = false, FailedStep = udpUnsupported ? "内核不支持 UDP 防护规则" : "向 Clash 内核提交配置", Message = errMsg };
                }

                // 仅恢复因 PUT 被重置的非托管策略组（且尊重用户在 Clash 中未受重置的当前值）
                RestoreNonManagedGroupSelectionsSafe(savedSelections, token);

                // T59 真机加固：推入配置后，将自有 PP-STATIC-HOP 跳板显式对齐到当前订阅首个有效非公告物理节点（优先 AutoBestHopNode，其次当前主节点），消除 cache.db 粘滞或命中「剩余流量」死节点导致固定 IP 一直超时！
                SyncManagedStaticHopGroupsSafe(cleanCheck, vault, activePrimaryLeaf, expectedRevision > 0 ? expectedRevision : CurrentRevision, isAutomatic, token);

                // 统一完整回读核验（哨兵 + 固定 IP 节点存活 + 全部主软件与派生 helper 规则 + UDP 防护 + 兜底顺序）
                var activePrimaryGroup = ResolveLivePrimaryGroup(cleanCheck, settings.PreferredPrimaryGroup, token);
                var auditReport = AuditKernelWithExpanded(savedRules, expandedRules, mode, vault, activePrimaryGroup, requireSentinel: true, requireUdpGuard: true, ct: token);

                bool confirmed = auditReport.AllHealthy;
                if (putTimedOut && !confirmed)
                    return new KernelOpResult { Ok = false, FailedStep = "提交超时且回读未确认", Message = "提交内核超时且回读未见目标规则生效：" + auditReport.Summary };

                lock (_cacheGate)
                {
                    _lastExpandedRules = expandedRules;
                    _lastSharedRuntimePaths = expansion.SharedRuntimePaths;
                    _lastExpandedSignature = ComputeExpandedSignature(expandedRules);
                }

                DateTime confirmedUtc = DateTime.UtcNow;
                _state.Update(s =>
                {
                    s.Kernel.RulesApplied = confirmed;
                    s.Kernel.SyncState = confirmed ? RoutingSyncState.KernelConfirmed : RoutingSyncState.Error;
                    if (confirmed)
                    {
                        s.Kernel.LastConfirmedAtLocal = DateTime.Now;
                        s.Kernel.PolicyEffectiveAtUtc = confirmedUtc;
                        s.PreSwitchConnectionIds = preSwitchConnIds;
                    }
                    s.SharedRuntimeWarnings = expansion.SharedRuntimeWarnings;
                    s.BlockedStaticApps = blockedStaticApps;
                    s.LastHealthReport = auditReport;
                    s.VaultCorrupted = _store.LastVaultCorrupted;
                    s.VaultError = _store.LastVaultError;

                    if (!confirmed)
                    {
                        s.StatusMessage = "规则未确认：内核回读发现不一致（" + auditReport.Summary + "）";
                        s.StatusTone = "danger";
                    }
                    else if (blockedStaticApps.Count > 0)
                    {
                        s.StatusMessage = "固定出口不可用：已阻止 " + string.Join("、", blockedStaticApps) + " 的新连接（未降级为直连或普通代理）";
                        s.StatusTone = "danger";
                    }
                    else if (expansion.SharedRuntimeWarnings.Any(w => w != null && w.RequiresBannerAlert))
                    {
                        int conflictCnt = expansion.SharedRuntimeWarnings.Count(w => w != null && w.RequiresBannerAlert);
                        s.StatusMessage = "规则已应用 · 有 " + conflictCnt + " 处多应用共用运行时无法独立控制";
                        s.StatusTone = "warn";
                    }
                    else
                    {
                        int activeCnt = (savedRules ?? new List<AppRouteRule>()).Count(r => r != null && r.Channel != RouteChannel.Direct);
                        if (activeCnt == 0)
                        {
                            s.StatusMessage = mode == SplitMode.Compat
                                ? "规则已应用 · 未设置的应用跟随订阅"
                                : "规则已应用 · 未设置的应用默认直连";
                        }
                        else
                        {
                            string restHint = mode == SplitMode.Compat ? "（其余跟随订阅）" : "（其余默认直连）";
                            s.StatusMessage = "规则已应用 · 已管理 " + activeCnt + " 个应用" + restHint;
                        }
                        s.StatusTone = "ok";
                    }
                });

                return new KernelOpResult
                {
                    Ok = confirmed,
                    FailedStep = confirmed ? "" : "内核回读完整核验",
                    Message = confirmed
                        ? (putTimedOut ? "提交响应超时但回读确认已完整生效" : ("内核已完整确认生效（" + expandedRules.Count + " 条规则）"))
                        : ("回读核验发现失步：" + auditReport.Summary)
                };
            }, ct).ConfigureAwait(false);
        }

        /// <summary>后台秒级检测重载与进程树增量（严格尊重暂停态：暂停期间零内核写入）。</summary>
        public async Task<bool> CheckAndRecoverOrExpandAsync(CancellationToken ct = default)
        {
            var snap = _state.GetSnapshot();
            if (!snap.Kernel.Connected || snap.Settings.RepairSuspended || !_store.HasActiveRoutingIntent) return false;
            if (!string.IsNullOrEmpty(snap.Kernel.Mode) && !snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase)) return false;

            // 1. 先用哨兵做快速重载侦测，再用统一核验判断是否真正健康
            bool sentinelAlive = VerifySentinelPresentInKernel(ct);
            if (!sentinelAlive)
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                _state.Update(s =>
                {
                    s.Kernel.RulesApplied = false;
                    s.Kernel.SyncState = RoutingSyncState.AwaitingRecovery;
                    s.StatusMessage = "检测到 Clash 重载或重启，正在自动恢复纯内存分流…";
                    s.StatusTone = "warn";
                });
                var rec = await PushRulesToKernelAsync(
                    snap.SavedRules, snap.Settings.Mode,
                    caller: "AutoRecover", reason: "检测到 Clash 重载/重启自动恢复",
                    requireRuleMode: true, expectedRevision: 0, isAutomatic: true, ct: ct).ConfigureAwait(false);
                sw.Stop();
                if (rec.Ok)
                {
                    int ms = (int)Math.Max(1, sw.ElapsedMilliseconds);
                    _state.Update(s => s.Kernel.LastRecoveryWindowMs = ms);
                    _audit?.Record("RECOVER", "检测到 Clash 重载/重启，已自动恢复内存分流与固定 IP（耗时 " + ms + "ms）");
                    _incidents?.RecordEvent("RECOVER", "Clash 重载订阅或重启内核，已恢复并完整核验内存分流（耗时 " + ms + "ms）", "", "未主动断开既有长连接");
                    return true;
                }
                _incidents?.RecordEvent("ERROR", "Clash 重载后恢复内存分流失败：" + rec.Message);
                return false;
            }

            // 2. 进程树增量变化检测（与 PushRulesToKernelAsync 使用完全相同的最新设置与路径刷新口径，根绝内存/磁盘漂移导致的每 2 秒无限重推风暴！）
            var liveProcs = _procScanner.CaptureProcessTree();
            var latestSettings = _store.LoadSettings();
            if (_store.LastSettingsLoadState == SettingsLoadState.ReadError)
                latestSettings = snap.Settings.Clone();
            UpdateKnownAppPathsInMemory(latestSettings, snap.SavedRules, liveProcs);
            var expansion = ProcessTreeRouter.ExpandRulesWithProcessTree(
                snap.SavedRules, liveProcs, latestSettings.KnownAppPaths, latestSettings.LearnedRuntimePaths);
            string nextSig = ComputeExpandedSignature(expansion.ExpandedRules);

            string prevSig;
            lock (_cacheGate) { prevSig = _lastExpandedSignature; }
            if (string.Equals(nextSig, prevSig, StringComparison.Ordinal))
            {
                if (expansion.SharedRuntimeWarnings.Count != (snap.SharedRuntimeWarnings?.Count ?? 0))
                    _state.Update(s => s.SharedRuntimeWarnings = expansion.SharedRuntimeWarnings);
                return false;
            }

            var res = await PushRulesToKernelAsync(
                snap.SavedRules, snap.Settings.Mode,
                caller: "TreeExpand", reason: "检测到新启动的软件专属后台组件",
                requireRuleMode: true, expectedRevision: 0, isAutomatic: true, ct: ct).ConfigureAwait(false);
            if (res.Ok)
            {
                _audit?.Record("TREE", "检测到新启动的软件专属后台组件，已自动补齐分流规则（未打断任何既有长连接）");
                _incidents?.RecordEvent("TREE", "进程树检测到专属跨包后台组件，已自动补齐规则", "", "未主动断开既有长连接");
            }
            return res.Ok;
        }

        public bool VerifySentinelPresentInKernel(CancellationToken ct = default)
        {
            var rJson = _mihomo.GetJson("/rules", 2500, ct);
            if (!rJson.Ok || rJson.Data == null) return false;
            var arr = JsonCodec.Arr(rJson.Data, "rules");
            if (arr == null) return false;
            int scanLimit = Math.Min(20, arr.Length);
            for (int i = 0; i < scanLimit; i++)
            {
                var o = JsonCodec.AsObject(arr[i]);
                if (o == null) continue;
                string payload = JsonCodec.Str(o, "payload", "");
                if (string.Equals(payload, MihomoConfigPatcher.MemorySentinelDomain, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        bool HasAnyManagedProxyInKernel(CancellationToken ct = default)
        {
            var pJson = _mihomo.GetJson("/proxies", 2500, ct);
            if (!pJson.Ok || pJson.Data == null) return false;
            var proxies = JsonCodec.Obj(pJson.Data, "proxies");
            if (proxies == null) return false;
            foreach (var kv in proxies)
                if (MihomoConfigPatcher.IsManagedName(kv.Key)) return true;
            return false;
        }

        /// <summary>R03：严格区分“成功回读且确证无托管残留”与“控制接口读失败”，绝不把读取失败当成已撤销。</summary>
        bool TryVerifyKernelCleanOfManagedState(CancellationToken ct, out bool isClean, out string readError)
        {
            isClean = false;
            readError = "";

            var rJson = _mihomo.GetJson("/rules", 2500, ct);
            if (!rJson.Ok || rJson.Data == null)
            {
                readError = "回读 /rules 失败：" + (string.IsNullOrWhiteSpace(rJson.Error) ? ("HTTP " + rJson.StatusCode) : rJson.Error);
                return false;
            }
            var arr = JsonCodec.Arr(rJson.Data, "rules");
            if (arr != null)
            {
                int scanLimit = Math.Min(30, arr.Length);
                for (int i = 0; i < scanLimit; i++)
                {
                    var o = JsonCodec.AsObject(arr[i]);
                    if (o == null) continue;
                    string payload = JsonCodec.Str(o, "payload", "");
                    if (string.Equals(payload, MihomoConfigPatcher.MemorySentinelDomain, StringComparison.OrdinalIgnoreCase))
                    {
                        isClean = false;
                        return true;
                    }
                }
            }

            var pJson = _mihomo.GetJson("/proxies", 2500, ct);
            if (!pJson.Ok || pJson.Data == null)
            {
                readError = "回读 /proxies 失败：" + (string.IsNullOrWhiteSpace(pJson.Error) ? ("HTTP " + pJson.StatusCode) : pJson.Error);
                return false;
            }
            var proxies = JsonCodec.Obj(pJson.Data, "proxies");
            if (proxies != null)
            {
                foreach (var kv in proxies)
                {
                    if (MihomoConfigPatcher.IsManagedName(kv.Key))
                    {
                        isClean = false;
                        return true;
                    }
                }
            }

            isClean = true;
            return true;
        }

        /// <summary>暂停分流或明确退出：干净还原 Clash 为当前订阅状态，完整保留本地名单与通道；R03 严格区分暂停意图已存与内核已交还，控制失联绝不假报成功。</summary>
        public async Task<KernelOpResult> RestoreCleanKernelAsync(bool markSuspended, CancellationToken ct = default)
        {
            var prevSnap = _state.GetSnapshot();
            if (markSuspended)
            {
                var st = _store.LoadSettings();
                st.RepairSuspended = true;
                st.PendingRestoreOnReconnect = true;
                string err;
                if (!_store.SaveSettings(st, out err))
                {
                    _incidents?.RecordEvent("ERROR", "保存暂停状态失败：" + err);
                    return new KernelOpResult { Ok = false, FailedStep = "保存暂停状态到磁盘", Message = "保存暂停状态失败：" + err };
                }
                _state.Update(s =>
                {
                    s.Settings.RepairSuspended = true;
                    s.Settings.PendingRestoreOnReconnect = true;
                });
            }

            long rev = CurrentRevision;
            var res = await _gateway.RunSerializedAsync(markSuspended ? "PauseRestore" : "ExitRestore", token =>
            {
                var env = _mihomo.RefreshEnvironment(false);
                bool hasKnownLiveProc =
                    (!string.IsNullOrWhiteSpace(env.ClientExe) && _procScanner.IsProcessRunning(env.ClientExe)) ||
                    _procScanner.IsProcessRunning("verge-mihomo.exe") ||
                    _procScanner.IsProcessRunning("verge-mihomo-alpha.exe") ||
                    _procScanner.IsProcessRunning("mihomo.exe") ||
                    _procScanner.IsProcessRunning("clash-verge.exe");
                bool hadManagedState = prevSnap.Kernel.RulesApplied ||
                    prevSnap.Kernel.SyncState == RoutingSyncState.KernelConfirmed ||
                    prevSnap.Kernel.SyncState == RoutingSyncState.ObservedConnected ||
                    prevSnap.Settings.PendingRestoreOnReconnect;

                if (string.IsNullOrWhiteSpace(env.ConfigPath) || !File.Exists(env.ConfigPath))
                {
                    if (hadManagedState || hasKnownLiveProc)
                    {
                        return new KernelOpResult
                        {
                            Ok = false,
                            FailedStep = "定位原始订阅配置失败",
                            Message = "暂停意图已保存，但未能定位原始订阅文件以撤销运行中的托管规则，请恢复后重试或重载订阅"
                        };
                    }
                    ClearPendingRestoreFlag();
                    return new KernelOpResult { Ok = true, Message = "代理软件未运行且无在管规则，无需还原内核" };
                }

                var cfgJson = _mihomo.GetJson("/configs", 2500, token);
                if (!cfgJson.Ok)
                {
                    // R03：控制接口不可达（超时/认证失败/失联）时，数据面可能仍在沿用旧托管规则！除非确证无在管规则且代理进程已退出，否则严禁宣称“已交还订阅/无需还原”！
                    bool authFailed = cfgJson.StatusCode == 401 || cfgJson.StatusCode == 403;
                    if (authFailed || hasKnownLiveProc || hadManagedState)
                    {
                        if (!markSuspended)
                        {
                            // 明确退出也持久化待补做标记，保留可恢复记录
                            try
                            {
                                var stExit = _store.LoadSettings();
                                stExit.PendingRestoreOnReconnect = true;
                                string saveErr;
                                if (!_store.SaveSettings(stExit, out saveErr))
                                    _audit?.Record("RESTORE", "持久化待补做撤销标记失败：" + saveErr);
                            }
                            catch (Exception ex)
                            {
                                _audit?.RecordError(ex, "持久化待补做撤销标记异常");
                            }
                        }
                        string reason = authFailed
                            ? ("控制接口认证失败 (HTTP " + cfgJson.StatusCode + ")")
                            : (string.IsNullOrWhiteSpace(cfgJson.Error) ? "控制接口无响应/超时" : cfgJson.Error);
                        return new KernelOpResult
                        {
                            Ok = false,
                            FailedStep = markSuspended ? "控制接口失联（暂停已保存，规则尚未撤销）" : "控制接口失联（退出还原未完成）",
                            Message = (markSuspended ? "暂停意图已保存，但" : "退出时") + "Clash 控制接口不可达（" + reason + "），无法确认旧托管规则已交还订阅；控制恢复后将自动补做撤销"
                        };
                    }
                    ClearPendingRestoreFlag();
                    return new KernelOpResult { Ok = true, Message = "确证代理内核已退出且无待撤规则，无需还原" };
                }

                // 若明确退出且通过成功回读确证内核本来就无托管哨兵与固定 IP 节点，则无需无谓重推配置
                bool alreadyClean;
                string preReadErr;
                if (!markSuspended && TryVerifyKernelCleanOfManagedState(token, out alreadyClean, out preReadErr) && alreadyClean)
                {
                    ClearPendingRestoreFlag();
                    lock (_cacheGate) { _lastExpandedRules.Clear(); _lastExpandedSignature = ""; }
                    return new KernelOpResult { Ok = true, Message = "内核已核实无托管规则，已干净退出" };
                }

                string liveMode = JsonCodec.Str(cfgJson.Data, "mode", "rule");
                var savedSelections = CaptureNonManagedGroupSelections(token);
                string baseYaml;
                try { baseYaml = ReadFileSharedUtf8(env.ConfigPath); }
                catch (Exception ex)
                {
                    return new KernelOpResult { Ok = false, FailedStep = "读取 Clash 原始配置文件", Message = "读取原始订阅配置失败：" + ex.Message };
                }

                bool unclosed;
                string cleanPayload = MihomoConfigPatcher.BuildCleanRestorePayload(baseYaml, liveMode, out unclosed, stripUnmarkedLegacy: false);
                if (unclosed)
                    return new KernelOpResult { Ok = false, FailedStep = "基线标记校验", Message = "配置文件含未闭合标记，未敢覆写以保护用户原配置" };

                var put = _gateway.PutConfigInsideQueue(
                    markSuspended ? "UserPause" : "UserExit",
                    markSuspended ? "用户暂停分流并交还当前订阅" : "用户退出程序还原 Clash 原态",
                    rev, cleanPayload, isAutomatic: false, allowWhilePaused: true, timeoutMs: 5000, ct: token);
                if (!put.Ok)
                    return new KernelOpResult { Ok = false, FailedStep = "推送原始配置到 Clash 内核", Message = "还原 Clash 原始配置失败：" + put.Error };

                RestoreNonManagedGroupSelectionsSafe(savedSelections, token);

                // R03：还原结束严格区分“成功回读且无托管残留”与“回读接口失败”
                bool cleanAfter;
                string postReadErr;
                if (!TryVerifyKernelCleanOfManagedState(token, out cleanAfter, out postReadErr))
                    return new KernelOpResult { Ok = false, FailedStep = "回读核验内核撤销状态失败", Message = "已推送原始配置，但回读确认失败（" + postReadErr + "），无法确认托管规则已撤" };
                if (!cleanAfter)
                    return new KernelOpResult { Ok = false, FailedStep = "核验内核托管规则卸载", Message = "内核仍残留托管哨兵或固定 IP 节点，请重试还原" };

                ClearPendingRestoreFlag();
                lock (_cacheGate) { _lastExpandedRules.Clear(); _lastExpandedSignature = ""; }
                return new KernelOpResult { Ok = true, Message = markSuspended ? "已暂停分流并核实交还 Clash 订阅管理（你的软件名单已完整保留）" : "已干净还原并核实 Clash 原始状态" };
            }, ct).ConfigureAwait(false);

            if (res.Ok && markSuspended)
            {
                _state.Update(s =>
                {
                    s.Settings.RepairSuspended = true;
                    s.Settings.PendingRestoreOnReconnect = false;
                    s.Kernel.RulesApplied = false;
                    s.Kernel.SyncState = RoutingSyncState.Suspended;
                    s.Kernel.PolicyEffectiveAtUtc = null;
                    s.PreSwitchConnectionIds.Clear();
                    s.BlockedStaticApps.Clear();
                    s.RecentlyUncheckedExe = "";
                    s.RecentlyUncheckedName = "";
                    s.StatusMessage = "已暂停，由 Clash 管理（已核实交还，应用名单已保留，暂停期间修改仅存草稿）";
                    s.StatusTone = "info";
                });
                _audit?.Record("RESTORE", "用户暂停分流：已还原并核实交还代理客户端原样，完整保留本地应用名单");
                _incidents?.RecordEvent("RESTORE", "用户暂停分流：意图已保存、撤销已提交、回读已核实交还代理客户端", "", "未主动断开既有长连接");
            }
            else if (!res.Ok)
            {
                _state.Update(s =>
                {
                    s.Kernel.SyncState = RoutingSyncState.Error;
                    s.StatusMessage = (markSuspended ? "暂停意图已保存，但恢复未确认（原托管规则可能仍在生效）" : "退出恢复未确认（原托管规则可能仍在生效）") + "：" + res.Message;
                    s.StatusTone = "danger";
                });
                _incidents?.RecordEvent("ERROR", "恢复代理客户端原始规则未确认（阶段：" + res.FailedStep + "）：" + res.Message);
            }
            return res;
        }

        void ClearPendingRestoreFlag()
        {
            try
            {
                var st = _store.LoadSettings();
                if (_store.LastSettingsLoadState != SettingsLoadState.ReadError && st.PendingRestoreOnReconnect)
                {
                    st.PendingRestoreOnReconnect = false;
                    string saveErr;
                    if (!_store.SaveSettings(st, out saveErr))
                        _audit?.Record("RESTORE", "清除待补做撤销标记失败：" + saveErr);
                }
            }
            catch (Exception ex)
            {
                _audit?.RecordError(ex, "清除待补做撤销标记异常");
            }
        }

        /// <summary>用户显式点击「恢复分流」：唯一允许从暂停态解除暂停并按最新名单重新接管的入口。</summary>
        public async Task<KernelOpResult> ResumeSavedRoutingAsync(CancellationToken ct = default)
        {
            var saved = _store.LoadRules();
            var st = _store.LoadSettings();
            return await SaveAndApplyAsync(saved, st.Mode, closeChangedAppConnections: false, ct: ct, allowResumeFromPaused: true).ConfigureAwait(false);
        }

        /// <summary>清空全部勾选（破坏性操作，UI 确认后调用）：白名单态下保持接管并全直连；暂停态清空后仍保持暂停且 0 内核写！</summary>
        public async Task<KernelOpResult> ClearSavedListAsync(CancellationToken ct = default)
        {
            var st = _store.LoadSettings();
            return await SaveAndApplyAsync(new List<AppRouteRule>(), st.Mode, closeChangedAppConnections: false, ct: ct, allowResumeFromPaused: false).ConfigureAwait(false);
        }

        /// <summary>全系统唯一统一的内核真实健康核验入口（供保存写后、后台定时刷新、一键体检共用，彻底消灭假绿）。</summary>
        public AppHealthReport AuditCurrentKernel(CancellationToken ct = default, bool requireSentinel = true, bool requireUdpGuard = true)
        {
            var snap = _state.GetSnapshot();
            List<AppRouteRule> expanded;
            lock (_cacheGate) { expanded = new List<AppRouteRule>(_lastExpandedRules); }
            if (expanded.Count == 0 && snap.SavedRules.Count > 0)
            {
                var procs = _procScanner.CaptureProcessTree();
                expanded = ProcessTreeRouter.ExpandRulesWithProcessTree(
                    snap.SavedRules, procs, snap.Settings.KnownAppPaths, snap.Settings.LearnedRuntimePaths).ExpandedRules;
            }
            return AuditKernelWithExpanded(snap.SavedRules, expanded, snap.Settings.Mode, snap.StaticVault, snap.Kernel.PrimaryPolicyGroup, requireSentinel, requireUdpGuard, ct);
        }

        public AppHealthReport AuditKernelWithExpanded(
            IList<AppRouteRule> savedRules,
            IList<AppRouteRule> expandedRules,
            SplitMode mode,
            StaticChannelVault vault,
            string primaryGroup,
            bool requireSentinel,
            bool requireUdpGuard,
            CancellationToken ct)
        {
            var liveProxyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var pxJson = _mihomo.GetJson("/proxies", 3000, ct);
            if (pxJson.Ok && pxJson.Data != null)
            {
                var proxies = JsonCodec.Obj(pxJson.Data, "proxies");
                if (proxies != null)
                    foreach (var k in proxies.Keys) liveProxyNames.Add(k);
            }

            var liveRules = new List<KernelHealthAuditor.LiveRuleRecord>();
            var rJson = _mihomo.GetJson("/rules", 3000, ct);
            if (rJson.Ok && rJson.Data != null)
            {
                var arr = JsonCodec.Arr(rJson.Data, "rules");
                if (arr != null)
                {
                    foreach (var it in arr)
                    {
                        var o = JsonCodec.AsObject(it);
                        if (o == null) continue;
                        liveRules.Add(new KernelHealthAuditor.LiveRuleRecord
                        {
                            Type = JsonCodec.Str(o, "type", ""),
                            Payload = JsonCodec.Str(o, "payload", ""),
                            Proxy = JsonCodec.Str(o, "proxy", "")
                        });
                    }
                }
            }

            string activeClientExe = _state.GetSnapshot().Kernel.ClientExe;
            var extraCarriers = string.IsNullOrWhiteSpace(activeClientExe) ? null : new[] { activeClientExe };
            return KernelHealthAuditor.Audit(
                savedRules,
                expandedRules,
                mode,
                vault,
                primaryGroup,
                liveProxyNames,
                liveRules,
                requireSentinel: requireSentinel,
                requireUdpGuard: requireUdpGuard,
                extraProtectedCarrierExes: extraCarriers);
        }

        string ResolveLivePrimaryGroup(string cleanYaml, string preferredGroup, CancellationToken ct)
        {
            var pxRes = _mihomo.GetJson("/proxies", 2500, ct);
            if (pxRes.Ok && pxRes.Data != null)
            {
                var proxies = JsonCodec.Obj(pxRes.Data, "proxies");
                if (proxies != null && !string.IsNullOrWhiteSpace(preferredGroup) && proxies.ContainsKey(preferredGroup))
                    return preferredGroup;
            }
            return MihomoConfigPatcher.ExtractPrimaryPolicyGroup(cleanYaml);
        }

        Dictionary<string, string> CaptureNonManagedGroupSelections(CancellationToken ct)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var pxRes = _mihomo.GetJson("/proxies", 2500, ct);
            if (!pxRes.Ok || pxRes.Data == null) return map;
            var proxies = JsonCodec.Obj(pxRes.Data, "proxies");
            if (proxies == null) return map;

            foreach (var kv in proxies)
            {
                if (MihomoConfigPatcher.IsManagedName(kv.Key)) continue;
                var obj = JsonCodec.AsObject(kv.Value);
                if (obj == null) continue;
                string type = JsonCodec.Str(obj, "type", "");
                if (type.Equals("Selector", StringComparison.OrdinalIgnoreCase))
                {
                    string now = JsonCodec.Str(obj, "now", "");
                    if (!string.IsNullOrEmpty(now)) map[kv.Key] = now;
                }
            }
            return map;
        }

        /// <summary>T59 第 3 节：仅对因 PUT 被重置且目标节点仍存在的非托管 Selector 组经由网关还原，未变化的不重复写。</summary>
        void RestoreNonManagedGroupSelectionsSafe(Dictionary<string, string> savedSelections, CancellationToken ct)
        {
            if (savedSelections == null || savedSelections.Count == 0) return;
            var after = _mihomo.GetJson("/proxies", 2500, ct);
            var afterProxies = after.Ok && after.Data != null ? JsonCodec.Obj(after.Data, "proxies") : null;
            if (afterProxies == null) return;

            long rev = CurrentRevision;
            foreach (var kv in savedSelections)
            {
                if (string.IsNullOrEmpty(kv.Key) || string.IsNullOrEmpty(kv.Value)) continue;
                var gObj = JsonCodec.Obj(afterProxies, kv.Key);
                if (gObj == null) continue;
                string currentNow = JsonCodec.Str(gObj, "now", "");
                if (string.Equals(currentNow, kv.Value, StringComparison.OrdinalIgnoreCase)) continue;
                var allArr = JsonCodec.Arr(gObj, "all");
                if (allArr != null && !allArr.Any(x => x != null && string.Equals(x.ToString(), kv.Value, StringComparison.OrdinalIgnoreCase)))
                    continue;

                _gateway.SwitchGroupInsideQueue("PreserveUserSelection", "恢复推送前用户选中的策略组节点", rev, kv.Key, kv.Value, isAutomatic: false, allowWhilePaused: true, timeoutMs: 2500, ct: ct);
            }
        }

        List<LiveConnectionItem> FetchLiveConnections(CancellationToken ct)
        {
            var list = new List<LiveConnectionItem>();
            var r = _mihomo.GetJson("/connections", 2500, ct);
            if (!r.Ok || r.Data == null) return list;
            var arr = JsonCodec.Arr(r.Data, "connections");
            if (arr == null) return list;
            foreach (var it in arr)
            {
                var o = JsonCodec.AsObject(it);
                if (o == null) continue;
                var meta = JsonCodec.Obj(o, "metadata");
                var chainsArr = JsonCodec.Arr(o, "chains");
                var chains = new List<string>();
                if (chainsArr != null)
                    foreach (var c in chainsArr) if (c != null) chains.Add(c.ToString());
                string startRaw = JsonCodec.Str(o, "start", "");
                DateTime parsedStartUtc;
                DateTime? startUtc = ConnectionClassifier.TryParseConnectionStartUtc(startRaw, out parsedStartUtc)
                    ? (DateTime?)parsedStartUtc
                    : null;
                list.Add(new LiveConnectionItem
                {
                    Id = JsonCodec.Str(o, "id", ""),
                    Process = JsonCodec.Str(meta, "process", ""),
                    ProcessPath = JsonCodec.Str(meta, "processPath", ""),
                    Host = JsonCodec.Str(meta, "host", ""),
                    Network = JsonCodec.Str(meta, "network", "tcp"),
                    Rule = JsonCodec.Str(o, "rule", ""),
                    RulePayload = JsonCodec.Str(o, "rulePayload", ""),
                    Chains = chains,
                    StartTimeUtc = startUtc
                });
            }
            return list;
        }

        static bool UpdateKnownAppPathsInMemory(AppSettingsData settings, IList<AppRouteRule> savedRules, List<ProcessSnapshot> procs)
        {
            if (settings == null) return false;
            bool changed = false;

            var ruleExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in savedRules ?? new List<AppRouteRule>())
            {
                if (r != null && !r.IsPathRule && !string.IsNullOrWhiteSpace(r.Exe))
                    ruleExes.Add(ProcessTreeRouter.NormalizeExe(r.Exe));
            }
            var customExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var c in settings.CustomApps ?? new List<string>())
            {
                string n = ProcessTreeRouter.NormalizeExe(c);
                if (!string.IsNullOrEmpty(n)) customExes.Add(n);
            }

            // 清理历史上混入的临时目录/构建测试/无意义守护项（保留所有已配置规则与自定义软件路径，防 settings.json 无限膨胀）
            var staleKeys = new List<string>();
            foreach (var kv in settings.KnownAppPaths)
            {
                if (ruleExes.Contains(kv.Key) || customExes.Contains(kv.Key)) continue;
                if (string.IsNullOrWhiteSpace(kv.Value) ||
                    AppCatalog.IsSystemOrNoiseExe(kv.Key, kv.Value) ||
                    ProcessTreeRouter.IsEphemeralOrDevBuildPath(kv.Value))
                {
                    staleKeys.Add(kv.Key);
                }
            }
            foreach (var k in staleKeys)
            {
                settings.KnownAppPaths.Remove(k);
                changed = true;
            }

            // 仅记录对规则或桌面软件有价值的路径（已配规则/自定义软件/带可见桌面窗口软件），不再把全机无窗口后台守护和临时 exe 灌进 settings.json
            foreach (var p in procs ?? new List<ProcessSnapshot>())
            {
                if (p == null || string.IsNullOrWhiteSpace(p.FullPath)) continue;
                if (ProcessAttributionEngine.IsOsBoundaryProcess(p)) continue;
                string exe = ProcessTreeRouter.NormalizeExe(p.Exe);
                if (string.IsNullOrEmpty(exe) || AppCatalog.IsSystemOrNoiseExe(exe, p.FullPath)) continue;
                bool isTrackedRuleOrCustom = ruleExes.Contains(exe) || customExes.Contains(exe);
                if (!isTrackedRuleOrCustom && !p.HasVisibleWindow) continue;
                if (!isTrackedRuleOrCustom && ProcessTreeRouter.IsEphemeralOrDevBuildPath(p.FullPath)) continue;

                string cur;
                if (!settings.KnownAppPaths.TryGetValue(exe, out cur) || !string.Equals(cur, p.FullPath, StringComparison.OrdinalIgnoreCase))
                {
                    settings.KnownAppPaths[exe] = p.FullPath;
                    changed = true;
                }
            }
            return changed;
        }

        void PersistDiscoveredPathsIfChanged(AppSettingsData settings, bool alreadyChanged, Dictionary<string, List<string>> newlyLearned)
        {
            bool changed = alreadyChanged;

            // 自动清理历史被污染写入的临时/编译/测试僵尸路径（例如 IDE 终端曾运行过的 *.Tests.exe / Temp exe）
            foreach (var kv in settings.LearnedRuntimePaths.ToList())
            {
                if (kv.Value == null) continue;
                int before = kv.Value.Count;
                kv.Value.RemoveAll(rp => string.IsNullOrWhiteSpace(rp) || ProcessTreeRouter.IsEphemeralOrDevBuildPath(rp));
                if (kv.Value.Count != before) changed = true;
                if (kv.Value.Count == 0)
                {
                    settings.LearnedRuntimePaths.Remove(kv.Key);
                    changed = true;
                }
            }

            foreach (var kv in newlyLearned)
            {
                List<string> existing;
                if (!settings.LearnedRuntimePaths.TryGetValue(kv.Key, out existing) || existing == null)
                {
                    existing = new List<string>();
                    settings.LearnedRuntimePaths[kv.Key] = existing;
                }
                foreach (var rp in kv.Value)
                {
                    if (string.IsNullOrWhiteSpace(rp) || ProcessTreeRouter.IsEphemeralOrDevBuildPath(rp)) continue;
                    if (!existing.Any(x => string.Equals(x, rp, StringComparison.OrdinalIgnoreCase)))
                    {
                        existing.Add(rp);
                        changed = true;
                    }
                }
            }

            if (changed)
            {
                if (_store.SaveSettings(settings, out _))
                {
                    // 关键一致性同步：将落盘后的 KnownAppPaths 与 LearnedRuntimePaths 同步回内存 State，
                    // 彻底根除 CheckAndRecoverOrExpandAsync 与 PushRulesToKernelAsync 之间的内存/磁盘分裂重推风暴！
                    var knownCopy = new Dictionary<string, string>(settings.KnownAppPaths, StringComparer.OrdinalIgnoreCase);
                    var learnedCopy = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                    foreach (var kv in settings.LearnedRuntimePaths)
                        learnedCopy[kv.Key] = kv.Value != null ? new List<string>(kv.Value) : new List<string>();
                    _state.Update(s =>
                    {
                        if (s.Settings == null) return;
                        s.Settings.KnownAppPaths = knownCopy;
                        s.Settings.LearnedRuntimePaths = learnedCopy;
                    });
                }
            }
        }

        /// <summary>
        /// 每次写入/草稿保存/回滚 SavedRules 后，立刻同步更新 State.Apps 中每行的 Channel 与 StaticChannelId，
        /// 彻底杜绝 1.5s 网速轮询或立即广播的 StateChanged 把刚切好的三态按钮弹回旧值！
        /// </summary>
        static void SyncStateAppsWithRules(AppStateSnapshot s, IList<AppRouteRule> rules)
        {
            if (s?.Apps == null || s.Apps.Count == 0) return;
            var byExe = new Dictionary<string, AppRouteRule>(StringComparer.OrdinalIgnoreCase);
            var byPath = new Dictionary<string, AppRouteRule>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in rules ?? new List<AppRouteRule>())
            {
                if (r == null) continue;
                if (r.IsPathRule) byPath[r.PathRegex.Trim()] = r;
                else if (!string.IsNullOrWhiteSpace(r.Exe)) byExe[ProcessTreeRouter.NormalizeExe(r.Exe)] = r;
            }
            foreach (var app in s.Apps)
            {
                if (app == null) continue;
                AppRouteRule matched = null;
                if (!string.IsNullOrWhiteSpace(app.RulePathRegex))
                    byPath.TryGetValue(app.RulePathRegex.Trim(), out matched);
                if (matched == null && !string.IsNullOrWhiteSpace(app.Exe))
                    byExe.TryGetValue(ProcessTreeRouter.NormalizeExe(app.Exe), out matched);

                if (matched != null)
                {
                    app.Channel = matched.Channel;
                    app.StaticChannelId = string.IsNullOrWhiteSpace(matched.StaticChannelId)
                        ? StaticChannelProfile.DefaultChannelId
                        : matched.StaticChannelId;
                }
                else
                {
                    app.Channel = RouteChannel.Direct;
                }
            }
        }

        void SyncManagedStaticHopGroupsSafe(string cleanBaseYaml, StaticChannelVault vault, string activePrimaryLeaf, long rev, bool isAutomatic, CancellationToken ct)
        {
            var activeChannels = vault?.GetActiveChannels();
            if (activeChannels == null || activeChannels.Count == 0) return;
            var realPhys = MihomoConfigPatcher.ExtractUsablePhysicalProxyNames(cleanBaseYaml);
            var realSet = new HashSet<string>(realPhys, StringComparer.OrdinalIgnoreCase);
            string fallbackPrimary = MihomoConfigPatcher.ExtractPrimaryPolicyGroup(cleanBaseYaml);

            foreach (var ch in activeChannels)
            {
                if (ch == null || ch.HopMode != StaticHopMode.Auto) continue;
                string preferred = null;
                if (!string.IsNullOrWhiteSpace(ch.AutoBestHopNode) && realSet.Contains(ch.AutoBestHopNode))
                    preferred = ch.AutoBestHopNode;
                else if (!string.IsNullOrWhiteSpace(activePrimaryLeaf) && realSet.Contains(activePrimaryLeaf))
                    preferred = activePrimaryLeaf;
                else if (realPhys.Count > 0)
                    preferred = realPhys[0];
                else
                    preferred = fallbackPrimary; // 纯 proxy-providers 无内联物理节点订阅：安全兜底跟随主策略组！

                if (!string.IsNullOrWhiteSpace(preferred))
                {
                    _gateway.SwitchGroupInsideQueue(
                        "StaticHopSync",
                        "消除固定 IP 跳板缓存粘滞，对齐有效中转节点",
                        rev,
                        ch.ClashHopGroupName,
                        preferred,
                        isAutomatic: isAutomatic,
                        allowWhilePaused: false,
                        timeoutMs: 2500,
                        ct: ct);
                }
            }
        }

        static List<string> ComputeNewlyUncheckedExes(List<AppRouteRule> prev, List<AppRouteRule> next)
        {
            var nextActive = new HashSet<string>(
                (next ?? new List<AppRouteRule>())
                    .Where(r => r != null && !r.IsPathRule && r.Channel != RouteChannel.Direct)
                    .Select(r => ProcessTreeRouter.NormalizeExe(r.Exe)),
                StringComparer.OrdinalIgnoreCase);

            var uncheckedList = new List<string>();
            foreach (var r in prev ?? new List<AppRouteRule>())
            {
                if (r == null || r.IsPathRule || r.Channel == RouteChannel.Direct) continue;
                string norm = ProcessTreeRouter.NormalizeExe(r.Exe);
                if (!string.IsNullOrEmpty(norm) && !nextActive.Contains(norm) && !uncheckedList.Contains(norm, StringComparer.OrdinalIgnoreCase))
                    uncheckedList.Add(norm);
            }
            return uncheckedList;
        }

        static string ComputeExpandedSignature(List<AppRouteRule> rules) =>
            string.Join("|", (rules ?? new List<AppRouteRule>()).Select(r =>
                (r.IsPathRule ? "P:" + r.PathRegex : "N:" + r.Exe) + "=" + r.Channel + ":" + r.StaticChannelId));

        static string ReadFileSharedUtf8(string path)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sr = new StreamReader(fs, Encoding.UTF8))
                return sr.ReadToEnd();
        }
    }
}
