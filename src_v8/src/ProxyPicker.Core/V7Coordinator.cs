using System.Collections.Concurrent;
using System.Diagnostics;
using Microsoft.Win32;
using ProxyPicker.Core.Apps;
using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Engine;
using ProxyPicker.Core.Intelligence;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Network;
using ProxyPicker.Core.Profiles;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Service;
using ProxyPicker.Core.Storage;

namespace ProxyPicker.Core;

/// <summary>
/// ProxyPicker 7.0 统一连接与业务总控协调器：
/// - 单一事实来源，统一驱动首页大圆盘、我的软件、线路、活动、托盘、悬浮小窗与只读诊断；
/// - 一键连接自动完成预检、多来源并行编译、内核托管、接管建立与真实回读，拒绝任何假成功；
/// - 每次操作携带单调 Generation 与 OperationId，支持中途取消并逆序撤销，过期异步回调绝不翻绿；
/// - 线路独立选择组切换走 REST PUT，确保修改/切换下载线路绝不打断工作软件长连接；
/// - 内置可信故障与持续慢速换线执行、一键撤销、命名工作区与 6.1 无损迁移。
/// </summary>
public sealed partial class V7Coordinator : IDisposable
{
    private readonly ConfigStore _baseStore;
    private readonly V7StateStore _v7Store;
    private readonly ManagedMihomoService _kernel;
    private readonly MihomoClient _mihomo;
    private readonly WindowsSystemProxyService _sysProxy;
    private readonly SoftwareIdentityService _softwareService;
    private readonly IpQualityService _ipQuality;
    private readonly ServiceBridgeClient _serviceClient;
    private readonly LiveAutoSwitchMonitor _autoMonitor;
    private readonly Func<int, CancellationToken, Task<IpProbeResult>> _probeExecutor;
    private readonly Action<bool> _startupWriter;
    private readonly bool _dryRunNoHostMutation;

    private DateTime _manualDisconnectCooldownUntilUtc = DateTime.MinValue;
    private bool _connectedByAppFollowWatch;
    private string _appFollowWatchSummary = "";

    private readonly SemaphoreSlim _opLock = new(1, 1);
    private readonly ConcurrentDictionary<string, long> _probeSeqByRoute = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, List<DateTime>> _autoSwitchHistory = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, Dictionary<string, DateTime>> _backoffByRoute = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (string RouteChain, DateTime ObservedAtUtc)> _recentAppObservations = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<int> _workspaceLaunchedPids = new();

    private CancellationTokenSource? _pendingConnectCts;
    private CancellationTokenSource? _streamCts;
    private CancellationTokenSource? _schedulerCts;

    private long _generation;
    private string _currentOpId = "";
    private ConnectionPhase _phase = ConnectionPhase.NotConfigured;
    private TakeoverMode _activeTakeover = TakeoverMode.CompatibleProxy;
    private bool _tunActuallyActive;
    private bool _serviceKernelActive;
    private int _serviceKernelPid;
    private string _serviceCoreVersion = "";
    private int _sessionMixedPort;
    private int _sessionControllerPort;
    private int _sessionProbePort;
    private int _serviceWatchdogMissCount;
    private DateTime _lastEnvCheckAtUtc = DateTime.MinValue;
    private string _cachedExternalTun = "";
    private string _cachedExternalProxy = "";
    private bool _cachedExternalProxyStale;
    private string _lastArbitrationSignature = "";
    private SoftwareIdentityService.RuntimeArbitrationSnapshot? _latestArbitrationSnapshot;
    private bool _storageCorrupted;
    private string _lastCoreError = "";
    private MultiSourceCompileResult? _activeCompiled;
    private Dictionary<string, bool>? _onlyProxyBackupEnabledMap;

    private long _upSpeed;
    private long _downSpeed;
    private int _activeConnCount;
    private Dictionary<string, RouteTrafficSample> _routeSpeeds = new(StringComparer.OrdinalIgnoreCase);

    public event Action<long, long>? TrafficUpdated;
    public event Action<KernelLogItem>? LogReceived;
    public event Action? StateChanged;

    public ConfigStore BaseStore => _baseStore;
    public V7StateStore StateStore => _v7Store;
    public ManagedMihomoService Kernel => _kernel;
    public WindowsSystemProxyService SystemProxy => _sysProxy;
    public SoftwareIdentityService Software => _softwareService;
    public ServiceBridgeClient ServiceClient => _serviceClient;
    public MultiSourceCompileResult? ActiveCompiled => _activeCompiled;
    public LiveAutoSwitchMonitor AutoMonitor => _autoMonitor;
    public long CurrentGeneration => Volatile.Read(ref _generation);
    public bool IsKernelActuallyRunning => _kernel.IsRunning || _serviceKernelActive;

    private int EffectiveMixedPort => _kernel.ActiveMixedPort > 0 ? _kernel.ActiveMixedPort : _sessionMixedPort;
    private int EffectiveControllerPort => _kernel.ActiveControllerPort > 0 ? _kernel.ActiveControllerPort : _sessionControllerPort;
    private int EffectiveProbePort => _kernel.ActiveProbePort > 0 ? _kernel.ActiveProbePort : _sessionProbePort;

    internal void UpdateRouteSpeedsFromMonitor(Dictionary<string, RouteTrafficSample> speeds)
    {
        _routeSpeeds = speeds;
        _activeConnCount = speeds.Values.Sum(x => x.ActiveConnections);
    }

    public V7Coordinator(
        string? customDataDir = null,
        string? customRuntimeDir = null,
        Func<string, string>? iconProvider = null,
        bool dryRunNoHostMutation = false,
        ISystemProxyRegistryBackend? customProxyRegistry = null,
        Func<int, CancellationToken, Task<IpProbeResult>>? customProbeExecutor = null,
        Action<bool>? customStartupWriter = null,
        Func<string?, string, SoftwareIdentityService.IconLoadResult>? richIconProvider = null)
    {
        _dryRunNoHostMutation = dryRunNoHostMutation ||
                                string.Equals(Environment.GetEnvironmentVariable("PROXYPICKER_NO_SYSTEM_PROXY"), "1", StringComparison.Ordinal);
        _baseStore = new ConfigStore(customDataDir);
        _v7Store = new V7StateStore(_baseStore);
        _kernel = new ManagedMihomoService(_baseStore, customRuntimeDir);
        _mihomo = new MihomoClient();
        _sysProxy = new WindowsSystemProxyService(_baseStore, _dryRunNoHostMutation, customProxyRegistry);
        _softwareService = richIconProvider != null
            ? new SoftwareIdentityService(richIconProvider)
            : new SoftwareIdentityService(iconProvider);
        _ipQuality = new IpQualityService(_kernel.ResolveGeoDirectory());
        _serviceClient = new ServiceBridgeClient(_dryRunNoHostMutation);
        _autoMonitor = new LiveAutoSwitchMonitor(this, _mihomo);
        _probeExecutor = customProbeExecutor ?? ((port, ct) => _ipQuality.ProbeExitAsync(port, ct));
        _startupWriter = customStartupWriter ?? ApplyWindowsStartupRegistry;

        _kernel.LogReceived += entry => LogReceived?.Invoke(entry);
        _kernel.UnexpectedExited += OnKernelUnexpectedExited;
        StartBackgroundSchedulers();
    }

    private void OnKernelUnexpectedExited(int exitCode, string detail)
    {
        _ = Task.Run(async () =>
        {
            await _opLock.WaitAsync().ConfigureAwait(false);
            try
            {
                StopRealtimeStreams();
                var rel = _sysProxy.Disable();
                _tunActuallyActive = false;
                _activeCompiled = null;
                _upSpeed = 0;
                _downSpeed = 0;
                _activeConnCount = 0;
                _recentAppObservations.Clear();
                _phase = rel.Ok ? ConnectionPhase.Disconnected : ConnectionPhase.RestorePending;
                _lastCoreError = $"内置网络内核意外停止 (退出码 {exitCode})，已自动解除本产品持有的接管。{rel.Message}";

                var st = _v7Store.Load();
                AppendActivity(st, "error", "fault", "代理内核意外退出", _lastCoreError);
                _v7Store.Save(st);
                StateChanged?.Invoke();
            }
            finally { _opLock.Release(); }
        });
    }

    // ==================== 1. 初始化与一键连接状态机 ====================

    public async Task<OperationResult> InitializeAsync(CancellationToken ct = default)
    {
        var heal = _sysProxy.RecoverCrashLeaseIfNeeded();
        var (state, readState) = _v7Store.LoadWithState();
        if (readState == StorageReadState.Corrupted)
        {
            _storageCorrupted = true;
            _phase = ConnectionPhase.Disconnected;
            _lastCoreError = "检测到配置文件损坏且无可用备份快照，已阻止自动接管，请修复或导入备份。";
            StateChanged?.Invoke();
            return OperationResult.Fail(_lastCoreError);
        }

        if (readState == StorageReadState.RecoveredFromLastKnownGood)
        {
            AppendActivity(state, "warn", "system", "已从最近可用快照自动恢复配置", "主配置文件异常，已自动保护原有软件分配与固定出口。");
            _v7Store.Save(state);
        }
        if (!string.IsNullOrWhiteSpace(heal))
        {
            AppendActivity(state, "info", "connection", "已自愈上次异常退出残留的系统代理", heal);
            _v7Store.Save(state);
        }

        if (SoftwareIdentityService.CleanupInvalidPendingMembers(state) > 0)
            _v7Store.Save(state);
        if (SyncUpgradedAppBindingsInPlace(state) > 0)
        {
            AppendActivity(state, "info", "app", "已自动同步已升级软件的新版本入口", "已从历史记录找回最新安装目录与专属组件，无需重新选择。");
            _v7Store.Save(state, commitLastKnownGood: true);
        }
        if (SanitizeRoutesCurrentNodeInPlace(state) > 0)
        {
            AppendActivity(state, "info", "switch", "已自动修正指向失效或公告假节点的线路默认选点");
            _v7Store.Save(state, commitLastKnownGood: true);
        }

        RecomputeIdlePhase(state);
        StateChanged?.Invoke();

        // 仅当用户显式开启“登录后自动连接”且已配置有效来源与软件时才自动连接（出厂默认关闭）
        if (state.Preferences.AutoConnectOnLaunch && state.Sources.Any(s => s.Enabled))
        {
            return await ConnectAsync(null, ct).ConfigureAwait(false);
        }

        return OperationResult.Success("初始化完成", await GetStatusSnapshotAsync(ct).ConfigureAwait(false));
    }

    public void CancelPendingConnect()
    {
        try { _pendingConnectCts?.Cancel(); } catch { }
    }

    /// <summary>
    /// 7.0 核心「一键连接」：预检 → 权限/服务核对 → 多来源并行编译 → 拉起托管内核 → 接管网络 → 回读验证。
    /// 绝不静默降级，绝不把仅监听端口或空配置标成已连接！
    /// </summary>
    public async Task<OperationResult> ConnectAsync(TakeoverMode? overrideMode = null, CancellationToken ct = default)
    {
        var opId = "op_" + Guid.NewGuid().ToString("N")[..8];
        var myGen = Interlocked.Increment(ref _generation);
        var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _pendingConnectCts = linkedCts;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (myGen != Volatile.Read(ref _generation))
                return OperationResult.Fail("连接请求已被更新的操作取代。");

            _currentOpId = opId;
            _lastCoreError = "";
            var (state, readState) = _v7Store.LoadWithState();
            if (readState == StorageReadState.Corrupted)
            {
                _storageCorrupted = true;
                _phase = ConnectionPhase.Disconnected;
                return OperationResult.Fail("配置文件已损坏且无完好快照，已拒绝接管以保护受约束应用。");
            }

            if (!state.Sources.Any(s => s.Enabled))
            {
                _phase = ConnectionPhase.NotConfigured;
                StateChanged?.Invoke();
                return OperationResult.Fail("尚未添加可用订阅或线路来源，请先添加来源。");
            }

            var activeApps = state.AppBindings.Where(b => b.Enabled && (!b.ExpiresAtUtc.HasValue || b.ExpiresAtUtc.Value > DateTime.UtcNow)).ToList();
            bool hasDefaultProxyTarget =
                (state.Preferences.ScopeMode == ScopeMode.SelectedAppsOnly && (!string.IsNullOrWhiteSpace(state.Preferences.DefaultRemainingSourceId) || !string.IsNullOrWhiteSpace(state.Preferences.DefaultRemainingRouteId))) ||
                state.Preferences.ScopeMode is ScopeMode.SubscriptionRules or ScopeMode.ProxyAllRemaining or ScopeMode.DirectAllRemaining;
            if (state.Preferences.ScopeMode == ScopeMode.SelectedAppsOnly && activeApps.Count == 0 && !hasDefaultProxyTarget)
            {
                _phase = ConnectionPhase.NotConfigured;
                StateChanged?.Invoke();
                return OperationResult.Fail("当前为「按软件 · 其他软件直连」模式，请先至少选择一款软件或指定其他软件使用的订阅后再连接。");
            }

            var targetMode = overrideMode ?? state.Preferences.PreferredTakeover;
            if (overrideMode.HasValue)
            {
                state.Preferences.PreferredTakeover = overrideMode.Value;
                state.Preferences.Revision++;
            }

            _phase = ConnectionPhase.Checking;
            StateChanged?.Invoke();

            // 1. 先同步可能因商店/MSIX 或桌面软件自动升级而变更路径的绑定记录（并清理旧共享运行时及第三方独立软件误报待确认项）
            bool stateAutoFixed = SoftwareIdentityService.CleanupInvalidPendingMembers(state) > 0;
            if (SyncUpgradedAppBindingsInPlace(state) > 0)
            {
                AppendActivity(state, "info", "app", "连接前已自动同步升级后的软件入口", "已更新失效旧路径并补齐专属后台组件。");
                stateAutoFixed = true;
            }
            if (SanitizeRoutesCurrentNodeInPlace(state) > 0)
            {
                AppendActivity(state, "info", "switch", "连接前已自动跳过账单/公告假节点并修正默认选点");
                stateAutoFixed = true;
            }
            if (stateAutoFixed)
                _v7Store.Save(state, commitLastKnownGood: true);

            // 1.5 若选择「增强接管（服务 + TUN）」，先拦截外部第三方活跃 TUN 与外部系统代理冲突，再核对服务/权限！
            bool wantTun = targetMode == TakeoverMode.EnhancedService;
            bool useServiceIpc = false;
            if (wantTun)
            {
                if (!_dryRunNoHostMutation)
                {
                    var conflictNic = WindowsTunElevationService.DetectConflictingThirdPartyTunAdapter(IsKernelActuallyRunning);
                    _cachedExternalTun = conflictNic ?? "";
                    if (!string.IsNullOrEmpty(conflictNic))
                    {
                        _phase = ConnectionPhase.Disconnected;
                        _lastCoreError = $"检测到其他代理软件正在占用虚拟网卡：{conflictNic}。同时开启两张 TUN 虚拟网卡会导致网络冲突，请先关闭原客户端的 TUN/退出后重试，或改用「兼容连接（系统代理）」。";
                        AppendActivity(state, "warn", "fault", "已阻止开启 TUN：检测到外部虚拟网卡冲突", conflictNic);
                        _v7Store.Save(state);
                        StateChanged?.Invoke();
                        return OperationResult.Fail(_lastCoreError, "EXTERNAL_TUN_CONFLICT");
                    }

                    var extProxy = WindowsTunElevationService.DetectExternalSystemProxyConflict(state.Preferences.MixedPort);
                    _cachedExternalProxy = extProxy.HasConflict ? extProxy.Summary : "";
                    _cachedExternalProxyStale = extProxy.HasConflict && !extProxy.IsReachable;
                    _lastEnvCheckAtUtc = DateTime.UtcNow;
                    if (extProxy.HasConflict)
                    {
                        _phase = ConnectionPhase.Disconnected;
                        _lastCoreError = extProxy.Summary + (extProxy.IsReachable
                            ? " 请先退出外部代理客户端后再开启增强接管，或改用兼容连接。"
                            : " 可在页面顶部点击「一键清理残留死代理」后重试连接。");
                        AppendActivity(state, "warn", "fault", extProxy.IsReachable ? "已阻止开启 TUN：存在活跃外部系统代理" : "已阻止开启 TUN：检测到失效残留系统代理", extProxy.ProxyServer);
                        _v7Store.Save(state);
                        StateChanged?.Invoke();
                        return OperationResult.Fail(_lastCoreError, extProxy.IsReachable ? "EXTERNAL_PROXY_ACTIVE" : "EXTERNAL_PROXY_STALE");
                    }
                }

                var (svcInstalled, svcRunning) = _serviceClient.QueryWindowsServiceState();
                bool isAdmin = WindowsTunElevationService.IsCurrentProcessAdmin();
                if (svcInstalled && svcRunning)
                {
                    var ping = await _serviceClient.SendCommandAsync(new ServiceCommandRequest { Command = "ping" }, 2000, linkedCts.Token).ConfigureAwait(false);
                    if (ping.Ok) useServiceIpc = true;
                }

                if (!useServiceIpc && !isAdmin)
                {
                    _phase = ConnectionPhase.AwaitingAuth;
                    StateChanged?.Invoke();
                    return new OperationResult
                    {
                        Ok = false,
                        Message = svcInstalled
                            ? "增强接管授权服务尚未启动，请先启动/修复服务或手动选择兼容连接。"
                            : "增强接管需要先安装一次后台授权服务（安装后正常连接无需重复弹窗），或您可以选择「兼容连接」。",
                        Detail = "NEEDS_ENHANCED_AUTH",
                        Data = new { needsAuth = true, serviceInstalled = svcInstalled }
                    };
                }
            }

            // 2. 分配端口并离线多来源并行编译
            var allocSettings = BuildPortSettings(state.Preferences);
            var portAlloc = _kernel.AllocatePortsStrict(allocSettings, forceReallocate: false);
            if (!portAlloc.Ok)
            {
                _phase = ConnectionPhase.Disconnected;
                _lastCoreError = portAlloc.Error;
                StateChanged?.Invoke();
                return OperationResult.Fail("本地端口冲突，无法启动连接", portAlloc.Error);
            }

            var initTree = SoftwareIdentityService.CaptureProcessTreeSnapshotSafe();
            var initArb = SoftwareIdentityService.ArbitrateRuntimeChildProcesses(state, initTree);
            var compiled = MultiSourceCompiler.Compile(
                state,
                id => _baseStore.LoadProfileYaml(id),
                _kernel.ControllerSecret,
                portAlloc.MixedPort,
                portAlloc.ControllerPort,
                portAlloc.ProbePort,
                tunActive: wantTun,
                runtimeArbitration: initArb);

            if (!compiled.Ok)
            {
                _phase = ConnectionPhase.Disconnected;
                _lastCoreError = compiled.Error;
                StateChanged?.Invoke();
                return OperationResult.Fail("编译分流配置未通过（原网络未改动）", compiled.Error);
            }

            // 校验是否所有已选软件或默认目标全部不可用（绝不报虚假已连接！）
            bool anyHealthyRoute = compiled.RouteHealth.Values.Any(h => h.Healthy) || !string.IsNullOrEmpty(compiled.DefaultFallbackGroup);
            if (!anyHealthyRoute && (activeApps.Any(a => !a.DirectOverride && !string.IsNullOrWhiteSpace(a.RouteId)) || compiled.HasUnmetConstraints))
            {
                _phase = ConnectionPhase.Disconnected;
                _lastCoreError = "所有已分配订阅或默认代理目标当前均不可用，已阻止连接以防误走直连。";
                AppendActivity(state, "error", "fault", "连接已阻止：无可用代理目标", string.Join("；", compiled.Warnings.Take(3)));
                _v7Store.Save(state);
                StateChanged?.Invoke();
                return OperationResult.Fail(_lastCoreError, string.Join("\n", compiled.Warnings));
            }

            var preflight = await _kernel.ValidateConfigAsync(compiled.Yaml, linkedCts.Token).ConfigureAwait(false);
            if (!preflight.Ok)
            {
                _phase = ConnectionPhase.Disconnected;
                _lastCoreError = preflight.Detail;
                StateChanged?.Invoke();
                return OperationResult.Fail("内置内核预检未通过（原网络未改动）", preflight.Detail);
            }

            linkedCts.Token.ThrowIfCancellationRequested();
            _phase = ConnectionPhase.Connecting;
            StateChanged?.Invoke();

            // 3. 拉起托管内核（服务托管或本地子进程）
            OperationResult startRes;
            if (useServiceIpc)
            {
                var cfgPath = _kernel.RuntimeConfigPath;
                Directory.CreateDirectory(Path.GetDirectoryName(cfgPath)!);
                await File.WriteAllTextAsync(cfgPath, compiled.Yaml, new System.Text.UTF8Encoding(false), linkedCts.Token).ConfigureAwait(false);
                var svcResp = await _serviceClient.SendCommandAsync(new ServiceCommandRequest
                {
                    Command = "start",
                    OperationId = opId,
                    Generation = myGen,
                    ConfigFilePath = cfgPath,
                    ExpectedMihomoSha256 = ServiceBridgeClient.ComputeFileSha256(_kernel.ResolveMihomoBinaryPath()),
                    ControllerPort = portAlloc.ControllerPort,
                    ControllerSecret = _kernel.ControllerSecret
                }, 6000, linkedCts.Token).ConfigureAwait(false);
                startRes = svcResp.Ok
                    ? OperationResult.Success(svcResp.Message)
                    : OperationResult.Fail(svcResp.Message, svcResp.Detail);
                if (svcResp.Ok)
                {
                    _mihomo.Configure(portAlloc.ControllerPort, _kernel.ControllerSecret);
                    bool ready = false;
                    string verifiedVersion = "";
                    var deadline = DateTime.UtcNow.AddSeconds(8);
                    while (DateTime.UtcNow < deadline && !linkedCts.IsCancellationRequested)
                    {
                        var (vOk, vStr) = await _mihomo.GetVersionAsync(linkedCts.Token).ConfigureAwait(false);
                        if (vOk)
                        {
                            var stResp = await _serviceClient.SendCommandAsync(new ServiceCommandRequest { Command = "status" }, 1500, linkedCts.Token).ConfigureAwait(false);
                            if (stResp.Ok && stResp.KernelRunning)
                            {
                                ready = true;
                                verifiedVersion = vStr;
                                break;
                            }
                        }
                        await Task.Delay(200, linkedCts.Token).ConfigureAwait(false);
                    }

                    if (!ready)
                    {
                        await _serviceClient.SendCommandAsync(new ServiceCommandRequest { Command = "stop" }, 1500, CancellationToken.None).ConfigureAwait(false);
                        try { if (File.Exists(cfgPath)) File.Delete(cfgPath); } catch { }
                        startRes = OperationResult.Fail("授权服务未能成功就绪托管内核，请检查是否有其他代理客户端占用端口或虚拟网卡。");
                    }
                    else
                    {
                        _serviceKernelActive = true;
                        _serviceKernelPid = svcResp.KernelPid;
                        _serviceCoreVersion = verifiedVersion;
                        _sessionMixedPort = portAlloc.MixedPort;
                        _sessionControllerPort = portAlloc.ControllerPort;
                        _sessionProbePort = portAlloc.ProbePort;
                        _kernel.RecordAppliedYaml(compiled.Yaml);
                    }
                }
            }
            else
            {
                startRes = await _kernel.StartAsync(compiled.Yaml, portAlloc.MixedPort, portAlloc.ControllerPort, portAlloc.ProbePort, _mihomo, linkedCts.Token).ConfigureAwait(false);
                if (startRes.Ok)
                {
                    _serviceKernelActive = false;
                    _serviceKernelPid = 0;
                    _serviceCoreVersion = "";
                    _sessionMixedPort = portAlloc.MixedPort;
                    _sessionControllerPort = portAlloc.ControllerPort;
                    _sessionProbePort = portAlloc.ProbePort;
                }
            }

            if (!startRes.Ok)
            {
                _phase = ConnectionPhase.Disconnected;
                _lastCoreError = startRes.Message + " " + startRes.Detail;
                StateChanged?.Invoke();
                return startRes;
            }

            // 若在等待启动期间用户取消或发起了更新的操作，按编号逆序回滚撤销！
            if (linkedCts.IsCancellationRequested || myGen != Volatile.Read(ref _generation))
            {
                await RollbackStartLockedAsync(useServiceIpc).ConfigureAwait(false);
                return OperationResult.Fail("连接已取消，已恢复原网络状态。");
            }

            // 4. 建立接管（仅 CompatibleProxy 写系统代理；EnhancedService 用 TUN 并确保释放系统代理；LocalInboundOnly 不改系统代理）
            if (targetMode == TakeoverMode.CompatibleProxy)
            {
                var spRes = _sysProxy.Enable(portAlloc.MixedPort, state.Preferences.SystemProxyBypass);
                if (!spRes.Ok)
                {
                    await RollbackStartLockedAsync(useServiceIpc).ConfigureAwait(false);
                    _phase = ConnectionPhase.Disconnected;
                    _lastCoreError = spRes.Message;
                    StateChanged?.Invoke();
                    return OperationResult.Fail("无法设置系统代理（已回滚并停止内核）", spRes.Detail);
                }
            }
            else if (targetMode == TakeoverMode.EnhancedService)
            {
                _sysProxy.Disable();
                if (!_dryRunNoHostMutation && wantTun)
                    WindowsTunElevationService.FlushWindowsDnsCacheSafe();
            }

            // 5. 提交激活状态并写回线路运行态健康信息
            _activeCompiled = compiled;
            _activeTakeover = targetMode;
            _tunActuallyActive = wantTun;
            _latestArbitrationSnapshot = initArb;
            _lastArbitrationSignature = initArb.Signature;
            SyncRouteHealthToState(state, compiled);

            bool hasPausedRoute = compiled.PausedAppCount > 0 || compiled.RouteHealth.Values.Any(h => h.Paused);
            _phase = targetMode == TakeoverMode.LocalInboundOnly
                ? ConnectionPhase.LimitedCoverage
                : hasPausedRoute
                    ? ConnectionPhase.PartiallyAvailable
                    : targetMode == TakeoverMode.CompatibleProxy
                        ? ConnectionPhase.LimitedCoverage
                        : ConnectionPhase.Connected;

            AppendActivity(state, hasPausedRoute ? "warn" : "success", "connection",
                _phase switch
                {
                    ConnectionPhase.Connected => $"增强接管已开启，{activeApps.Count} 款软件已按线路分配",
                    ConnectionPhase.PartiallyAvailable => $"已连接，但有 {compiled.PausedAppCount} 款软件因线路异常已暂停新连接",
                    _ => targetMode == TakeoverMode.LocalInboundOnly
                        ? $"仅开启本机监听端口 127.0.0.1:{portAlloc.MixedPort}（未接管系统代理或网卡）"
                        : $"兼容连接已开启（仅覆盖遵循系统代理的软件），未选软件保持直连"
                },
                hasPausedRoute ? string.Join("；", compiled.Warnings.Take(3)) : "");

            _v7Store.Save(state, commitLastKnownGood: true);
            StartRealtimeStreams();
            // 8.0 正式生产后台自动换线与分通道实时监测器（彻底打通真实采样->决策->换线->回读链路！）
            _autoMonitor.StartForGeneration(myGen);
            // 连接建立 700ms 后自动掐断已绑定代理软件残留的旧 DIRECT 长连接（绝不影响未选软件或已走代理的长流）
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(700, CancellationToken.None).ConfigureAwait(false);
                    if (Volatile.Read(ref _generation) == myGen && IsEngineLive())
                        await FlushResidualDirectConnectionsForBoundProxyAppsAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch { }
            });
            StateChanged?.Invoke();

            return OperationResult.Success("已连接", await GetStatusSnapshotAsync(ct).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            await RollbackStartLockedAsync(false).ConfigureAwait(false);
            _phase = ConnectionPhase.Disconnected;
            var st = _v7Store.Load();
            AppendActivity(st, "info", "connection", "已取消连接", "未改动原网络状态。");
            _v7Store.Save(st);
            StateChanged?.Invoke();
            return OperationResult.Fail("已取消连接");
        }
        finally
        {
            _pendingConnectCts = null;
            linkedCts.Dispose();
            _opLock.Release();
        }
    }

    public async Task<OperationResult> DisconnectAsync(CancellationToken ct = default)
    {
        Interlocked.Increment(ref _generation);
        CancelPendingConnect();

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            StopRealtimeStreams();
            var rel = _sysProxy.Disable();
            _kernel.Stop();

            var (_, svcRunning) = _serviceClient.QueryWindowsServiceState();
            if (svcRunning)
                await _serviceClient.SendCommandAsync(new ServiceCommandRequest { Command = "stop" }, 2000, CancellationToken.None).ConfigureAwait(false);
            ClearServiceKernelSessionState();
            TryDeleteRuntimeConfigQuietly();
            if (!_dryRunNoHostMutation)
                WindowsTunElevationService.FlushWindowsDnsCacheSafe();

            _tunActuallyActive = false;
            _activeCompiled = null;
            _upSpeed = 0;
            _downSpeed = 0;
            _activeConnCount = 0;
            _routeSpeeds.Clear();
            _recentAppObservations.Clear();
            _connectedByAppFollowWatch = false;
            _manualDisconnectCooldownUntilUtc = DateTime.UtcNow.AddMinutes(2);

            var state = _v7Store.Load();
            // 清除仅本次连接有效的临时软件分配
            int removedTemp = state.AppBindings.RemoveAll(b => b.Duration == BindingDuration.CurrentSessionOnly);
            state.Preferences.PauseNormalRoutesActive = false;
            state.Preferences.PauseUntilUtc = null;

            _phase = !rel.Ok || _sysProxy.HasPendingRestore
                ? ConnectionPhase.RestorePending
                : (state.Sources.Any(s => s.Enabled) ? ConnectionPhase.Disconnected : ConnectionPhase.NotConfigured);

            AppendActivity(state, rel.Ok ? "info" : "warn", "connection",
                rel.Ok ? "已断开连接，软件恢复使用原网络" : "已断开连接，但系统代理恢复需人工确认",
                (removedTemp > 0 ? $"已清理 {removedTemp} 项本次临时分配。" : "") + (rel.Ok ? "" : rel.Message));

            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success(rel.Ok ? "已断开连接" : $"已断开连接：{rel.Message}", await GetStatusSnapshotAsync(ct).ConfigureAwait(false));
        }
        finally { _opLock.Release(); }
    }

    /// <summary>定时暂停普通线路（固定出口继续受严格约束，绝不因暂停泄漏，满足 T77-27）。</summary>
    public async Task<OperationResult> PauseNormalRoutesAsync(int minutes = 15, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            state.Preferences.PauseNormalRoutesActive = true;
            state.Preferences.PauseUntilUtc = DateTime.UtcNow.AddMinutes(Math.Clamp(minutes, 1, 240));
            state.Preferences.Revision++;

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }
            AppendActivity(state, "info", "connection", $"已暂停普通线路 {minutes} 分钟", "固定出口线路继续保持严格约束；到期将自动恢复。");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"普通线路已暂停 {minutes} 分钟（固定出口不受影响）");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> ResumeNormalRoutesAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            state.Preferences.PauseNormalRoutesActive = false;
            state.Preferences.PauseUntilUtc = null;
            state.Preferences.Revision++;

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }
            AppendActivity(state, "success", "connection", "已恢复全部普通线路");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success("已恢复普通线路");
        }
        finally { _opLock.Release(); }
    }

    // ==================== 2. 多来源（Source）并行管理 ====================

    public List<SourceRecord> GetSources() => _v7Store.Load().Sources;

    public async Task<OperationResult> AddSourceFromUrlAsync(
        string url,
        string? customName,
        SubscriptionDownloadMode dlMode,
        string? userAgent,
        int autoUpdateHours,
        RoutePurpose? autoCreateRoutePurpose = null,
        CancellationToken ct = default)
    {
        int corePort = IsKernelActuallyRunning ? EffectiveMixedPort : 0;
        var dl = await SubscriptionDownloader.DownloadAsync(url, dlMode, userAgent, corePort, ct).ConfigureAwait(false);
        if (!dl.Ok)
            return OperationResult.Fail("下载订阅失败（已保留原有配置，未自动改用其他下载通道）", dl.Error);

        var name = !string.IsNullOrWhiteSpace(customName) ? customName.Trim()
            : (!string.IsNullOrWhiteSpace(dl.SuggestedTitle) ? dl.SuggestedTitle : $"订阅 {DateTime.Now:MM-dd HH:mm}");

        return await CommitNewOrUpdatedSourceAsync(
            existingSourceId: null,
            name: name,
            kind: SourceKind.SubscriptionUrl,
            sourceUrl: url.Trim(),
            dlMode: dlMode,
            userAgent: userAgent ?? "",
            autoUpdateHours: autoUpdateHours,
            rawBody: dl.Body,
            dlMeta: dl,
            autoCreateRoutePurpose: autoCreateRoutePurpose,
            ct: ct).ConfigureAwait(false);
    }

    public Task<OperationResult> AddSourceFromTextAsync(
        string name,
        string rawBody,
        SourceKind kind = SourceKind.LocalYamlFile,
        RoutePurpose? autoCreateRoutePurpose = null,
        CancellationToken ct = default) =>
        CommitNewOrUpdatedSourceAsync(
            existingSourceId: null,
            name: string.IsNullOrWhiteSpace(name) ? $"本地来源 {DateTime.Now:HH:mm}" : name.Trim(),
            kind: kind,
            sourceUrl: "",
            dlMode: SubscriptionDownloadMode.Direct,
            userAgent: "",
            autoUpdateHours: 0,
            rawBody: rawBody,
            dlMeta: null,
            autoCreateRoutePurpose: autoCreateRoutePurpose,
            ct: ct);

    /// <summary>新增独立家宽/静态 SOCKS5/HTTP 来源（自动加密凭据并可一键创建「工作家宽」固定线路）。</summary>
    public async Task<OperationResult> AddStaticChannelSourceAsync(
        string name,
        StaticLandingSpec spec,
        string? regionCode,
        bool createFixedRoute = true,
        FrontHopMode frontHopMode = FrontHopMode.Direct,
        string? frontHopNodeId = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(name)) return OperationResult.Fail("请填写来源名称");
        if (string.IsNullOrWhiteSpace(spec.Server) || spec.Port is <= 0 or > 65535)
            return OperationResult.Fail("请填写有效的落地服务器地址与端口");

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            string srcId = "src_" + Guid.NewGuid().ToString("N")[..8];
            string protectedPwd = !string.IsNullOrEmpty(spec.PlainPasswordInput)
                ? ConfigStore.ProtectSecret(spec.PlainPasswordInput)
                : spec.ProtectedPassword;

            var storedSpec = new StaticLandingSpec
            {
                Protocol = string.Equals(spec.Protocol, "http", StringComparison.OrdinalIgnoreCase) ? "http" : "socks5",
                Server = spec.Server.Trim(),
                Port = spec.Port,
                Username = (spec.Username ?? "").Trim(),
                ProtectedPassword = protectedPwd,
                AllowUdp = !string.Equals(spec.Protocol, "http", StringComparison.OrdinalIgnoreCase) && spec.AllowUdp,
                ExpectedExitIp = (spec.ExpectedExitIp ?? "").Trim(),
                SupplierLabel = string.IsNullOrWhiteSpace(spec.SupplierLabel) ? name.Trim() : spec.SupplierLabel.Trim()
            };

            string reg = RegionClassifier.NormalizeCode(regionCode);
            if (string.IsNullOrEmpty(reg)) reg = RegionClassifier.InferFromNodeName(name);

            var node = new SourceNodeRecord
            {
                NodeId = $"static_{srcId}",
                SourceId = srcId,
                DisplayName = name.Trim(),
                RuntimeProxyName = $"PP_S_{srcId}_STATIC",
                Protocol = storedSpec.Protocol,
                Server = storedSpec.Server,
                Port = storedSpec.Port,
                SupportsUdp = storedSpec.AllowUdp,
                InferredRegionCode = reg,
                Alive = true
            };

            var src = new SourceRecord
            {
                Id = srcId,
                Name = name.Trim(),
                Kind = SourceKind.StaticChannel,
                Enabled = true,
                NodeCount = 1,
                DetectedFormat = "Static-Landing",
                StaticLanding = storedSpec,
                Nodes = new List<SourceNodeRecord> { node }
            };
            state.Sources.Add(src);

            RouteProfile? createdRoute = null;
            if (createFixedRoute)
            {
                createdRoute = new RouteProfile
                {
                    Id = "rt_" + Guid.NewGuid().ToString("N")[..8],
                    Name = name.Trim(),
                    Purpose = RoutePurpose.WorkFixed,
                    AccentColor = "blue",
                    Enabled = true,
                    AllowedSourceIds = new List<string> { srcId },
                    RegionMode = string.IsNullOrEmpty(reg) ? RegionConstraintMode.Any : RegionConstraintMode.SpecificRegions,
                    AllowedRegions = string.IsNullOrEmpty(reg) ? new List<string>() : new List<string> { reg },
                    PoolMode = CandidatePoolMode.ManualLock,
                    CurrentNodeId = node.NodeId,
                    ManualLockNodeId = node.NodeId,
                    SwitchMode = AutoSwitchMode.Locked,
                    OnFailure = FailureAction.PauseNewConnections,
                    IsFixedExit = true,
                    FrontHopMode = frontHopMode,
                    FixedFrontHopNodeId = frontHopNodeId ?? "",
                    RequireExpectedExitMatch = !string.IsNullOrWhiteSpace(storedSpec.ExpectedExitIp),
                    ExpectedExitIp = storedSpec.ExpectedExitIp,
                    AllowUdp = storedSpec.AllowUdp
                };
                state.Routes.Add(createdRoute);
            }

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("添加固定落地来源未通过内核校验（未改动现有运行态）", rel.Detail);
            }

            AppendActivity(state, "success", "source", $"已添加固定落地来源「{src.Name}」",
                createdRoute != null ? $"已同步创建固定线路「{createdRoute.Name}」（故障时暂停新连接，绝不借用其他来源）。" : "");
            RecomputeIdlePhase(state);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已添加「{src.Name}」", new { source = src, route = createdRoute });
        }
        finally { _opLock.Release(); }
    }

    /// <summary>刷新单个远程订阅来源（锁外下载 + 锁内按 ID 核对，绝不复活已删来源或丢失并发新增，满足 T77-40）。</summary>
    public async Task<OperationResult> RefreshSourceAsync(string sourceId, CancellationToken ct = default)
    {
        SourceRecord? snapshot;
        int corePort;
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            snapshot = state.Sources.FirstOrDefault(s => string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase));
            if (snapshot == null) return OperationResult.Fail("未找到该来源");
            if (string.IsNullOrWhiteSpace(snapshot.SourceUrl)) return OperationResult.Fail("该来源未配置远程订阅链接");
            corePort = IsKernelActuallyRunning ? EffectiveMixedPort : 0;
        }
        finally { _opLock.Release(); }

        // 锁外执行网络下载
        var dl = await SubscriptionDownloader.DownloadAsync(snapshot.SourceUrl, snapshot.DownloadMode, snapshot.UserAgent, corePort, ct).ConfigureAwait(false);
        if (!dl.Ok)
        {
            // 失败只更新原条目的 LastError 与 LastAttemptAtUtc（若该来源在下载期已被删除则放弃写入）
            await _opLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                var cur = _v7Store.Load();
                var target = cur.Sources.FirstOrDefault(s => string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase));
                if (target != null)
                {
                    target.LastAttemptAtUtc = DateTime.UtcNow;
                    target.LastError = dl.Error;
                    AppendActivity(cur, "warn", "source", $"刷新来源「{target.Name}」失败（继续沿用旧版）", SecretRedactor.RedactText(dl.Error));
                    _v7Store.Save(cur);
                    StateChanged?.Invoke();
                }
            }
            finally { _opLock.Release(); }
            return OperationResult.Fail($"刷新「{snapshot.Name}」失败（原有配置未丢失）", dl.Error);
        }

        return await CommitNewOrUpdatedSourceAsync(
            existingSourceId: sourceId,
            name: snapshot.Name,
            kind: snapshot.Kind,
            sourceUrl: snapshot.SourceUrl,
            dlMode: snapshot.DownloadMode,
            userAgent: snapshot.UserAgent,
            autoUpdateHours: snapshot.AutoUpdateHours,
            rawBody: dl.Body,
            dlMeta: dl,
            autoCreateRoutePurpose: null,
            ct: ct).ConfigureAwait(false);
    }

    public async Task<OperationResult> DeleteSourceAsync(string sourceId, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var target = state.Sources.FirstOrDefault(s => string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase));
            if (target == null) return OperationResult.Fail("未找到该来源");

            var affectedRoutes = state.Routes.Where(r => r.AllowedSourceIds.Contains(sourceId, StringComparer.OrdinalIgnoreCase)).ToList();
            state.Sources.Remove(target);
            foreach (var r in affectedRoutes)
            {
                r.AllowedSourceIds.RemoveAll(id => string.Equals(id, sourceId, StringComparison.OrdinalIgnoreCase));
            }

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("删除来源后内核重载失败（已回滚）", rel.Detail);
            }

            _baseStore.DeleteProfileYaml(sourceId);
            AppendActivity(state, affectedRoutes.Count > 0 ? "warn" : "info", "source",
                $"已删除来源「{target.Name}」",
                affectedRoutes.Count > 0 ? $"受影响线路：{string.Join("、", affectedRoutes.Select(r => r.Name))}（失去可用来源的受保护新连接将暂停）" : "");
            RecomputeIdlePhase(state);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已删除来源「{target.Name}」");
        }
        finally { _opLock.Release(); }
    }

    private async Task<OperationResult> CommitNewOrUpdatedSourceAsync(
        string? existingSourceId,
        string name,
        SourceKind kind,
        string sourceUrl,
        SubscriptionDownloadMode dlMode,
        string userAgent,
        int autoUpdateHours,
        string rawBody,
        SubscriptionDownloadResult? dlMeta,
        RoutePurpose? autoCreateRoutePurpose,
        CancellationToken ct)
    {
        var parsed = SubscriptionConverter.Parse(rawBody, name);
        if (!parsed.Ok)
            return OperationResult.Fail("解析订阅内容失败（原配置未改动）", parsed.Error);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            SourceRecord item;
            bool isUpdate = !string.IsNullOrWhiteSpace(existingSourceId);
            if (isUpdate)
            {
                var found = state.Sources.FirstOrDefault(s => string.Equals(s.Id, existingSourceId, StringComparison.OrdinalIgnoreCase));
                if (found == null)
                    return OperationResult.Fail("该来源在刷新期间已被删除，已放弃写回（未复活已删来源）。");
                item = found;
            }
            else
            {
                item = new SourceRecord
                {
                    Id = "src_" + Guid.NewGuid().ToString("N")[..8],
                    CreatedAtUtc = DateTime.UtcNow,
                    IsBaseRuleSource = state.Sources.Count == 0
                };
                state.Sources.Add(item);
            }

            var extractedNodes = MultiSourceCompiler.ExtractNodesFromYaml(item.Id, parsed.NormalizedYaml, state.LearnedNodeRegions);
            if (extractedNodes.Count == 0)
                return OperationResult.Fail("该订阅中未解析到任何可用代理节点（原配置未改动）。");

            // 暂存候选 YAML 用于预检，预检通过后再正式写入
            var tempYamlMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [item.Id] = parsed.NormalizedYaml };
            item.Name = name;
            item.Kind = kind;
            item.SourceUrl = sourceUrl;
            item.DownloadMode = dlMode;
            item.UserAgent = userAgent;
            item.AutoUpdateHours = autoUpdateHours;
            item.DetectedFormat = parsed.DetectedFormat;
            item.NodeCount = extractedNodes.Count;
            item.GroupCount = parsed.GroupCount;
            item.RuleCount = parsed.RuleCount;
            item.Nodes = extractedNodes;
            item.ParseWarnings = parsed.LineWarnings;
            item.LastUpdatedAtUtc = DateTime.UtcNow;
            item.LastAttemptAtUtc = DateTime.UtcNow;
            item.LastError = "";
            item.Revision++;

            if (dlMeta != null && dlMeta.HasQuota)
            {
                item.HasQuota = true;
                item.UploadBytes = dlMeta.UploadBytes;
                item.DownloadBytes = dlMeta.DownloadBytes;
                item.TotalBytes = dlMeta.TotalBytes;
                item.ExpireAtUtc = dlMeta.ExpireAtUtc;
            }

            // 8.0 取消「新增来源强制设用途 + 按首节点强猜国家」：
            // 仅当调用方显式指定 autoCreateRoutePurpose（兼容旧调用/测试）时才建预设线路；默认新分配地区为不限，完全由用户自由决定！
            RouteProfile? createdRoute = null;
            if (!isUpdate && autoCreateRoutePurpose.HasValue)
            {
                var purpose = autoCreateRoutePurpose.Value;
                var firstNode = extractedNodes[0];
                createdRoute = new RouteProfile
                {
                    Id = "rt_" + Guid.NewGuid().ToString("N")[..8],
                    Name = purpose == RoutePurpose.Custom ? name : $"{name}",
                    Purpose = purpose,
                    AccentColor = "blue",
                    Enabled = true,
                    AllowedSourceIds = new List<string> { item.Id },
                    RegionMode = RegionConstraintMode.Any,
                    AllowedRegions = new List<string>(),
                    PoolMode = purpose == RoutePurpose.WorkFixed ? CandidatePoolMode.ManualLock : CandidatePoolMode.AllAllowed,
                    CurrentNodeId = firstNode.NodeId,
                    ManualLockNodeId = purpose == RoutePurpose.WorkFixed ? firstNode.NodeId : "",
                    SwitchMode = purpose switch
                    {
                        RoutePurpose.WorkFixed => AutoSwitchMode.Locked,
                        RoutePurpose.DownloadDedicated => AutoSwitchMode.FaultAndSustainedSlow,
                        _ => AutoSwitchMode.FaultOnly
                    },
                    OnFailure = purpose == RoutePurpose.WorkFixed ? FailureAction.PauseNewConnections : FailureAction.SwitchWithinBoundary,
                    IsFixedExit = purpose == RoutePurpose.WorkFixed,
                    AllowUdp = purpose != RoutePurpose.WorkFixed
                };
                state.Routes.Add(createdRoute);
            }

            // 离线编译预检（不改动磁盘，直到内核预检完全通过！）
            var portSettings = BuildPortSettings(state.Preferences);
            var portAlloc = _kernel.AllocatePortsStrict(portSettings, forceReallocate: false);
            var ownedPorts = IsKernelActuallyRunning && _activeCompiled != null ? _activeCompiled.VerifiedProbePorts.Values.ToHashSet() : null;
            var compiled = MultiSourceCompiler.Compile(
                state,
                id => tempYamlMap.TryGetValue(id, out var ty) ? ty : _baseStore.LoadProfileYaml(id),
                _kernel.ControllerSecret,
                portAlloc.MixedPort, portAlloc.ControllerPort, portAlloc.ProbePort,
                _tunActuallyActive, ownedPorts);

            if (!compiled.Ok)
                return OperationResult.Fail("多来源配置编译校验失败（原配置未改动）", compiled.Error);

            var valid = await _kernel.ValidateConfigAsync(compiled.Yaml, ct).ConfigureAwait(false);
            if (!valid.Ok)
                return OperationResult.Fail("订阅未能通过内核预检（原配置未改动）", valid.Detail);

            if (IsEngineLive())
            {
                var reload = await _kernel.HotReloadAsync(compiled.Yaml, _mihomo, ct, allowExternalServiceKernel: _serviceKernelActive).ConfigureAwait(false);
                if (!reload.Ok) return OperationResult.Fail("热重载更新来源失败（已保留旧运行态）", reload.Detail);
                _activeCompiled = compiled;
                SyncRouteHealthToState(state, compiled);
            }

            // 全部校验通过后再持久化（同步修正任何因刷新而失效的线路 CurrentNodeId）
            SanitizeRoutesCurrentNodeInPlace(state);
            _baseStore.SaveProfileYaml(item.Id, parsed.NormalizedYaml);
            AppendActivity(state, "success", "source",
                isUpdate ? $"已刷新来源「{item.Name}」({item.NodeCount} 节点)" : $"已添加来源「{item.Name}」({item.NodeCount} 节点)",
                createdRoute != null ? $"已同步创建线路「{createdRoute.Name}」，原有软件分配未受影响。" : "原有软件分配保持不变。");
            RecomputeIdlePhase(state);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();

            return OperationResult.Success(
                isUpdate ? $"已刷新「{item.Name}」({item.NodeCount} 节点)" : $"已导入「{item.Name}」({item.NodeCount} 节点)",
                new { source = item, route = createdRoute });
        }
        finally { _opLock.Release(); }
    }

    // ==================== 3. 用途线路管理、独立节点切换与自动换线 ====================

    public List<RouteProfile> GetRoutes() => _v7Store.Load().Routes;

    public ChangeImpactPreview PreviewRouteChangeImpact(string routeId, string plannedSummary)
    {
        var state = _v7Store.Load();
        var route = state.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase));
        var affected = state.AppBindings.Where(a => a.Enabled && string.Equals(a.RouteId, routeId, StringComparison.OrdinalIgnoreCase)).ToList();
        var preview = new ChangeImpactPreview
        {
            Summary = route == null
                ? "未找到该线路"
                : $"修改「{route.Name}」将作用于 {affected.Count} 款软件的后续新连接，已建立的长连接不会被主动切断。",
            HasProtectedRouteRisk = route?.IsFixedExit == true
        };
        foreach (var app in affected)
        {
            preview.Items.Add(new ChangePreviewItem
            {
                AppName = app.DisplayName,
                OldRoute = route?.Name ?? "",
                NewRoute = plannedSummary,
                AffectsExistingConnections = false,
                Note = app.ActiveConnectionCount > 0 ? $"当前有 {app.ActiveConnectionCount} 条运行中连接保持原路径" : "后续新连接立即按新设置生效"
            });
        }
        return preview;
    }

    public async Task<OperationResult> SaveRouteAsync(RouteProfile input, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(input.Name))
            return OperationResult.Fail("请填写线路名称");

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var existing = !string.IsNullOrWhiteSpace(input.Id)
                ? state.Routes.FirstOrDefault(r => string.Equals(r.Id, input.Id, StringComparison.OrdinalIgnoreCase))
                : null;

            bool isNew = existing == null;
            if (existing == null)
            {
                existing = new RouteProfile
                {
                    Id = !string.IsNullOrWhiteSpace(input.Id) ? input.Id.Trim() : "rt_" + Guid.NewGuid().ToString("N")[..8]
                };
                state.Routes.Add(existing);
            }

            bool routingParamChanged = existing.CurrentNodeId != input.CurrentNodeId ||
                                       existing.FixedFrontHopNodeId != input.FixedFrontHopNodeId ||
                                       existing.FrontHopMode != input.FrontHopMode ||
                                       !existing.AllowedSourceIds.SequenceEqual(input.AllowedSourceIds, StringComparer.OrdinalIgnoreCase);

            existing.Name = input.Name.Trim();
            existing.Purpose = input.Purpose;
            existing.AccentColor = string.IsNullOrWhiteSpace(input.AccentColor) ? existing.AccentColor : input.AccentColor;
            existing.Enabled = input.Enabled;
            existing.AllowedSourceIds = input.AllowedSourceIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            existing.AllowCrossSourceFailover = input.AllowCrossSourceFailover;
            existing.RegionMode = input.RegionMode;
            existing.AllowedRegions = input.AllowedRegions.Select(RegionClassifier.NormalizeCode).Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            existing.AnchorRegionCode = RegionClassifier.NormalizeCode(input.AnchorRegionCode);
            existing.PoolMode = input.PoolMode;
            existing.CandidateNodeIds = input.CandidateNodeIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            existing.CurrentNodeId = input.CurrentNodeId;
            existing.ManualLockNodeId = input.ManualLockNodeId;
            existing.ManualLockUntilUtc = input.ManualLockUntilUtc;
            existing.SwitchMode = input.IsFixedExit ? AutoSwitchMode.Locked : input.SwitchMode;
            existing.OnFailure = input.OnFailure;
            existing.IsFixedExit = input.IsFixedExit;
            existing.FrontHopMode = input.FrontHopMode;
            existing.FixedFrontHopSourceId = input.FixedFrontHopSourceId;
            existing.FixedFrontHopNodeId = input.FixedFrontHopNodeId;
            existing.RequireExpectedExitMatch = input.RequireExpectedExitMatch;
            existing.ExpectedExitIp = (input.ExpectedExitIp ?? "").Trim();
            existing.AllowUdp = input.AllowUdp;
            existing.BaselineMBps = input.BaselineMBps > 0 ? input.BaselineMBps : 8.0;
            existing.CooldownMinutes = Math.Clamp(input.CooldownMinutes, 1, 120);
            existing.MaxAutoSwitchesPer30Min = Math.Clamp(input.MaxAutoSwitchesPer30Min, 1, 10);
            existing.AllowActiveThroughputProbe = input.AllowActiveThroughputProbe;
            existing.DailyProbeBudgetMiB = Math.Clamp(input.DailyProbeBudgetMiB, 1, 100);

            // 若选了 SameAsAnchor 且尚未锁定锚点，从当前节点固化初始国家锚点（防漂移，T77-47）
            if (existing.RegionMode == RegionConstraintMode.SameAsAnchor && string.IsNullOrEmpty(existing.AnchorRegionCode))
            {
                var curNode = state.Sources.SelectMany(s => s.Nodes).FirstOrDefault(n => string.Equals(n.NodeId, existing.CurrentNodeId, StringComparison.OrdinalIgnoreCase));
                if (curNode != null)
                    existing.AnchorRegionCode = RegionClassifier.NormalizeCode(curNode.EffectiveRegionCode);
            }

            // 关键入口/节点变化时清空陈旧实测出口（继承 P1-05 铁律）
            if (routingParamChanged)
            {
                existing.LastVerifiedExitIp = "";
                existing.LastVerifiedRegion = "";
                existing.LastVerifiedOrg = "";
                existing.LastVerifiedAtUtc = null;
                existing.LastCheckError = "";
                _probeSeqByRoute.AddOrUpdate(existing.Id, 1, (_, v) => v + 1);
            }

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("保存线路未通过内核预检（原线路未改动）", rel.Detail);
            }

            AppendActivity(state, "info", "switch",
                isNew ? $"已创建线路「{existing.Name}」" : $"已更新线路「{existing.Name}」",
                $"地区：{FormatRouteRegionLabel(existing)} · 策略：{FormatSwitchModeLabel(existing.SwitchMode)}（仅影响后续新连接）");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已保存线路「{existing.Name}」", existing);
        }
        finally { _opLock.Release(); }
    }

    /// <summary>
    /// 在运行期无感切换单条线路的节点（优先通过 Mihomo REST PUT /proxies/PP_ROUTE_&lt;id&gt;，绝不重载全配置，绝不打断其他线路长任务！）。
    /// </summary>
    public async Task<OperationResult> SelectRouteNodeAsync(
        string routeId,
        string nodeId,
        bool lockManual = false,
        int? lockMinutes = null,
        string triggerType = "Manual",
        string? reasonSummary = null,
        List<string>? excludedCandidates = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var route = state.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase));
            if (route == null) return OperationResult.Fail("未找到该线路");

            var allNodes = state.Sources.SelectMany(s => s.Nodes).ToList();
            var targetNode = allNodes.FirstOrDefault(n => string.Equals(n.NodeId, nodeId, StringComparison.OrdinalIgnoreCase));
            if (targetNode == null) return OperationResult.Fail("未找到指定目标节点");

            // 严禁跨来源切换至未允许来源
            if (route.AllowedSourceIds.Count > 0 && !route.AllowedSourceIds.Contains(targetNode.SourceId, StringComparer.OrdinalIgnoreCase))
                return OperationResult.Fail($"节点「{targetNode.DisplayName}」不属于「{route.Name}」允许的订阅来源，已阻止跨来源借用。");

            var prevNodeId = route.CurrentNodeId;
            var prevNodeLabel = allNodes.FirstOrDefault(n => string.Equals(n.NodeId, prevNodeId, StringComparison.OrdinalIgnoreCase))?.DisplayName ?? prevNodeId;

            if (IsEngineLive() && _activeCompiled != null &&
                _activeCompiled.RouteHealth.TryGetValue(route.Id, out var rh) &&
                _activeCompiled.NodeIdToRuntimeName.TryGetValue(nodeId, out var runtimeName) &&
                rh.CandidateRuntimeProxies.Contains(runtimeName, StringComparer.OrdinalIgnoreCase))
            {
                // 纯 REST 切该线路专属选择组：零重载，A 路工作长任务和 C 路直连绝对零抖动！
                var putRes = await _mihomo.SelectProxyAsync(rh.GroupName, runtimeName, ct).ConfigureAwait(false);
                if (!putRes.Ok) return putRes;
                rh.SelectedRuntimeProxy = runtimeName;
            }
            else if (IsEngineLive())
            {
                route.CurrentNodeId = nodeId;
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }

            route.CurrentNodeId = nodeId;
            if (lockManual)
            {
                route.ManualLockNodeId = nodeId;
                route.ManualLockUntilUtc = lockMinutes.HasValue ? DateTime.UtcNow.AddMinutes(lockMinutes.Value) : null;
            }
            else if (triggerType == "Manual")
            {
                route.ManualLockNodeId = "";
                route.ManualLockUntilUtc = null;
            }

            route.LastVerifiedExitIp = "";
            route.LastVerifiedAtUtc = null;

            var swRec = new RouteSwitchRecord
            {
                Id = "sw_" + Guid.NewGuid().ToString("N")[..8],
                RouteId = route.Id,
                RouteName = route.Name,
                AtUtc = DateTime.UtcNow,
                FromNodeId = prevNodeId,
                FromNodeLabel = prevNodeLabel,
                ToNodeId = nodeId,
                ToNodeLabel = targetNode.DisplayName,
                TriggerType = triggerType,
                ReasonSummary = reasonSummary ?? $"已将「{route.Name}」切换至「{targetNode.DisplayName}」",
                ExcludedCandidates = excludedCandidates ?? new List<string>(),
                CanUndo = !string.IsNullOrEmpty(prevNodeId) && !string.Equals(prevNodeId, nodeId, StringComparison.OrdinalIgnoreCase)
            };
            route.LastSwitch = swRec;

            AppendActivity(state, "info", "switch",
                $"{route.Name}已切到 {targetNode.DisplayName}，仅影响新连接",
                swRec.ReasonSummary,
                routeId: route.Id,
                undoSwitchId: swRec.CanUndo ? swRec.Id : null);

            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已将「{route.Name}」切换至「{targetNode.DisplayName}」（仅作用于后续新连接）", swRec);
        }
        finally { _opLock.Release(); }
    }

    /// <summary>执行单条线路的故障/持续慢速决策评估并按决策安全执行（支持实机与受控观测注入验收）。</summary>
    public async Task<SwitchDecisionResult> EvaluateAndApplyAutoSwitchAsync(string routeId, RouteObservation obs, CancellationToken ct = default)
    {
        RouteProfile? routeSnap;
        List<SourceNodeRecord> allNodes;
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            routeSnap = state.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase));
            if (routeSnap == null)
                return new SwitchDecisionResult { Kind = SwitchDecisionKind.KeepCurrent, Reason = "未找到该线路" };
            allNodes = state.Sources.Where(s => s.Enabled).SelectMany(s => s.Nodes).ToList();

            // 合并内存中的历史换线时间与暂避表
            if (_autoSwitchHistory.TryGetValue(routeId, out var hist) && obs.RecentAutoSwitchTimesUtc.Count == 0)
                obs.RecentAutoSwitchTimesUtc = hist.ToList();
            if (_backoffByRoute.TryGetValue(routeId, out var bo) && obs.NodeBackoffUntilUtc.Count == 0)
                obs.NodeBackoffUntilUtc = new Dictionary<string, DateTime>(bo, StringComparer.OrdinalIgnoreCase);
        }
        finally { _opLock.Release(); }

        var decision = AutoSwitchEngine.Evaluate(routeSnap, allNodes, obs);

        if (decision.Kind == SwitchDecisionKind.SwitchNode && !string.IsNullOrWhiteSpace(decision.TargetNodeId))
        {
            string prevId = routeSnap.CurrentNodeId;
            var swRes = await SelectRouteNodeAsync(
                routeId, decision.TargetNodeId,
                lockManual: false, lockMinutes: null,
                triggerType: decision.TriggerType,
                reasonSummary: decision.Reason,
                excludedCandidates: decision.ExcludedReasons,
                ct: ct).ConfigureAwait(false);

            if (swRes.Ok)
            {
                if (decision.TriggerType == "SustainedSlow")
                {
                    var hist = _autoSwitchHistory.GetOrAdd(routeId, _ => new List<DateTime>());
                    lock (hist) { hist.Add(obs.NowUtc); hist.RemoveAll(t => (obs.NowUtc - t).TotalMinutes > 60); }
                }
                if (!string.IsNullOrEmpty(prevId))
                {
                    var bo = _backoffByRoute.GetOrAdd(routeId, _ => new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase));
                    lock (bo) { bo[prevId] = obs.NowUtc.AddMinutes(Math.Max(1, routeSnap.BackoffMinutes)); }
                }
            }
        }
        else if (decision.Kind == SwitchDecisionKind.PauseRoute)
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var state = _v7Store.Load();
                var r = state.Routes.FirstOrDefault(x => string.Equals(x.Id, routeId, StringComparison.OrdinalIgnoreCase));
                if (r != null)
                {
                    r.RuntimeHealthState = "Paused";
                    r.RuntimeHealthReason = decision.Reason;
                    r.LastCheckError = decision.Reason;
                    if (IsEngineLive())
                    {
                        // 仅令本线路受保护应用暂停新连接，其他正常线路保持运行！
                        await ForceRoutePausedInKernelLockedAsync(state, r, ct).ConfigureAwait(false);
                    }
                    AppendActivity(state, "warn", "fault", $"{r.Name}异常，已暂停该线路新连接（其他线路正常）", decision.Reason, routeId: r.Id);
                    _v7Store.Save(state);
                    StateChanged?.Invoke();
                }
            }
            finally { _opLock.Release(); }
        }

        return decision;
    }

    public async Task<OperationResult> UndoLastRouteSwitchAsync(string routeId, CancellationToken ct = default)
    {
        var state = _v7Store.Load();
        var route = state.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase));
        if (route?.LastSwitch == null || !route.LastSwitch.CanUndo || string.IsNullOrEmpty(route.LastSwitch.FromNodeId))
            return OperationResult.Fail("当前没有可撤销的换线记录。");

        var res = await SelectRouteNodeAsync(
            routeId,
            route.LastSwitch.FromNodeId,
            lockManual: true,
            lockMinutes: 30,
            triggerType: "Undo",
            reasonSummary: $"用户已撤销上次切换，恢复至「{route.LastSwitch.FromNodeLabel}」并暂时锁定 30 分钟",
            ct: ct).ConfigureAwait(false);
        return res;
    }

    /// <summary>经由权威已核对的线路专属探针端口实测真实出口（带 CAS 防过期覆盖；固定出口变化自动暂停保护）。</summary>
    public async Task<IpProbeResult> ProbeRouteExitAsync(string routeId, CancellationToken ct = default)
    {
        int probePort;
        long seq;
        string expectedExit;
        bool requireMatch;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!IsEngineLive() || _activeCompiled == null)
                return new IpProbeResult { Ok = false, Error = "当前尚未连接，无法检测线路真实出口。" };
            var state = _v7Store.Load();
            var r = state.Routes.FirstOrDefault(x => string.Equals(x.Id, routeId, StringComparison.OrdinalIgnoreCase));
            if (r == null) return new IpProbeResult { Ok = false, Error = "未找到该线路。" };
            if (!_activeCompiled.VerifiedProbePorts.TryGetValue(routeId, out probePort) || probePort <= 0)
                return new IpProbeResult { Ok = false, Error = "该线路当前未处于健康监听状态，已拒绝探测。" };

            expectedExit = r.ExpectedExitIp;
            requireMatch = r.IsFixedExit && r.RequireExpectedExitMatch && !string.IsNullOrWhiteSpace(expectedExit);
            seq = _probeSeqByRoute.AddOrUpdate(routeId, 1, (_, v) => v + 1);
        }
        finally { _opLock.Release(); }

        var probeRes = await _probeExecutor(probePort, ct).ConfigureAwait(false);

        await _opLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            if (_probeSeqByRoute.TryGetValue(routeId, out var curSeq) && curSeq != seq)
                return probeRes;

            var state = _v7Store.Load();
            var r = state.Routes.FirstOrDefault(x => string.Equals(x.Id, routeId, StringComparison.OrdinalIgnoreCase));
            if (r == null) return probeRes;

            r.LastAttemptAtUtc = DateTime.UtcNow;
            if (probeRes.Ok)
            {
                r.LastVerifiedExitIp = probeRes.ExitIp;
                r.LastVerifiedRegion = !string.IsNullOrWhiteSpace(probeRes.CountryCode) ? probeRes.CountryCode : probeRes.Country;
                r.LastVerifiedOrg = probeRes.Org;
                r.LastDelayMs = probeRes.DelayMs;
                r.LastVerifiedAtUtc = DateTime.UtcNow;
                r.LastCheckError = "";

                // 同步回写节点实测地区学习表（用于检测标签与实测地区冲突）
                if (!string.IsNullOrEmpty(r.CurrentNodeId) && !string.IsNullOrEmpty(probeRes.CountryCode))
                {
                    var normCode = RegionClassifier.NormalizeCode(probeRes.CountryCode);
                    if (!string.IsNullOrEmpty(normCode))
                    {
                        state.LearnedNodeRegions[r.CurrentNodeId] = normCode;
                        var node = state.Sources.SelectMany(s => s.Nodes).FirstOrDefault(n => string.Equals(n.NodeId, r.CurrentNodeId, StringComparison.OrdinalIgnoreCase));
                        if (node != null) { node.VerifiedRegionCode = normCode; node.LastExitIp = probeRes.ExitIp; node.LastDelayMs = probeRes.DelayMs; }
                    }
                }

                // 固定出口预期核对：若实测出口已变化，立即暂停受保护新连接！
                if (requireMatch && !string.Equals(expectedExit.Trim(), probeRes.ExitIp.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    r.RuntimeHealthState = "Paused";
                    r.RuntimeHealthReason = "实测公网出口与预期固定出口不符，已暂停受保护新连接";
                    r.LastCheckError = r.RuntimeHealthReason;
                    if (IsEngineLive())
                        await CompileAndReloadLockedAsync(state, CancellationToken.None).ConfigureAwait(false);
                    AppendActivity(state, "warn", "fault", $"{r.Name}出口变化，已暂停新连接", "实测出口与预期不符，未借用其他线路，请核对或人工确认新出口。", routeId: r.Id);
                }
                else
                {
                    r.RuntimeHealthState = "Healthy";
                    r.RuntimeHealthReason = "";
                }
            }
            else
            {
                r.LastCheckError = probeRes.Error;
                r.LastDelayMs = -1;
            }

            _v7Store.Save(state);
            StateChanged?.Invoke();
        }
        finally { _opLock.Release(); }

        return probeRes;
    }

    /// <summary>用户人工确认接受当前实测的新固定出口（更新预期出口并解除暂停保护）。</summary>
    public async Task<OperationResult> AcceptNewFixedExitIpAsync(string routeId, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var r = state.Routes.FirstOrDefault(x => string.Equals(x.Id, routeId, StringComparison.OrdinalIgnoreCase));
            if (r == null) return OperationResult.Fail("未找到该线路");
            if (string.IsNullOrWhiteSpace(r.LastVerifiedExitIp))
                return OperationResult.Fail("尚未检测到有效的新出口地址");

            r.ExpectedExitIp = r.LastVerifiedExitIp;
            r.RuntimeHealthState = "Healthy";
            r.RuntimeHealthReason = "";
            r.LastCheckError = "";

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }
            AppendActivity(state, "success", "connection", $"已手动确认「{r.Name}」的新出口并恢复连接", routeId: r.Id);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已确认新出口并恢复「{r.Name}」");
        }
        finally { _opLock.Release(); }
    }

    // ==================== 4. 软件目录、绑定、成员确认与历史 57 项能力 ====================

    public Task<List<SoftwareCatalogEntry>> GetSoftwareCatalogAsync(string? query = null, bool forceRefresh = false, CancellationToken ct = default)
    {
        var bindings = _v7Store.Load().AppBindings;
        return Task.Run(() => _softwareService.BuildSoftwareCatalog(bindings, query, forceRefresh), ct);
    }

    public async Task<List<AppBindingRecord>> GetAppBindingsAsync(bool includeHidden = false, CancellationToken ct = default)
    {
        var state = _v7Store.Load();
        List<LiveConnectionItem>? conns = null;
        if (IsEngineLive())
        {
            var (_, _, list) = await _mihomo.GetConnectionsAsync(ct).ConfigureAwait(false);
            conns = list;
            RecordRecentAppObservationsFromConnections(state, conns);
        }
        var routeMap = state.Routes.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        var exclusiveGroups = BuildExclusiveGroupByAppId(state);
        bool connected = _phase is ConnectionPhase.Connected or ConnectionPhase.PartiallyAvailable or ConnectionPhase.LimitedCoverage;
        bool limited = _activeTakeover != TakeoverMode.EnhancedService;

        await Task.Run(() => _softwareService.EnrichBindingsWithLiveState(
            state.AppBindings, conns, routeMap, connected, limited, exclusiveGroups, _recentAppObservations), ct).ConfigureAwait(false);

        IEnumerable<AppBindingRecord> items = includeHidden ? state.AppBindings : state.AppBindings.Where(a => !a.Hidden);
        return state.Preferences.AppSortMode switch
        {
            "manual" => items.OrderBy(a => a.ManualSortOrder).ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase).ToList(),
            "name" => items.OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase).ToList(),
            _ => items.OrderByDescending(a => a.Favorite)
                      .ThenByDescending(a => a.PendingMembers.Count > 0)
                      .ThenByDescending(a => a.ActiveConnectionCount > 0)
                      .ThenByDescending(a => a.UseCount)
                      .ThenBy(a => a.ManualSortOrder)
                      .ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
                      .ToList()
        };
    }

    public async Task<OperationResult> AddOrUpdateAppBindingFromPathAsync(
        string exeOrLnkPath,
        string? displayName,
        string routeId,
        BindingDuration duration = BindingDuration.Permanent,
        string catalogSource = "Catalog",
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(exeOrLnkPath))
            return OperationResult.Fail("请选择有效的软件或程序文件");

        var candidate = _softwareService.CreateOrRefreshBindingFromPath(exeOrLnkPath, displayName, routeId, catalogSource);
        candidate.Duration = duration;
        candidate.ExpiresAtUtc = duration == BindingDuration.UntilEndOfToday
            ? DateTime.Today.AddDays(1).ToUniversalTime()
            : null;

        if (!RuntimeConfigCompiler.TryNormalizeProcessPath(candidate.PrimaryExePath, out _, out var pathErr))
            return OperationResult.Fail("路径不受支持", pathErr);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            // 统一按稳定身份 (InstallId / PackageFamilyName) 或主路径/已确认成员路径匹配已有软件，并无损合入新发现的深层后台成员！
            var existing = FindExistingBindingForCandidate(state.AppBindings, candidate);

            if (existing != null)
            {
                existing.RouteId = routeId;
                existing.DirectOverride = string.IsNullOrWhiteSpace(routeId);
                existing.Duration = duration;
                existing.ExpiresAtUtc = candidate.ExpiresAtUtc;
                existing.Enabled = true;
                existing.Hidden = false;
                existing.UseCount++;
                existing.LastUsedAtUtc = DateTime.UtcNow;
                existing.UpdatedAtUtc = DateTime.UtcNow;
                MergeDiscoveredIdentityIntoExisting(existing, candidate);
                candidate = existing;
            }
            else
            {
                candidate.ManualSortOrder = state.AppBindings.Count;
                candidate.UseCount = 1;
                candidate.LastUsedAtUtc = DateTime.UtcNow;
                state.AppBindings.Add(candidate);
            }

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("保存软件分配未通过内核预检（原配置未改动）", rel.Detail);
            }

            var routeName = state.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase))?.Name ?? "直连";
            AppendActivity(state, "success", "app",
                $"{candidate.DisplayName} 已分配到 {routeName}",
                $"已自动识别 {candidate.Members.Count} 个专属程序成员；改动仅作用于后续新连接。",
                appId: candidate.Id, routeId: routeId);

            RecomputeIdlePhase(state);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已将「{candidate.DisplayName}」分配至「{routeName}」", candidate);
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> UpdateAppRouteAsync(string appId, string routeId, BindingDuration? duration = null, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (app == null) return OperationResult.Fail("未找到该软件");

            if (string.IsNullOrWhiteSpace(routeId))
            {
                state.AppBindings.Remove(app);
                if (IsEngineLive())
                {
                    if (state.Preferences.ScopeMode == ScopeMode.SelectedAppsOnly && state.AppBindings.Count == 0)
                    {
                        await StopCoreInsideLockAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                        if (!rel.Ok) return rel;
                    }
                }
                AppendActivity(state, "info", "app", $"{app.DisplayName} 已移出，后续连接恢复直连", appId: app.Id);
                RecomputeIdlePhase(state);
                _v7Store.Save(state, commitLastKnownGood: true);
                StateChanged?.Invoke();
                return OperationResult.Success($"已移出「{app.DisplayName}」，后续连接将走直连");
            }

            app.RouteId = routeId;
            app.DirectOverride = false;
            if (duration.HasValue)
            {
                app.Duration = duration.Value;
                app.ExpiresAtUtc = duration.Value == BindingDuration.UntilEndOfToday ? DateTime.Today.AddDays(1).ToUniversalTime() : null;
            }
            app.UseCount++;
            app.LastUsedAtUtc = DateTime.UtcNow;
            app.UpdatedAtUtc = DateTime.UtcNow;

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }

            var routeName = state.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase))?.Name ?? routeId;
            AppendActivity(state, "info", "app", $"{app.DisplayName} 已改用 {routeName}", "仅影响后续新连接，已建立任务不主动中断。", appId: app.Id, routeId: routeId);
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已更新「{app.DisplayName}」线路为「{routeName}」");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>处理待确认的独立组件/命令行工具（确认一次记住，或分开并记住绝不重复打扰，满足 T77-10/T77-13）。</summary>
    public async Task<OperationResult> ResolvePendingMemberAsync(string appId, string memberPath, bool acceptTogether, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (app == null) return OperationResult.Fail("未找到该软件");

            var norm = WindowsAppDiscoveryService.NormalizeWinPath(memberPath);
            var pending = app.PendingMembers.FirstOrDefault(m => string.Equals(m.FullPath, norm, StringComparison.OrdinalIgnoreCase));
            if (pending != null) app.PendingMembers.Remove(pending);

            if (acceptTogether)
            {
                if (app.Members.All(m => !string.Equals(m.FullPath, norm, StringComparison.OrdinalIgnoreCase)))
                {
                    app.Members.Add(new AppMemberRecord
                    {
                        FullPath = norm,
                        ExeName = Path.GetFileName(norm),
                        Publisher = pending?.Publisher ?? "",
                        ProductName = pending?.ProductName ?? "",
                        Confidence = MemberConfidence.UserConfirmed,
                        Reason = "经您明确确认一起使用当前线路的独立安装"
                    });
                }
                app.RejectedMemberPaths.RemoveAll(p => string.Equals(p, norm, StringComparison.OrdinalIgnoreCase));

                if (IsEngineLive())
                {
                    var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                    if (!rel.Ok) return rel;
                }
                AppendActivity(state, "success", "app", $"已确认「{Path.GetFileName(norm)}」跟随 {app.DisplayName}", $"仅记住此精确安装位置，不扩展到其他同名程序。", appId: app.Id);
            }
            else
            {
                if (!app.RejectedMemberPaths.Contains(norm, StringComparer.OrdinalIgnoreCase))
                    app.RejectedMemberPaths.Add(norm);
                AppendActivity(state, "info", "app", $"「{Path.GetFileName(norm)}」保持独立（未加入 {app.DisplayName} 线路）", appId: app.Id);
            }

            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success(acceptTogether ? "已确认并记住该组件" : "已设为分开，保持原网络");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> SetAppFavoriteAsync(string appId, bool favorite, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (app == null) return OperationResult.Fail("未找到该软件");
            app.Favorite = favorite;
            _v7Store.Save(state);
            StateChanged?.Invoke();
            return OperationResult.Success(favorite ? $"已收藏「{app.DisplayName}」" : $"已取消收藏「{app.DisplayName}」");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> SetAppHiddenAsync(string appId, bool hidden, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (app == null) return OperationResult.Fail("未找到该软件");
            // T67-A07：隐藏仅影响界面展示，绝不私自改动路由！
            app.Hidden = hidden;
            _v7Store.Save(state);
            StateChanged?.Invoke();
            return OperationResult.Success(hidden ? $"已隐藏「{app.DisplayName}」（路由规则保持不变）" : $"已恢复显示「{app.DisplayName}」");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> RestoreAllHiddenAppsAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            int count = 0;
            foreach (var a in state.AppBindings.Where(x => x.Hidden)) { a.Hidden = false; count++; }
            _v7Store.Save(state);
            StateChanged?.Invoke();
            return OperationResult.Success($"已恢复 {count} 款隐藏软件");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>T67-A03“只代理这一个”：保存完整恢复快照，暂仅保留指定软件，可一键恢复！</summary>
    public async Task<OperationResult> OnlyProxyThisAppAsync(string appId, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var target = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (target == null) return OperationResult.Fail("未找到该软件");

            _onlyProxyBackupEnabledMap = state.AppBindings.ToDictionary(a => a.Id, a => a.Enabled, StringComparer.OrdinalIgnoreCase);
            int pausedOthers = 0;
            foreach (var a in state.AppBindings)
            {
                bool keep = string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase);
                if (!keep && a.Enabled) pausedOthers++;
                a.Enabled = keep;
            }

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }
            AppendActivity(state, "info", "app", $"已切换为仅代理「{target.DisplayName}」", $"已临时暂停其余 {pausedOthers} 款软件的分配（可随时一键恢复）。");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已仅代理「{target.DisplayName}」，暂停了其余 {pausedOthers} 款软件（可一键恢复）");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> RestoreOnlyProxySnapshotAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_onlyProxyBackupEnabledMap == null) return OperationResult.Fail("当前没有待恢复的「仅代理单项」快照。");
            var state = _v7Store.Load();
            foreach (var a in state.AppBindings)
            {
                if (_onlyProxyBackupEnabledMap.TryGetValue(a.Id, out var was)) a.Enabled = was;
            }
            _onlyProxyBackupEnabledMap = null;
            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }
            AppendActivity(state, "success", "app", "已恢复全部原有软件分配");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success("已恢复原有软件分配");
        }
        finally { _opLock.Release(); }
    }

    // ==================== 5. 命名工作区、定向重连、偏好、迁移与只读诊断 ====================

    public List<WorkspaceProfile> GetWorkspaces() => _v7Store.Load().Workspaces;

    public async Task<OperationResult> SaveWorkspaceAsync(WorkspaceProfile input, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(input.Name)) return OperationResult.Fail("请填写工作区名称");
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var existing = !string.IsNullOrWhiteSpace(input.Id)
                ? state.Workspaces.FirstOrDefault(w => string.Equals(w.Id, input.Id, StringComparison.OrdinalIgnoreCase))
                : null;
            if (existing == null)
            {
                existing = new WorkspaceProfile { Id = "ws_" + Guid.NewGuid().ToString("N")[..8] };
                state.Workspaces.Add(existing);
            }
            existing.Name = input.Name.Trim();
            existing.Description = input.Description ?? "";
            existing.ScopeMode = input.ScopeMode;
            existing.AppToRouteMap = input.AppToRouteMap.Count > 0
                ? new Dictionary<string, string>(input.AppToRouteMap, StringComparer.OrdinalIgnoreCase)
                : state.AppBindings.Where(a => a.Enabled).ToDictionary(a => a.Id, a => a.RouteId, StringComparer.OrdinalIgnoreCase);
            existing.LaunchOrderAppIds = input.LaunchOrderAppIds.ToList();
            existing.RequireRoutesReadyBeforeLaunch = input.RequireRoutesReadyBeforeLaunch;
            existing.CloseOnlyLaunchedInstancesOnExit = input.CloseOnlyLaunchedInstancesOnExit;
            existing.UpdatedAtUtc = DateTime.UtcNow;

            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已保存工作区「{existing.Name}」", existing);
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> ApplyWorkspaceAsync(string workspaceId, bool launchAppsInOrder = false, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var state = _v7Store.Load();
            var ws = state.Workspaces.FirstOrDefault(w => string.Equals(w.Id, workspaceId, StringComparison.OrdinalIgnoreCase));
            if (ws == null) return OperationResult.Fail("未找到该工作区");

            state.Preferences.ScopeMode = ws.ScopeMode;
            state.Preferences.ActiveWorkspaceId = ws.Id;
            foreach (var app in state.AppBindings)
            {
                if (ws.AppToRouteMap.TryGetValue(app.Id, out var rId))
                {
                    app.Enabled = true;
                    app.RouteId = rId;
                }
            }

            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }
            AppendActivity(state, "success", "system", $"已切换工作区「{ws.Name}」", $"应用了 {ws.AppToRouteMap.Count} 项软件分配。");
            _v7Store.Save(state, commitLastKnownGood: true);
            StateChanged?.Invoke();

            // T77-28：仅当连接已就绪且线路未暂停时才按序拉起工作区软件，绝不提前拉起受保护目标！
            if (launchAppsInOrder && ws.LaunchOrderAppIds.Count > 0)
            {
                if (ws.RequireRoutesReadyBeforeLaunch && _phase != ConnectionPhase.Connected && _phase != ConnectionPhase.LimitedCoverage)
                    return OperationResult.Fail($"工作区「{ws.Name}」配置已生效，但线路尚未完全就绪，已阻止自动启动受保护软件。");

                int launched = 0;
                foreach (var appId in ws.LaunchOrderAppIds)
                {
                    var app = state.AppBindings.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
                    if (app == null || string.IsNullOrWhiteSpace(app.PrimaryExePath) || !File.Exists(app.PrimaryExePath)) continue;
                    try
                    {
                        var p = Process.Start(new ProcessStartInfo(app.PrimaryExePath) { UseShellExecute = true });
                        if (p != null) { _workspaceLaunchedPids.Add(p.Id); launched++; }
                    }
                    catch { }
                }
                return OperationResult.Success($"已切换工作区「{ws.Name}」并按序拉起 {launched} 款软件");
            }

            return OperationResult.Success($"已切换至工作区「{ws.Name}」");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>定向重连（仅断开明确选中的连接 ID，返回逐条真实成功/失败回执，满足 T77-37）。</summary>
    public async Task<OperationResult> CloseSelectedConnectionsAsync(IEnumerable<string> connectionIds, CancellationToken ct = default)
    {
        var ids = connectionIds.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct().ToList();
        if (ids.Count == 0) return OperationResult.Fail("未选择要断开的连接");

        int okCount = 0;
        var failedIds = new List<string>();
        foreach (var id in ids)
        {
            if (await _mihomo.CloseConnectionAsync(id, ct).ConfigureAwait(false)) okCount++;
            else failedIds.Add(id);
        }

        if (failedIds.Count == 0)
            return OperationResult.Success($"已成功断开 {okCount} 条指定连接（新请求将按最新线路重连）", new { okCount, failedIds });
        if (okCount > 0)
            return OperationResult.Fail($"部分断开：成功 {okCount} 条，失败 {failedIds.Count} 条", string.Join(", ", failedIds));
        return OperationResult.Fail("断开指定连接全部失败（连接可能已结束或内核未响应）", string.Join(", ", failedIds));
    }

    public async Task<OperationResult> SetThemeAsync(string theme, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var st = _v7Store.Load();
            st.Preferences.Theme = theme is "dark" or "light" or "system" ? theme : "light";
            st.Preferences.Revision++;
            _v7Store.Save(st);
            return OperationResult.Success("外观主题已切换", new { theme = st.Preferences.Theme });
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> SetPrivacyMaskAsync(bool mask, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var st = _v7Store.Load();
            st.Preferences.PrivacyMaskIp = mask;
            st.Preferences.Revision++;
            _v7Store.Save(st);
            StateChanged?.Invoke();
            return OperationResult.Success(mask ? "已开启地址隐藏打码" : "已显示完整地址");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> UpdatePreferencesAsync(V7Preferences incoming, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var st = _v7Store.Load();
            var cur = st.Preferences;
            bool startupChanged = cur.LaunchAtStartup != incoming.LaunchAtStartup;
            bool scopeOrRuleChanged = cur.ScopeMode != incoming.ScopeMode ||
                                      cur.DefaultRemainingRouteId != incoming.DefaultRemainingRouteId ||
                                      cur.AllowLan != incoming.AllowLan ||
                                      cur.Ipv6 != incoming.Ipv6 ||
                                      cur.TunStack != incoming.TunStack ||
                                      cur.TunStrictRoute != incoming.TunStrictRoute ||
                                      cur.CustomRules.Count != incoming.CustomRules.Count;
            bool portsChanged = cur.MixedPort != incoming.MixedPort ||
                                cur.ControllerPort != incoming.ControllerPort ||
                                cur.ProbePort != incoming.ProbePort;

            st.Preferences = incoming;
            st.Preferences.Revision = cur.Revision + 1;

            if (IsEngineLive())
            {
                if (portsChanged)
                {
                    var portCheck = _kernel.AllocatePortsStrict(BuildPortSettings(st.Preferences), forceReallocate: true);
                    if (!portCheck.Ok) return OperationResult.Fail("端口校验未通过", portCheck.Error);
                    var comp = MultiSourceCompiler.Compile(st, id => _baseStore.LoadProfileYaml(id), _kernel.ControllerSecret, portCheck.MixedPort, portCheck.ControllerPort, portCheck.ProbePort, _tunActuallyActive);
                    if (!comp.Ok) return OperationResult.Fail("配置编译未通过", comp.Error);
                    var restart = await _kernel.StartAsync(comp.Yaml, portCheck.MixedPort, portCheck.ControllerPort, portCheck.ProbePort, _mihomo, ct).ConfigureAwait(false);
                    if (!restart.Ok) return restart;
                    _activeCompiled = comp;
                    if (_activeTakeover == TakeoverMode.CompatibleProxy)
                        _sysProxy.Enable(portCheck.MixedPort, st.Preferences.SystemProxyBypass);
                    StartRealtimeStreams();
                }
                else if (scopeOrRuleChanged)
                {
                    var rel = await CompileAndReloadLockedAsync(st, ct).ConfigureAwait(false);
                    if (!rel.Ok) return rel;
                }
            }

            if (startupChanged) _startupWriter(st.Preferences.LaunchAtStartup);
            _v7Store.Save(st, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success("设置已保存并应用");
        }
        finally { _opLock.Release(); }
    }

    public MigrationPreviewResult PreviewLegacy61Migration() => LegacyMigrationService.PreviewLegacy61(_baseStore);

    public async Task<OperationResult> ExecuteLegacy61MigrationAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var converted = LegacyMigrationService.ConvertFromLegacy61(_baseStore);
            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(converted, ct).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("迁移配置未能通过内核预检（已保留原状）", rel.Detail);
            }
            RecomputeIdlePhase(converted);
            _v7Store.Save(converted, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已成功迁移 {converted.Sources.Count} 个来源、{converted.Routes.Count} 条线路与 {converted.AppBindings.Count} 项软件分配（原 6.1 数据完好保留）");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> RestorePreviousSavedAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_v7Store.TryRestorePreviousSaved(out var restored) || restored == null)
                return OperationResult.Fail("没有可还原的上一次保存快照。");
            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(restored, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }
            AppendActivity(restored, "info", "system", "已还原到上次保存前的配置状态");
            _v7Store.Save(restored, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success("已还原至上次保存前的状态");
        }
        finally { _opLock.Release(); }
    }

    public string ExportSanitizedDiagnosticJson() => _v7Store.ExportSanitizedDiagnosticJson(_v7Store.Load());
    public List<ActivityEventRecord> GetActivities() => _v7Store.Load().Activities;
    public List<EffectiveRuleItem> GetEffectiveRules() => _activeCompiled?.EffectiveRules.ToList() ?? new List<EffectiveRuleItem>();
    public Task<(long UpTotal, long DownTotal, List<LiveConnectionItem> Connections)> GetConnectionsAsync(CancellationToken ct = default) => _mihomo.GetConnectionsAsync(ct);
    public List<KernelLogItem> GetRecentLogs() => _kernel.GetRecentLogs();
    public V7Preferences GetPreferences() => _v7Store.Load().Preferences;
    public bool HasOnlyProxySnapshot() => _onlyProxyBackupEnabledMap != null;
    public bool HasPreviousSavedSnapshot() => _v7Store.HasPreviousSavedSnapshot();
    public string GetSourceRawYaml(string sourceId) => _baseStore.LoadProfileYaml(sourceId);

    public async Task<OperationResult> SaveSourceRawYamlAsync(string sourceId, string newYaml, CancellationToken ct = default)
    {
        var src = _v7Store.Load().Sources.FirstOrDefault(s => string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase));
        if (src == null) return OperationResult.Fail("未找到该来源");
        return await CommitNewOrUpdatedSourceAsync(
            existingSourceId: src.Id,
            name: src.Name,
            kind: src.Kind,
            sourceUrl: src.SourceUrl,
            dlMode: src.DownloadMode,
            userAgent: src.UserAgent,
            autoUpdateHours: src.AutoUpdateHours,
            rawBody: newYaml,
            dlMeta: null,
            autoCreateRoutePurpose: null,
            ct: ct).ConfigureAwait(false);
    }

    public async Task<OperationResult> RenameSourceAsync(string sourceId, string newName, bool? isBaseRuleSource = null, int? autoUpdateHours = null, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var st = _v7Store.Load();
            var src = st.Sources.FirstOrDefault(s => string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase));
            if (src == null) return OperationResult.Fail("未找到该来源");
            if (!string.IsNullOrWhiteSpace(newName)) src.Name = newName.Trim();
            if (autoUpdateHours.HasValue) src.AutoUpdateHours = Math.Clamp(autoUpdateHours.Value, 0, 720);
            if (isBaseRuleSource == true)
            {
                foreach (var s in st.Sources) s.IsBaseRuleSource = string.Equals(s.Id, sourceId, StringComparison.OrdinalIgnoreCase);
            }
            if (IsEngineLive() && isBaseRuleSource == true)
                await CompileAndReloadLockedAsync(st, ct).ConfigureAwait(false);
            _v7Store.Save(st, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已更新来源「{src.Name}」");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> DeleteRouteAsync(string routeId, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var st = _v7Store.Load();
            var target = st.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase));
            if (target == null) return OperationResult.Fail("未找到该线路");
            var boundApps = st.AppBindings.Where(a => string.Equals(a.RouteId, routeId, StringComparison.OrdinalIgnoreCase)).ToList();
            st.Routes.Remove(target);
            if (IsEngineLive())
            {
                var rel = await CompileAndReloadLockedAsync(st, ct).ConfigureAwait(false);
                if (!rel.Ok) return rel;
            }
            AppendActivity(st, boundApps.Count > 0 ? "warn" : "info", "switch",
                $"已删除线路「{target.Name}」",
                boundApps.Count > 0 ? $"原绑定软件（{string.Join("、", boundApps.Select(a => a.DisplayName))}）新连接已暂停，请重新分配线路。" : "");
            _v7Store.Save(st, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已删除线路「{target.Name}」");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> SetAppSortModeAsync(string mode, List<string>? orderedIds = null, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var st = _v7Store.Load();
            st.Preferences.AppSortMode = mode is "manual" or "name" or "smart" ? mode : "smart";
            if (orderedIds != null && orderedIds.Count > 0)
            {
                for (int idx = 0; idx < orderedIds.Count; idx++)
                {
                    var app = st.AppBindings.FirstOrDefault(a => string.Equals(a.Id, orderedIds[idx], StringComparison.OrdinalIgnoreCase));
                    if (app != null) app.ManualSortOrder = idx;
                }
            }
            _v7Store.Save(st);
            StateChanged?.Invoke();
            return OperationResult.Success("排序偏好已保存");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> MeasureRouteNodesDelayAsync(string routeId, string? singleNodeId = null, CancellationToken ct = default)
    {
        if (!IsEngineLive() || _activeCompiled == null)
            return OperationResult.Fail("请先建立连接后再测试节点延迟。");

        var st = _v7Store.Load();
        var route = st.Routes.FirstOrDefault(r => string.Equals(r.Id, routeId, StringComparison.OrdinalIgnoreCase));
        if (route == null) return OperationResult.Fail("未找到该线路");
        if (!_activeCompiled.RouteHealth.TryGetValue(route.Id, out var rh))
            return OperationResult.Fail("该线路当前未在内核中激活。");

        var url = string.IsNullOrWhiteSpace(st.Preferences.DelayTestUrl) ? "https://www.gstatic.com/generate_204" : st.Preferences.DelayTestUrl;
        var results = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(singleNodeId))
        {
            if (!_activeCompiled.NodeIdToRuntimeName.TryGetValue(singleNodeId, out var rn))
                return OperationResult.Fail("该节点不在当前生效的线路配置中。");
            int ms = await _mihomo.MeasureProxyDelayAsync(rn, url, 5000, ct).ConfigureAwait(false);
            results[singleNodeId] = ms;
        }
        else
        {
            var (ok, rawDelays, err) = await _mihomo.MeasureGroupDelayDetailedAsync(rh.GroupName, url, 5000, ct).ConfigureAwait(false);
            if (!ok && rawDelays.Count == 0)
                return OperationResult.Fail($"线路「{route.Name}」测速未获得有效响应", err);
            foreach (var kv in rawDelays)
            {
                if (_activeCompiled.RuntimeNameToNodeId.TryGetValue(kv.Key, out var nid))
                    results[nid] = kv.Value;
            }
        }

        await _opLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            var latest = _v7Store.Load();
            foreach (var n in latest.Sources.SelectMany(s => s.Nodes))
            {
                if (results.TryGetValue(n.NodeId, out var ms))
                {
                    n.LastDelayMs = ms;
                    n.Alive = ms > 0;
                    n.LastCheckedAtUtc = DateTime.UtcNow;
                }
            }
            _v7Store.Save(latest);
            StateChanged?.Invoke();
        }
        finally { _opLock.Release(); }

        return OperationResult.Success($"已完成 {results.Count} 个节点延迟检测", results);
    }

    public async Task<OperationResult> DeleteWorkspaceAsync(string workspaceId, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var st = _v7Store.Load();
            int removed = st.Workspaces.RemoveAll(w => string.Equals(w.Id, workspaceId, StringComparison.OrdinalIgnoreCase));
            if (removed == 0) return OperationResult.Fail("未找到该工作区");
            if (string.Equals(st.Preferences.ActiveWorkspaceId, workspaceId, StringComparison.OrdinalIgnoreCase))
                st.Preferences.ActiveWorkspaceId = "";
            _v7Store.Save(st, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success("已删除工作区");
        }
        finally { _opLock.Release(); }
    }

    public int CloseOnlyWorkspaceLaunchedInstances()
    {
        int closed = 0;
        foreach (var pid in _workspaceLaunchedPids.ToList())
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                if (!p.HasExited && p.CloseMainWindow()) closed++;
            }
            catch { }
        }
        _workspaceLaunchedPids.Clear();
        return closed;
    }

    public byte[] ExportEncryptedMigrationBundle(string passphrase, bool includeStaticPasswords = true) =>
        _v7Store.ExportEncryptedBundle(_v7Store.Load(), passphrase, includeStaticPasswords);

    public async Task<OperationResult> ImportEncryptedMigrationBundleAsync(byte[] rawBytes, string passphrase, CancellationToken ct = default)
    {
        var (preview, payload) = _v7Store.DecryptBundle(rawBytes, passphrase);
        if (!preview.Ok || payload == null)
            return OperationResult.Fail("导入迁移包失败（当前配置未改动）", preview.Error);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var nextState = payload.State;
            // 重加密静态落地密码到当前机器 DPAPI，安全重置本机敏感接管偏好
            foreach (var src in nextState.Sources)
            {
                if (src.Kind == SourceKind.StaticChannel && src.StaticLanding != null)
                {
                    src.StaticLanding.ProtectedPassword = payload.StaticPlainPasswords.TryGetValue(src.Id, out var plain)
                        ? ConfigStore.ProtectSecret(plain)
                        : "";
                }
            }
            nextState.Preferences.AllowLan = false;
            nextState.Preferences.LaunchAtStartup = false;
            nextState.Preferences.AutoConnectOnLaunch = false;

            var portCheck = _kernel.AllocatePortsStrict(BuildPortSettings(nextState.Preferences), forceReallocate: false);
            var prevMap = _activeCompiled?.VerifiedProbePorts;
            var ownedPorts = prevMap?.Values.ToHashSet();
            var trial = MultiSourceCompiler.Compile(
                nextState,
                id => payload.SourceYamls.TryGetValue(id, out var y) ? y : _baseStore.LoadProfileYaml(id),
                _kernel.ControllerSecret, portCheck.MixedPort, portCheck.ControllerPort, portCheck.ProbePort, _tunActuallyActive, ownedPorts, prevMap);
            if (!trial.Ok) return OperationResult.Fail("迁移包内配置校验未通过（当前配置未改动）", trial.Error);

            var valid = await _kernel.ValidateConfigAsync(trial.Yaml, ct).ConfigureAwait(false);
            if (!valid.Ok) return OperationResult.Fail("迁移包未通过内置内核预检（当前配置未改动）", valid.Detail);

            if (IsEngineLive())
            {
                var rel = await _kernel.HotReloadAsync(trial.Yaml, _mihomo, ct, allowExternalServiceKernel: _serviceKernelActive).ConfigureAwait(false);
                if (!rel.Ok) return OperationResult.Fail("热重载迁移配置失败（当前配置未改动）", rel.Detail);
                _activeCompiled = trial;
                SyncRouteHealthToState(nextState, trial);
            }

            foreach (var kv in payload.SourceYamls)
                _baseStore.SaveProfileYaml(kv.Key, kv.Value);
            AppendActivity(nextState, "success", "migration", $"已导入加密迁移包：来源 {nextState.Sources.Count}、线路 {nextState.Routes.Count}、软件 {nextState.AppBindings.Count}");
            RecomputeIdlePhase(nextState);
            _v7Store.Save(nextState, commitLastKnownGood: true);
            StateChanged?.Invoke();
            return OperationResult.Success($"已成功恢复迁移包：来源 {nextState.Sources.Count}、线路 {nextState.Routes.Count}、软件 {nextState.AppBindings.Count}");
        }
        finally { _opLock.Release(); }
    }

    public string RunReadOnlyCliAuditJson() => ExportSanitizedDiagnosticJson();

    public Task<V7StatusSnapshot> GetStatusSnapshotAsync(CancellationToken ct = default)
    {
        var state = _v7Store.Load();
        var (svcInstalled, svcRunning) = _serviceClient.QueryWindowsServiceState();
        var (spEnabled, _) = _sysProxy.ReadCurrentSystemProxy();
        RefreshExternalEnvConflictCacheIfNeeded(EffectiveMixedPort);
        var activeApps = state.AppBindings.Where(a => a.Enabled).ToList();
        var pendingCount = state.AppBindings.Sum(a => a.PendingMembers.Count);
        var pausedCount = _activeCompiled?.PausedAppCount ?? 0;

        string headline = _phase switch
        {
            ConnectionPhase.NotConfigured => state.Sources.Count == 0 ? "先添加一份订阅" : "选择要连接的软件",
            ConnectionPhase.Checking => "正在检查配置与线路",
            ConnectionPhase.AwaitingAuth => "需要安装一次授权服务",
            ConnectionPhase.Connecting => "正在建立连接",
            ConnectionPhase.Connected => "已连接",
            ConnectionPhase.PartiallyAvailable => pausedCount >= activeApps.Count && activeApps.Count > 0 ? "暂无可用线路" : "部分线路不可用",
            ConnectionPhase.LimitedCoverage => _activeTakeover == TakeoverMode.LocalInboundOnly ? "仅本机端口监听" : "已连接 · 覆盖有限",
            ConnectionPhase.Disconnecting => "正在断开并恢复网络",
            ConnectionPhase.RestorePending => "网络恢复需确认",
            _ => "尚未连接"
        };

        string actionLabel = _phase switch
        {
            ConnectionPhase.Checking or ConnectionPhase.Connecting => "取消",
            ConnectionPhase.NotConfigured => state.Sources.Count == 0 ? "添加订阅" : "选择软件",
            ConnectionPhase.Connected or ConnectionPhase.PartiallyAvailable or ConnectionPhase.LimitedCoverage => "断开连接",
            _ => "一键连接"
        };

        string subtitle = _phase switch
        {
            ConnectionPhase.NotConfigured => state.Sources.Count == 0
                ? "支持同时添加多份订阅或独立落地，每款软件自由分配订阅、国家与节点。"
                : "从已安装的软件中选，不必提前打开，今后一键沿用。",
            ConnectionPhase.Connected => $"{activeApps.Count} 款软件已分配线路，{(state.Preferences.ScopeMode == ScopeMode.SelectedAppsOnly ? "其余保持直连。" : "其余按规则分流。")}",
            ConnectionPhase.PartiallyAvailable => $"有 {pausedCount} 款受保护软件的新连接已暂停，其他线路继续正常运行。",
            ConnectionPhase.LimitedCoverage => _activeTakeover == TakeoverMode.LocalInboundOnly
                ? $"本地监听 127.0.0.1:{EffectiveMixedPort}，未修改系统代理或网卡。"
                : "当前为兼容连接，仅覆盖遵循系统代理的软件。",
            ConnectionPhase.Disconnected => activeApps.Count > 0
                ? $"已为 {activeApps.Count} 款软件选好线路，{(state.Preferences.ScopeMode == ScopeMode.SelectedAppsOnly ? "其余保持直连。" : "点击即可连接。")}"
                : "已就绪，点击一键连接。",
            _ => _lastCoreError
        };

        return Task.FromResult(new V7StatusSnapshot
        {
            Generation = Volatile.Read(ref _generation),
            OperationId = _currentOpId,
            StateRevision = state.Preferences.Revision,
            Phase = _phase,
            Headline = _storageCorrupted ? "配置文件损坏待修复" : headline,
            Subtitle = subtitle,
            PrimaryActionLabel = actionLabel,
            ActiveTakeover = _activeTakeover,
            ScopeMode = state.Preferences.ScopeMode,
            CoreRunning = IsEngineLive(),
            CorePid = _kernel.RunningPid > 0 ? _kernel.RunningPid : _serviceKernelPid,
            CoreVersion = !string.IsNullOrEmpty(_kernel.CoreVersion) ? _kernel.CoreVersion : _serviceCoreVersion,
            MixedPort = EffectiveMixedPort > 0 ? EffectiveMixedPort : state.Preferences.MixedPort,
            ServiceInstalled = svcInstalled,
            ServiceRunning = svcRunning,
            LegacyTaskDetected = WindowsTunElevationService.IsElevatedTaskInstalledCached(),
            SystemProxyActive = spEnabled && _sysProxy.IsPointingToPort(EffectiveMixedPort),
            TunActive = _tunActuallyActive,
            HasPendingRestore = _sysProxy.HasPendingRestore,
            PauseNormalRoutesActive = state.Preferences.PauseNormalRoutesActive,
            PauseUntilUtc = state.Preferences.PauseUntilUtc,
            SourceCount = state.Sources.Count(s => s.Enabled),
            SelectedAppCount = activeApps.Count,
            ProtectedAppCount = _activeCompiled?.ProtectedAppCount ?? activeApps.Count(a => !a.DirectOverride && !string.IsNullOrEmpty(a.RouteId)),
            PausedAppCount = pausedCount,
            PendingMemberReviewCount = pendingCount,
            UpSpeedBytes = _upSpeed,
            DownSpeedBytes = _downSpeed,
            ActiveConnectionCount = _activeConnCount,
            CoreError = _lastCoreError,
            Warnings = _activeCompiled?.Warnings.ToList() ?? new List<string>(),
            ManagedNotices = _activeCompiled?.ManagedNotices.ToList() ?? new List<string>(),
            RouteSpeeds = new Dictionary<string, RouteTrafficSample>(_routeSpeeds, StringComparer.OrdinalIgnoreCase),
            AutoMonitorRunning = _autoMonitor.IsRunning,
            AutoMonitorCycles = _autoMonitor.CycleCount,
            AutoMonitorLastSampleAtUtc = _autoMonitor.LastSampleAtUtc,
            AutoMonitorSummary = _autoMonitor.Summary,
            AppFollowWatchActive = state.AppBindings.Any(a => a.Enabled && (a.FollowAppAutoConnect || a.FollowAppAutoDisconnect)),
            AppFollowWatchSummary = _appFollowWatchSummary,
            ServiceDetail = _serviceClient.QueryServiceRuntimeDetail(),
            DuplicateConflicts = SoftwareIdentityService.AnalyzeAndDeduplicateBindings(CloneStateForRead(state)).Conflicts,
            ExternalTunConflict = _cachedExternalTun,
            ExternalProxyConflict = _cachedExternalProxy,
            ExternalProxyStale = _cachedExternalProxyStale
        });
    }

    // ==================== 内部辅助 ====================

    private bool IsEngineLive() => IsKernelActuallyRunning || _phase is ConnectionPhase.Connected or ConnectionPhase.PartiallyAvailable or ConnectionPhase.LimitedCoverage;

    private async Task<OperationResult> CompileAndReloadLockedAsync(V7PersistedState state, CancellationToken ct)
    {
        int mixed = EffectiveMixedPort > 0 ? EffectiveMixedPort : state.Preferences.MixedPort;
        int ctrl = EffectiveControllerPort > 0 ? EffectiveControllerPort : state.Preferences.ControllerPort;
        int probe = EffectiveProbePort > 0 ? EffectiveProbePort : state.Preferences.ProbePort;
        var prevProbeMap = _activeCompiled?.VerifiedProbePorts;
        var owned = prevProbeMap?.Values.ToHashSet();

        var tree = SoftwareIdentityService.CaptureProcessTreeSnapshotSafe();
        var arb = SoftwareIdentityService.ArbitrateRuntimeChildProcesses(state, tree);
        var compiled = MultiSourceCompiler.Compile(
            state, id => _baseStore.LoadProfileYaml(id),
            _kernel.ControllerSecret, mixed, ctrl, probe, _tunActuallyActive, owned, prevProbeMap, runtimeArbitration: arb);
        if (!compiled.Ok) return OperationResult.Fail("配置编译失败", compiled.Error);

        var reload = await _kernel.HotReloadAsync(compiled.Yaml, _mihomo, ct, allowExternalServiceKernel: _serviceKernelActive).ConfigureAwait(false);
        if (!reload.Ok) return reload;

        _activeCompiled = compiled;
        _latestArbitrationSnapshot = arb;
        _lastArbitrationSignature = arb.Signature;
        SyncRouteHealthToState(state, compiled);

        if (_phase is ConnectionPhase.Connected or ConnectionPhase.PartiallyAvailable or ConnectionPhase.LimitedCoverage)
        {
            bool hasPaused = compiled.PausedAppCount > 0 || compiled.RouteHealth.Values.Any(h => h.Paused);
            _phase = hasPaused ? ConnectionPhase.PartiallyAvailable
                : (_activeTakeover == TakeoverMode.EnhancedService ? ConnectionPhase.Connected : ConnectionPhase.LimitedCoverage);
        }
        return OperationResult.Success("配置已生效");
    }

    private async Task ForceRoutePausedInKernelLockedAsync(V7PersistedState state, RouteProfile pausedRoute, CancellationToken ct)
    {
        var origEnabled = pausedRoute.Enabled;
        pausedRoute.Enabled = false; // 临时以暂停态重编使受保护应用立刻进入 REJECT，同时在模型中保留 Enabled 语义
        var res = await CompileAndReloadLockedAsync(state, ct).ConfigureAwait(false);
        pausedRoute.Enabled = origEnabled;
        if (res.Ok)
        {
            pausedRoute.RuntimeHealthState = "Paused";
            _phase = ConnectionPhase.PartiallyAvailable;
        }
    }

    private async Task RollbackStartLockedAsync(bool usedService)
    {
        StopRealtimeStreams();
        _sysProxy.Disable();
        _kernel.Stop();
        if (usedService || _serviceKernelActive)
            await _serviceClient.SendCommandAsync(new ServiceCommandRequest { Command = "stop" }, 1500, CancellationToken.None).ConfigureAwait(false);
        ClearServiceKernelSessionState();
        TryDeleteRuntimeConfigQuietly();
        _tunActuallyActive = false;
        _activeCompiled = null;
        _recentAppObservations.Clear();
    }

    /// <summary>构建每个软件独占的 PP_ROUTE_* 策略组映射（多软件共用同一线路时不计入独占，避免跨软件误计）。</summary>
    private Dictionary<string, string> BuildExclusiveGroupByAppId(V7PersistedState state)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (_activeCompiled == null) return map;

        var routeRefCounts = state.AppBindings
            .Where(a => a.Enabled && !a.DirectOverride && !string.IsNullOrWhiteSpace(a.RouteId))
            .GroupBy(a => a.RouteId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        foreach (var app in state.AppBindings.Where(a => a.Enabled && !a.DirectOverride && !string.IsNullOrWhiteSpace(a.RouteId)))
        {
            if (routeRefCounts.TryGetValue(app.RouteId, out var cnt) && cnt == 1 &&
                _activeCompiled.RouteHealth.TryGetValue(app.RouteId, out var rh) &&
                !string.IsNullOrEmpty(rh.GroupName))
            {
                map[app.Id] = rh.GroupName;
            }
        }
        return map;
    }

    /// <summary>记录真实活跃连接对应的软件最近观测（供短连接关闭后如实显示近期已观测时间，绝不凭空虚报）。</summary>
    internal void RecordRecentAppObservationsFromConnections(V7PersistedState state, IReadOnlyList<LiveConnectionItem> conns)
    {
        if (conns.Count == 0 || state.AppBindings.Count == 0) return;
        var exclusiveGroups = BuildExclusiveGroupByAppId(state);
        var nowUtc = DateTime.UtcNow;

        foreach (var app in state.AppBindings.Where(a => a.Enabled))
        {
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
            exclusiveGroups.TryGetValue(app.Id, out var exGrp);

            var hitChains = new List<string>();
            foreach (var c in conns)
            {
                var cp = WindowsAppDiscoveryService.NormalizeWinPath(c.ProcessPath);
                bool matched = (!string.IsNullOrEmpty(cp) && paths.Contains(cp)) ||
                               (!string.IsNullOrEmpty(rootPrefix) && !string.IsNullOrEmpty(cp) && cp.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)) ||
                               (!string.IsNullOrEmpty(exGrp) && c.Chains.Any(ch => string.Equals(ch, exGrp, StringComparison.OrdinalIgnoreCase)));
                if (!matched) continue;
                var first = c.Chains.FirstOrDefault();
                if (!string.IsNullOrEmpty(first) && !hitChains.Contains(first, StringComparer.OrdinalIgnoreCase))
                    hitChains.Add(first);
            }

            if (hitChains.Count > 0)
                _recentAppObservations[app.Id] = (string.Join(" / ", hitChains.Take(3)), nowUtc);
        }
    }

    private async Task StopCoreInsideLockAsync()
    {
        StopRealtimeStreams();
        _sysProxy.Disable();
        _kernel.Stop();
        if (_serviceKernelActive)
            await _serviceClient.SendCommandAsync(new ServiceCommandRequest { Command = "stop" }, 1500, CancellationToken.None).ConfigureAwait(false);
        ClearServiceKernelSessionState();
        TryDeleteRuntimeConfigQuietly();
        _tunActuallyActive = false;
        _activeCompiled = null;
    }

    private void ClearServiceKernelSessionState()
    {
        _serviceKernelActive = false;
        _serviceKernelPid = 0;
        _serviceCoreVersion = "";
        _sessionMixedPort = 0;
        _sessionControllerPort = 0;
        _sessionProbePort = 0;
        _serviceWatchdogMissCount = 0;
    }

    private void RefreshExternalEnvConflictCacheIfNeeded(int ownMixedPort, bool force = false)
    {
        if (_dryRunNoHostMutation) return;
        if (!force && (DateTime.UtcNow - _lastEnvCheckAtUtc).TotalSeconds < 6) return;
        _lastEnvCheckAtUtc = DateTime.UtcNow;
        try
        {
            _cachedExternalTun = WindowsTunElevationService.DetectConflictingThirdPartyTunAdapter(IsKernelActuallyRunning) ?? "";
            var ep = WindowsTunElevationService.DetectExternalSystemProxyConflict(ownMixedPort);
            _cachedExternalProxy = ep.HasConflict ? ep.Summary : "";
            _cachedExternalProxyStale = ep.HasConflict && !ep.IsReachable;
        }
        catch { }
    }

    /// <summary>用户显式授权清理崩溃残留的失效系统代理（二次复核端口不可达才允许清理，绝不误伤运行中的外部客户端）。</summary>
    public Task<OperationResult> ClearStaleExternalSystemProxyAsync(CancellationToken ct = default)
    {
        var res = WindowsTunElevationService.ClearStaleExternalSystemProxyIfUnreachable(EffectiveMixedPort);
        RefreshExternalEnvConflictCacheIfNeeded(EffectiveMixedPort, force: true);
        if (res.Ok)
        {
            var st = _v7Store.Load();
            AppendActivity(st, "success", "connection", res.Message);
            _v7Store.Save(st);
            if (_lastCoreError.Contains("残留系统代理", StringComparison.Ordinal))
                _lastCoreError = "";
        }
        StateChanged?.Invoke();
        return Task.FromResult(res);
    }

    /// <summary>
    /// 统一校验并修正所有非锁定线路的 CurrentNodeId（消除指向公告假节点或已被订阅删除的陈旧节点导致的 UI/内核脱节）。
    /// </summary>
    private static int SanitizeRoutesCurrentNodeInPlace(V7PersistedState state)
    {
        int fixedCount = 0;
        var enabledSourcesById = state.Sources.Where(s => s.Enabled).ToDictionary(s => s.Id, StringComparer.OrdinalIgnoreCase);

        foreach (var route in state.Routes)
        {
            if (route.IsFixedExit || route.SwitchMode == AutoSwitchMode.Locked || route.PoolMode == CandidatePoolMode.ManualLock)
                continue;

            var allowedNodes = route.AllowedSourceIds
                .Where(sid => enabledSourcesById.ContainsKey(sid))
                .SelectMany(sid => enabledSourcesById[sid].Nodes)
                .ToList();
            if (allowedNodes.Count == 0) continue;

            var cur = !string.IsNullOrEmpty(route.CurrentNodeId)
                ? allowedNodes.FirstOrDefault(n => string.Equals(n.NodeId, route.CurrentNodeId, StringComparison.OrdinalIgnoreCase))
                : null;
            bool isInvalid = cur == null || RegionClassifier.IsInformationalBannerNode(cur.DisplayName);
            if (!isInvalid) continue;

            var allowedRegions = route.RegionMode == RegionConstraintMode.SpecificRegions
                ? new HashSet<string>(route.AllowedRegions.Select(RegionClassifier.NormalizeCode).Where(x => !string.IsNullOrEmpty(x)), StringComparer.OrdinalIgnoreCase)
                : null;

            var replacement = allowedNodes.FirstOrDefault(n =>
                                  n.Alive &&
                                  !RegionClassifier.IsInformationalBannerNode(n.DisplayName) &&
                                  (allowedRegions == null || allowedRegions.Contains(RegionClassifier.NormalizeCode(n.EffectiveRegionCode))))
                              ?? allowedNodes.FirstOrDefault(n => !RegionClassifier.IsInformationalBannerNode(n.DisplayName));

            if (replacement != null && !string.Equals(route.CurrentNodeId, replacement.NodeId, StringComparison.OrdinalIgnoreCase))
            {
                route.CurrentNodeId = replacement.NodeId;
                fixedCount++;
            }
        }
        return fixedCount;
    }

    private void TryDeleteRuntimeConfigQuietly()
    {
        try
        {
            var path = _kernel.RuntimeConfigPath;
            if (File.Exists(path)) File.Delete(path);
        }
        catch { }
    }

    private int SyncUpgradedAppBindingsInPlace(V7PersistedState state)
    {
        int upgraded = 0;
        try
        {
            var livePaths = SoftwareIdentityService.CaptureRunningExePathsSafe();
            foreach (var app in state.AppBindings)
            {
                if (_softwareService.RefreshBindingForUpgradeIfNeeded(app, livePaths))
                    upgraded++;
            }
        }
        catch { }
        return upgraded;
    }

    private void SyncRouteHealthToState(V7PersistedState state, MultiSourceCompileResult compiled)
    {
        foreach (var r in state.Routes)
        {
            if (compiled.RouteHealth.TryGetValue(r.Id, out var h))
            {
                r.RuntimeHealthState = h.Healthy ? "Healthy" : (h.Paused ? "Paused" : "Fault");
                r.RuntimeHealthReason = h.Reason;
                r.AssignedProbePort = h.AssignedProbePort;
            }
        }
    }

    private void RecomputeIdlePhase(V7PersistedState state)
    {
        if (IsEngineLive()) return;
        bool hasSource = state.Sources.Any(s => s.Enabled);
        bool hasApps = state.AppBindings.Any(a => a.Enabled);
        bool hasDefaultTarget = !string.IsNullOrWhiteSpace(state.Preferences.DefaultRemainingSourceId) ||
                                !string.IsNullOrWhiteSpace(state.Preferences.DefaultRemainingRouteId) ||
                                state.Preferences.ScopeMode is ScopeMode.SubscriptionRules or ScopeMode.ProxyAllRemaining or ScopeMode.DirectAllRemaining;
        _phase = (!hasSource || (state.Preferences.ScopeMode == ScopeMode.SelectedAppsOnly && !hasApps && !hasDefaultTarget))
            ? ConnectionPhase.NotConfigured
            : ConnectionPhase.Disconnected;
    }

    private static AppSettings BuildPortSettings(V7Preferences p) => new()
    {
        MixedPort = p.MixedPort,
        ControllerPort = p.ControllerPort,
        ProbePort = p.ProbePort
    };

    private static void AppendActivity(V7PersistedState state, string level, string category, string title, string detail = "", string? routeId = null, string? appId = null, string? undoSwitchId = null)
    {
        state.Activities.Insert(0, new ActivityEventRecord
        {
            Level = level,
            Category = category,
            Title = title,
            Detail = detail,
            RouteId = routeId,
            AppId = appId,
            UndoSwitchId = undoSwitchId
        });
        if (state.Activities.Count > 120)
            state.Activities.RemoveRange(120, state.Activities.Count - 120);
    }

    private static string FormatRouteRegionLabel(RouteProfile r) => r.RegionMode switch
    {
        RegionConstraintMode.Any => "不限地区",
        RegionConstraintMode.SameAsAnchor => $"同区 ({RegionClassifier.GetDisplayName(r.AnchorRegionCode)})",
        _ => r.AllowedRegions.Count > 0 ? string.Join("、", r.AllowedRegions.Select(RegionClassifier.GetDisplayName)) : "未指定地区"
    };

    private static string FormatSwitchModeLabel(AutoSwitchMode m) => m switch
    {
        AutoSwitchMode.Locked => "锁定出口",
        AutoSwitchMode.FaultOnly => "故障时切换",
        _ => "持续变慢也切换"
    };

    private void StartBackgroundSchedulers()
    {
        _schedulerCts = new CancellationTokenSource();
        var ct = _schedulerCts.Token;
        _ = Task.Run(async () =>
        {
            int tick = 0;
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
                    tick++;
                    var st = _v7Store.Load();
                    // 1. 定时暂停到期自动恢复
                    if (st.Preferences.PauseNormalRoutesActive && st.Preferences.PauseUntilUtc.HasValue && st.Preferences.PauseUntilUtc.Value <= DateTime.UtcNow)
                    {
                        await ResumeNormalRoutesAsync(ct).ConfigureAwait(false);
                    }
                    // 2. 任意软件随开随关守望 + MSIX 升级换目录检测
                    await RunFollowWatchAndUpgradeCheckTickAsync(ct).ConfigureAwait(false);
                    // 2.5 受控服务托管内核看门狗（防止服务内核意外崩溃后桌面端继续显示假绿已连接）
                    if (_serviceKernelActive)
                    {
                        var stResp = await _serviceClient.SendCommandAsync(new ServiceCommandRequest { Command = "status" }, 1500, ct).ConfigureAwait(false);
                        var (vOk, _) = await _mihomo.GetVersionAsync(ct).ConfigureAwait(false);
                        if (stResp.Ok && stResp.KernelRunning && vOk)
                        {
                            _serviceWatchdogMissCount = 0;
                        }
                        else if (++_serviceWatchdogMissCount >= 2)
                        {
                            await _opLock.WaitAsync(ct).ConfigureAwait(false);
                            try
                            {
                                if (_serviceKernelActive)
                                {
                                    StopRealtimeStreams();
                                    ClearServiceKernelSessionState();
                                    TryDeleteRuntimeConfigQuietly();
                                    _tunActuallyActive = false;
                                    _activeCompiled = null;
                                    _upSpeed = 0;
                                    _downSpeed = 0;
                                    _activeConnCount = 0;
                                    _phase = ConnectionPhase.Disconnected;
                                    _lastCoreError = "受控服务托管内核已意外停止，已同步回收连接状态。";
                                    var latest = _v7Store.Load();
                                    AppendActivity(latest, "error", "fault", "受控服务托管内核意外停止", _lastCoreError);
                                    _v7Store.Save(latest);
                                    StateChanged?.Invoke();
                                }
                            }
                            finally { _opLock.Release(); }
                        }
                    }
                    // 3. 订阅定时自动更新（每 3 轮 = 30 秒检查一次）
                    if (tick % 3 == 0)
                    {
                        foreach (var s in st.Sources.Where(x => x.Enabled && x.AutoUpdateHours > 0 && !string.IsNullOrWhiteSpace(x.SourceUrl)))
                        {
                            if ((DateTime.UtcNow - s.LastUpdatedAtUtc) >= TimeSpan.FromHours(s.AutoUpdateHours))
                                await RefreshSourceAsync(s.Id, ct).ConfigureAwait(false);
                        }
                    }
                }
                catch (OperationCanceledException) { break; }
                catch { }
            }
        }, ct);
    }

    private void StartRealtimeStreams()
    {
        StopRealtimeStreams();
        var cts = new CancellationTokenSource();
        _streamCts = cts;
        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested && IsKernelActuallyRunning)
            {
                try
                {
                    await _mihomo.StreamTrafficAsync((up, down) =>
                    {
                        _upSpeed = up;
                        _downSpeed = down;
                        TrafficUpdated?.Invoke(up, down);
                    }, cts.Token).ConfigureAwait(false);
                }
                catch { }
                if (!cts.IsCancellationRequested)
                    try { await Task.Delay(1500, cts.Token).ConfigureAwait(false); } catch { break; }
            }
        }, cts.Token);
    }

    private void StopRealtimeStreams()
    {
        _autoMonitor.StopAndInvalidate();
        var old = Interlocked.Exchange(ref _streamCts, null);
        if (old != null) { try { old.Cancel(); old.Dispose(); } catch { } }
    }

    private static void ApplyWindowsStartupRegistry(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
            if (key == null) return;
            if (enable)
            {
                var exe = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName ?? "";
                if (!string.IsNullOrWhiteSpace(exe)) key.SetValue("ProxyPickerNext", $"\"{exe}\" --minimized", RegistryValueKind.String);
            }
            else
            {
                key.DeleteValue("ProxyPickerNext", throwOnMissingValue: false);
            }
        }
        catch { }
    }

    public void Dispose()
    {
        try { _schedulerCts?.Cancel(); _schedulerCts?.Dispose(); } catch { }
        StopRealtimeStreams();
        _autoMonitor.Dispose();
        if (_kernel.IsRunning)
        {
            _sysProxy.Disable();
            _kernel.Stop();
        }
        if (_serviceKernelActive)
        {
            try { _serviceClient.SendCommandAsync(new ServiceCommandRequest { Command = "stop" }, 1200, CancellationToken.None).GetAwaiter().GetResult(); } catch { }
            ClearServiceKernelSessionState();
            TryDeleteRuntimeConfigQuietly();
        }
        _kernel.Dispose();
        _ipQuality.Dispose();
        _opLock.Dispose();
    }
}
