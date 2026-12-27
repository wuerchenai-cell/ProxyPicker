using System.Collections.Concurrent;
using Microsoft.Win32;
using ProxyPicker.Core.Apps;
using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Engine;
using ProxyPicker.Core.Intelligence;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Network;
using ProxyPicker.Core.Profiles;
using ProxyPicker.Core.Storage;

namespace ProxyPicker.Core;

/// <summary>
/// ProxyPicker Next 6.0 独立客户端总控编排器（架构级全面整改版）：
/// - 单一不可变运行态 _activeCompiled + 单调代次 _configGeneration（根治 P0-04/P1-05）；
/// - 全部变更遵循「构造候选 → 预检 → 热载/重绑 → 回读确认 → 落盘 + 留存完好快照」，失败全回滚（根治 P0-06/P0-07/P1-13）；
/// - 严格固定 IP 保护规则层与独立白名单编译（根治 P0-01/P0-02）；
/// - 子内核意外崩溃自动安全释放系统代理租约（根治 P1-03）；
/// - 订阅下载与出口探测全部采用非阻塞异步 + CAS 合并 + 删除校验（根治 P1-04/P1-05/P1-08）；
/// - 主题/打码/收藏/节点收藏走局部原子命令，绝不覆盖托盘模式或无故写自启注册表（根治 P1-12/P1-15）；
/// - 内置订阅定时自动更新、生效规则检查器与 AES-256-GCM 加密迁移包恢复（补齐 P2-05/P2-06/P2-07）。
/// </summary>
public sealed class ProxyEngineController : IDisposable
{
    private readonly ConfigStore _store;
    private readonly ManagedMihomoService _kernel;
    private readonly MihomoClient _mihomo;
    private readonly WindowsSystemProxyService _sysProxy;
    private readonly WindowsAppDiscoveryService _appDiscovery;
    private readonly IpQualityService _ipQuality;

    private readonly SemaphoreSlim _opLock = new(1, 1);
    private readonly ConcurrentDictionary<string, long> _latestProbeSeq = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<int, CancellationToken, Task<IpProbeResult>> _probeExecutor;
    private readonly Action<bool> _startupWriter;

    private CancellationTokenSource? _streamCts;
    private CancellationTokenSource? _schedulerCts;

    private long _configGeneration;
    private CompiledRuntimeConfig? _activeCompiled;

    private long _lastUpSpeed;
    private long _lastDownSpeed;
    private long _totalUpload;
    private long _totalDownload;
    private int _activeConnCount;
    private bool _tunActuallyActive;
    private string _actualKernelMode = "rule";
    private string _lastCoreError = "";
    private string _storageWarning = "";
    private bool _storageCorrupted;
    private List<string> _lastWarnings = new();
    private List<string> _lastManagedNotices = new();
    private string _primaryGroupName = "";
    private string _primaryNodeName = "";
    private int _primaryNodeDelayMs = -1;
    private string _globalNodeName = "";

    public event Action<long, long>? TrafficUpdated;
    public event Action<KernelLogItem>? LogReceived;
    public event Action? StateChanged;

    public ConfigStore Store => _store;
    public ManagedMihomoService Kernel => _kernel;
    public WindowsAppDiscoveryService AppDiscovery => _appDiscovery;
    public WindowsSystemProxyService SystemProxy => _sysProxy;
    public CompiledRuntimeConfig? ActiveCompiledConfig => _activeCompiled;

    public ProxyEngineController(
        string? customDataDir = null,
        string? customRuntimeDir = null,
        Func<string, string>? iconProvider = null,
        bool dryRunNoHostMutation = false,
        ISystemProxyRegistryBackend? customProxyRegistry = null,
        Func<int, CancellationToken, Task<IpProbeResult>>? customProbeExecutor = null,
        Action<bool>? customStartupWriter = null)
    {
        _store = new ConfigStore(customDataDir);
        _kernel = new ManagedMihomoService(_store, customRuntimeDir);
        _mihomo = new MihomoClient();
        _sysProxy = new WindowsSystemProxyService(_store, dryRunNoHostMutation, customProxyRegistry);
        _appDiscovery = new WindowsAppDiscoveryService(iconProvider);
        _ipQuality = new IpQualityService(_kernel.ResolveGeoDirectory());
        _probeExecutor = customProbeExecutor ?? ((port, ct) => _ipQuality.ProbeExitAsync(port, ct));
        _startupWriter = customStartupWriter ?? ApplyWindowsStartupRegistry;

        _kernel.LogReceived += entry => LogReceived?.Invoke(entry);
        _kernel.UnexpectedExited += OnKernelUnexpectedExited;
        StartAutoUpdateScheduler();
    }

    private void OnKernelUnexpectedExited(int exitCode, string errDetail)
    {
        // 根治 P1-03：子内核意外死亡，立即异步释放我们持有的系统代理租约、清空过时速率和出口并送达错误
        _ = Task.Run(async () =>
        {
            await _opLock.WaitAsync().ConfigureAwait(false);
            try
            {
                StopRealtimeStreams();
                var rel = _sysProxy.Disable();
                _tunActuallyActive = false;
                _activeCompiled = null;
                _lastUpSpeed = 0;
                _lastDownSpeed = 0;
                _activeConnCount = 0;
                _lastCoreError = $"内置 Mihomo 内核意外退出 (退出码 {exitCode})。{rel.Message}" +
                                 (string.IsNullOrWhiteSpace(errDetail) ? "" : $"\n{errDetail}");
                StateChanged?.Invoke();
            }
            finally { _opLock.Release(); }
        });
    }

    /// <summary>软件启动初始化：崩溃自愈旧系统代理，验证配置完整性，按偏好决定是否拉起内核。</summary>
    public async Task<OperationResult> InitializeAsync(bool forceEnableTun = false, CancellationToken ct = default)
    {
        var healMsg = _sysProxy.RecoverCrashLeaseIfNeeded();
        if (!string.IsNullOrEmpty(healMsg))
            _kernel.AppendLog("warning", "network", healMsg);

        // 预热免 UAC 提权任务缓存（异步非阻塞）
        _ = WindowsTunElevationService.IsElevatedTaskInstalledCached();

        var (settings, stState) = _store.LoadSettingsWithState();
        if (!CheckStorageIntegrity(out var storageErr))
        {
            StateChanged?.Invoke();
            return OperationResult.Fail("配置文件损坏，已阻止自动启动或接管网络", storageErr);
        }

        if (forceEnableTun)
        {
            settings.TunEnabledDesired = true;
            _store.SaveSettings(settings);
        }

        // 根治 P1-01：无订阅时首次打开绝不擅自接管系统代理！
        bool hasActiveProfile = !string.IsNullOrWhiteSpace(settings.ActiveProfileId) &&
                                !string.IsNullOrWhiteSpace(_store.LoadProfileYaml(settings.ActiveProfileId));

        if (settings.AutoStartCoreOnLaunch || forceEnableTun)
        {
            bool wantTun = (settings.TunEnabledDesired || forceEnableTun) && WindowsTunElevationService.IsCurrentProcessAdmin();
            bool wantSysProxy = hasActiveProfile && settings.AutoEnableSystemProxyOnStart && !wantTun;
            return await StartCoreAsync(enableSystemProxy: wantSysProxy, enableTun: wantTun, ct: ct).ConfigureAwait(false);
        }

        return OperationResult.Success(hasActiveProfile
            ? "已就绪（当前处于停止状态，点击「启动内核」开始运行）"
            : "首次使用：请先导入一份订阅，预检通过后再决定何时开启接管");
    }

    /// <summary>
    /// 启动内置 Mihomo 内核（根治 P0-07 与 P1-01）：
    /// - 若配置文件损坏且无完好快照，严格拒绝以空规则启动接管；
    /// - 严格尊重 AutoEnableSystemProxyOnStart，绝不再强行把关闭偏好覆写为开启；
    /// - 接管失败绝不谎称“已接管”。
    /// </summary>
    public async Task<OperationResult> StartCoreAsync(bool? enableSystemProxy = null, bool? enableTun = null, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!CheckStorageIntegrity(out var storageErr))
            {
                _lastCoreError = storageErr;
                StateChanged?.Invoke();
                return OperationResult.Fail("检测到关键配置文件损坏，已阻止启动以防受保护流量泄漏", storageErr);
            }

            var settings = _store.LoadSettings();
            var rules = _store.LoadAppRules();
            var fixedIps = _store.LoadFixedIps();
            var rawYaml = !string.IsNullOrWhiteSpace(settings.ActiveProfileId)
                ? _store.LoadProfileYaml(settings.ActiveProfileId)
                : "";

            bool wantTun = enableTun ?? settings.TunEnabledDesired;
            if (wantTun && !WindowsTunElevationService.IsCurrentProcessAdmin())
            {
                wantTun = false;
                _kernel.AppendLog("warning", "tun", "当前为标准用户权限，无法开启 TUN；已仅以非 TUN 模式启动。");
            }

            var portAlloc = _kernel.AllocatePortsStrict(settings, forceReallocate: false);
            if (!portAlloc.Ok)
                return OperationResult.Fail("分配内核端口失败", portAlloc.Error);

            var compiled = RuntimeConfigCompiler.Compile(
                rawYaml, settings, rules, fixedIps,
                _kernel.ControllerSecret,
                portAlloc.MixedPort, portAlloc.ControllerPort, portAlloc.ProbePort,
                wantTun);

            if (!compiled.Ok)
            {
                _lastCoreError = compiled.Error;
                StateChanged?.Invoke();
                return OperationResult.Fail("配置编译未通过", compiled.Error);
            }

            var startRes = await _kernel.StartAsync(compiled.Yaml, portAlloc.MixedPort, portAlloc.ControllerPort, portAlloc.ProbePort, _mihomo, ct).ConfigureAwait(false);
            if (!startRes.Ok)
            {
                _lastCoreError = string.IsNullOrWhiteSpace(startRes.Detail) ? startRes.Message : $"{startRes.Message}\n{startRes.Detail}";
                StateChanged?.Invoke();
                return startRes;
            }

            CommitActiveCompiledLocked(compiled, wantTun);
            _lastCoreError = "";
            _store.CommitLastKnownGoodSnapshot();

            // 根治 P1-01：严格尊重显式参数或用户保存的偏好（且无订阅时默认不自动接管系统代理）
            bool hasSub = !string.IsNullOrWhiteSpace(rawYaml);
            bool wantSysProxy = enableSystemProxy ?? (hasSub && settings.AutoEnableSystemProxyOnStart && !wantTun);
            bool sysProxySucceeded = false;
            string takeoverWarning = "";

            if (wantTun)
            {
                // 系统代理与 TUN 保持清晰互斥，避免双接管状态混淆
                _sysProxy.Disable();
            }
            else if (wantSysProxy)
            {
                var sp = _sysProxy.Enable(portAlloc.MixedPort, settings.SystemProxyBypass);
                sysProxySucceeded = sp.Ok;
                if (!sp.Ok)
                {
                    takeoverWarning = sp.Message;
                    _lastWarnings.Add(sp.Message);
                }
            }

            StartRealtimeStreams();
            await RefreshLiveKernelStateLockedAsync(settings, ct).ConfigureAwait(false);
            StateChanged?.Invoke();

            string suffix = _tunActuallyActive
                ? "（TUN 虚拟网卡已接管）"
                : (sysProxySucceeded
                    ? $"（系统代理已开启 127.0.0.1:{portAlloc.MixedPort}）"
                    : (!string.IsNullOrEmpty(takeoverWarning)
                        ? $"（仅本地端口 :{portAlloc.MixedPort}；系统代理未生效：{takeoverWarning}）"
                        : $"（仅本地端口 127.0.0.1:{portAlloc.MixedPort} 监听，未接管系统代理）"));
            return OperationResult.Success($"代理内核已启动 {suffix}", await BuildStatusSnapshotLockedAsync(ct).ConfigureAwait(false));
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>停止内核并安全释放仅由本程序持有的系统代理租约。</summary>
    public async Task<OperationResult> StopCoreAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            StopRealtimeStreams();
            var rel = _sysProxy.Disable();
            _kernel.Stop();
            _tunActuallyActive = false;
            _activeCompiled = null;
            _configGeneration++;
            _lastUpSpeed = 0;
            _lastDownSpeed = 0;
            _activeConnCount = 0;
            StateChanged?.Invoke();
            return OperationResult.Success(
                rel.Ok ? "内核已停止，系统代理租约已安全处理" : $"内核已停止，但系统代理恢复异常：{rel.Message}",
                await BuildStatusSnapshotLockedAsync(ct).ConfigureAwait(false));
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>
    /// 切换路由模式（规则 / 全局 / 直连），彻底根治 P0-01 与 P1-09：
    /// - 当存在受保护的固定 IP 应用且 ProtectFixedIpInGlobalMode=true 时，通过内核规则保护层编译热载，绝不让 Global/Direct 绕过固定 IP 阻断或出口！
    /// - 若切至 Global/Direct 时白名单处于开启状态，自动告知白名单仅在规则模式下生效。
    /// </summary>
    public async Task<OperationResult> SetRoutingModeAsync(RoutingMode mode, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            var candidate = settings.Clone();
            candidate.RoutingMode = mode;
            candidate.Revision++;

            var rules = _store.LoadAppRules();
            var fixedIps = _store.LoadFixedIps();
            bool hasFixedProtection = candidate.ProtectFixedIpInGlobalMode &&
                                      rules.Any(r => r.Enabled && r.Policy == AppRoutingPolicy.FixedIp);

            if (_kernel.IsRunning)
            {
                // 只要当前或目标涉及受保护规则层，必须重新编译并热重载，而不是单纯 PATCH mode 跳过规则！
                bool needCompileReload = hasFixedProtection || (_activeCompiled?.ProtectedRuleGuardActive == true);
                if (needCompileReload)
                {
                    var reloadRes = await TryCompileAndReloadCandidateLockedAsync(candidate, rules, fixedIps, null, _tunActuallyActive, ct).ConfigureAwait(false);
                    if (!reloadRes.Ok) return reloadRes;
                }
                else
                {
                    var patchRes = await _mihomo.PatchModeAsync(mode, ct).ConfigureAwait(false);
                    if (!patchRes.Ok) return patchRes;
                    _actualKernelMode = mode switch { RoutingMode.Global => "global", RoutingMode.Direct => "direct", _ => "rule" };
                }
            }

            _store.SaveSettings(candidate);
            _store.CommitLastKnownGoodSnapshot();
            if (_kernel.IsRunning)
                await RefreshLiveKernelStateLockedAsync(candidate, ct).ConfigureAwait(false);
            StateChanged?.Invoke();

            string label = mode switch { RoutingMode.Global => "全局模式", RoutingMode.Direct => "直连模式", _ => "规则模式" };
            string extra = hasFixedProtection && mode != RoutingMode.Rule
                ? "（固定 IP 保护层继续生效，受保护应用不会被跳过）"
                : "";
            return OperationResult.Success($"已切换至{label}{extra}", await BuildStatusSnapshotLockedAsync(ct).ConfigureAwait(false));
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>切换「白名单模式（仅代理已选应用，其余一律直连）」（根治 P0-02）。</summary>
    public async Task<OperationResult> SetWhitelistModeAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            if (enabled && settings.RoutingMode != RoutingMode.Rule)
            {
                return OperationResult.Fail("白名单模式仅在「规则模式」下生效，请先切换回规则模式。");
            }

            var candidate = settings.Clone();
            candidate.WhitelistMode = enabled;
            candidate.Revision++;

            if (_kernel.IsRunning)
            {
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    candidate, _store.LoadAppRules(), _store.LoadFixedIps(), null, _tunActuallyActive, ct).ConfigureAwait(false);
                if (!reload.Ok) return reload;
            }

            _store.SaveSettings(candidate);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();
            return OperationResult.Success(enabled
                ? "已开启白名单模式：仅勾选的应用走代理/固定 IP，未选应用全部直连（不走订阅规则）"
                : "已切回标准规则模式：按订阅规则自动分流国内外流量");
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>一键开关系统代理（与 TUN 保持清晰互斥，避免双接管冲突）。</summary>
    public async Task<OperationResult> SetSystemProxyAsync(bool enabled, CancellationToken ct = default)
    {
        if (enabled && !_kernel.IsRunning)
        {
            return await StartCoreAsync(enableSystemProxy: true, enableTun: false, ct: ct).ConfigureAwait(false);
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            if (enabled && _tunActuallyActive)
            {
                // 开启系统代理时先平滑关闭 TUN，保持单一清晰接管源
                var candidate = settings.Clone();
                candidate.TunEnabledDesired = false;
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    candidate, _store.LoadAppRules(), _store.LoadFixedIps(), null, false, ct).ConfigureAwait(false);
                if (!reload.Ok) return reload;
                _tunActuallyActive = false;
                _store.SaveSettings(candidate);
            }

            OperationResult res = enabled
                ? _sysProxy.Enable(_kernel.ActiveMixedPort, settings.SystemProxyBypass)
                : _sysProxy.Disable();
            StateChanged?.Invoke();
            return res;
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>一键开关 TUN 虚拟网卡模式（开启 TUN 时自动释放系统代理，实现清晰互斥；非管理员返回一键提权标记）。</summary>
    public async Task<OperationResult> SetTunEnabledAsync(bool enabled, CancellationToken ct = default)
    {
        if (enabled && !WindowsTunElevationService.IsCurrentProcessAdmin())
        {
            return new OperationResult
            {
                Ok = false,
                Message = "开启 TUN 虚拟网卡需要管理员权限",
                Detail = "点击确认即可立即以管理员身份重启并自动开启 TUN 网卡。",
                Data = new { needElevation = true }
            };
        }

        if (enabled && !_kernel.IsRunning)
        {
            var st = _store.LoadSettings();
            st.TunEnabledDesired = true;
            _store.SaveSettings(st);
            return await StartCoreAsync(enableSystemProxy: false, enableTun: true, ct: ct).ConfigureAwait(false);
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            var candidate = settings.Clone();
            candidate.TunEnabledDesired = enabled;
            candidate.Revision++;

            if (_kernel.IsRunning)
            {
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    candidate, _store.LoadAppRules(), _store.LoadFixedIps(), null, enabled, ct).ConfigureAwait(false);
                if (!reload.Ok) return reload;

                // 回读内核真实 TUN 状态确认
                var (_, _, liveTun) = await _mihomo.GetLiveConfigsAsync(ct).ConfigureAwait(false);
                _tunActuallyActive = enabled && liveTun;
                if (enabled) _sysProxy.Disable();
            }
            else
            {
                _tunActuallyActive = false;
            }

            _store.SaveSettings(candidate);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();
            return OperationResult.Success(enabled ? "TUN 虚拟网卡模式已开启（系统代理已自动解除）" : "TUN 虚拟网卡模式已关闭");
        }
        finally
        {
            _opLock.Release();
        }
    }

    public OperationResult RetryPendingLeaseRestore()
    {
        var res = _sysProxy.Disable();
        StateChanged?.Invoke();
        return res;
    }

    // ==================== 订阅管理（锁外下载 + CAS 原子合并，根治 P0-05 / P1-04 / P1-18） ====================

    public List<SubscriptionProfile> GetProfiles() => _store.LoadProfiles();

    public string GetProfileRawYaml(string profileId) => _store.LoadProfileYaml(profileId);

    public async Task<OperationResult> ImportSubscriptionFromUrlAsync(
        string url,
        string? customName = null,
        SubscriptionDownloadMode downloadMode = SubscriptionDownloadMode.Auto,
        string? userAgent = null,
        bool activateNow = true,
        int autoUpdateHours = 0,
        CancellationToken ct = default)
    {
        int corePort = _kernel.IsRunning ? _kernel.ActiveMixedPort : 0;
        var dl = await SubscriptionDownloader.DownloadAsync(url, downloadMode, userAgent, corePort, ct).ConfigureAwait(false);
        if (!dl.Ok) return OperationResult.Fail("下载订阅失败", dl.Error);

        var name = !string.IsNullOrWhiteSpace(customName) ? customName.Trim() : dl.SuggestedTitle;
        return await CommitImportedProfileAsync(
            existingProfileId: null,
            name: name,
            rawContent: dl.Body,
            sourceKind: ProfileSourceKind.Url,
            sourceUrl: url.Trim(),
            downloadMode: downloadMode,
            userAgent: string.IsNullOrWhiteSpace(userAgent) ? "clash-verge/v2.2.3" : userAgent.Trim(),
            autoUpdateHours: autoUpdateHours,
            dlMeta: dl,
            activateNow: activateNow,
            ct: ct).ConfigureAwait(false);
    }

    public async Task<OperationResult> ImportSubscriptionFromTextAsync(
        string name,
        string rawContent,
        ProfileSourceKind sourceKind = ProfileSourceKind.YamlText,
        bool activateNow = true,
        CancellationToken ct = default)
    {
        var finalName = string.IsNullOrWhiteSpace(name) ? $"本地配置 {DateTime.Now:MM-dd HH:mm}" : name.Trim();
        return await CommitImportedProfileAsync(
            existingProfileId: null,
            name: finalName,
            rawContent: rawContent,
            sourceKind: sourceKind,
            sourceUrl: "",
            downloadMode: SubscriptionDownloadMode.Auto,
            userAgent: "clash-verge/v2.2.3",
            autoUpdateHours: 0,
            dlMeta: null,
            activateNow: activateNow,
            ct: ct).ConfigureAwait(false);
    }

    public async Task<OperationResult> UpdateSubscriptionAsync(string profileId, CancellationToken ct = default)
    {
        SubscriptionProfile? snapshot;
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            snapshot = _store.LoadProfiles().FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
        }
        finally { _opLock.Release(); }

        if (snapshot == null) return OperationResult.Fail("未找到要更新的订阅");
        if (string.IsNullOrWhiteSpace(snapshot.SourceUrl)) return OperationResult.Fail("该配置为本地导入，没有远程订阅链接");

        // 锁外执行网络下载，不阻塞其他操作
        int corePort = _kernel.IsRunning ? _kernel.ActiveMixedPort : 0;
        var dl = await SubscriptionDownloader.DownloadAsync(
            snapshot.SourceUrl, snapshot.DownloadMode, snapshot.UserAgent, corePort, ct).ConfigureAwait(false);

        if (!dl.Ok)
        {
            // 根治 P1-04：重新在锁内读取最新 profiles.json 仅更新该条目的 LastError，绝不冲掉并发导入的新订阅，也不复活已删条目！
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var latest = _store.LoadProfiles();
                var cur = latest.FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
                if (cur != null)
                {
                    cur.LastAttemptAtUtc = DateTime.UtcNow;
                    cur.LastError = dl.Error;
                    _store.SaveProfiles(latest);
                }
            }
            finally { _opLock.Release(); }
            return OperationResult.Fail($"更新订阅「{snapshot.Name}」失败（旧配置完好保留）", dl.Error);
        }

        bool isActive = string.Equals(_store.LoadSettings().ActiveProfileId, snapshot.Id, StringComparison.OrdinalIgnoreCase);
        return await CommitImportedProfileAsync(
            existingProfileId: snapshot.Id,
            name: snapshot.Name,
            rawContent: dl.Body,
            sourceKind: snapshot.SourceKind,
            sourceUrl: snapshot.SourceUrl,
            downloadMode: snapshot.DownloadMode,
            userAgent: snapshot.UserAgent,
            autoUpdateHours: snapshot.AutoUpdateHours,
            dlMeta: dl,
            activateNow: isActive,
            ct: ct).ConfigureAwait(false);
    }

    public async Task<OperationResult> UpdateSubscriptionMetaAsync(string profileId, string name, int autoUpdateHours, SubscriptionDownloadMode dlMode, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var profiles = _store.LoadProfiles();
            var target = profiles.FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
            if (target == null) return OperationResult.Fail("订阅不存在");
            if (!string.IsNullOrWhiteSpace(name)) target.Name = name.Trim();
            target.AutoUpdateHours = Math.Clamp(autoUpdateHours, 0, 720);
            target.DownloadMode = dlMode;
            target.Revision++;
            _store.SaveProfiles(profiles);
            StateChanged?.Invoke();
            return OperationResult.Success($"已更新订阅「{target.Name}」设置");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> SaveProfileRawYamlAsync(string profileId, string editedYaml, CancellationToken ct = default)
    {
        var target = _store.LoadProfiles().FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
        if (target == null) return OperationResult.Fail("未找到对应配置");
        bool isActive = string.Equals(_store.LoadSettings().ActiveProfileId, target.Id, StringComparison.OrdinalIgnoreCase);
        return await CommitImportedProfileAsync(
            target.Id, target.Name, editedYaml, target.SourceKind, target.SourceUrl,
            target.DownloadMode, target.UserAgent, target.AutoUpdateHours, null, isActive, ct).ConfigureAwait(false);
    }

    public async Task<OperationResult> ActivateProfileAsync(string profileId, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var profiles = _store.LoadProfiles();
            var target = profiles.FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
            if (target == null) return OperationResult.Fail("订阅不存在");

            var candidate = _store.LoadSettings().Clone();
            candidate.ActiveProfileId = target.Id;
            candidate.Revision++;

            if (_kernel.IsRunning)
            {
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    candidate, _store.LoadAppRules(), _store.LoadFixedIps(),
                    _store.LoadProfileYaml(target.Id), _tunActuallyActive, ct).ConfigureAwait(false);
                if (!reload.Ok) return reload;
            }

            _store.SaveSettings(candidate);
            _store.CommitLastKnownGoodSnapshot();
            if (_kernel.IsRunning) await RefreshLiveKernelStateLockedAsync(candidate, ct).ConfigureAwait(false);
            StateChanged?.Invoke();
            return OperationResult.Success($"已切换至订阅「{target.Name}」");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>删除订阅（先验证热载后提交落盘，根治 P0-06）。</summary>
    public async Task<OperationResult> DeleteProfileAsync(string profileId, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var profiles = _store.LoadProfiles();
            var target = profiles.FirstOrDefault(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
            if (target == null) return OperationResult.Fail("订阅不存在");

            var nextProfiles = profiles.Where(p => !string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase)).ToList();
            var candidateSettings = _store.LoadSettings().Clone();
            bool wasActive = string.Equals(candidateSettings.ActiveProfileId, target.Id, StringComparison.OrdinalIgnoreCase);
            if (wasActive)
            {
                candidateSettings.ActiveProfileId = nextProfiles.FirstOrDefault()?.Id ?? "";
                candidateSettings.Revision++;
            }

            if (wasActive && _kernel.IsRunning)
            {
                var nextYaml = !string.IsNullOrWhiteSpace(candidateSettings.ActiveProfileId)
                    ? _store.LoadProfileYaml(candidateSettings.ActiveProfileId)
                    : "";
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    candidateSettings, _store.LoadAppRules(), _store.LoadFixedIps(), nextYaml, _tunActuallyActive, ct).ConfigureAwait(false);
                if (!reload.Ok) return OperationResult.Fail("删除订阅失败（内核未能切换至替代配置，已保留原状态）", reload.Detail);
            }

            _store.SaveProfiles(nextProfiles);
            _store.DeleteProfileYaml(target.Id);
            if (wasActive) _store.SaveSettings(candidateSettings);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();
            return OperationResult.Success($"已删除订阅「{target.Name}」");
        }
        finally { _opLock.Release(); }
    }

    private async Task<OperationResult> CommitImportedProfileAsync(
        string? existingProfileId,
        string name,
        string rawContent,
        ProfileSourceKind sourceKind,
        string sourceUrl,
        SubscriptionDownloadMode downloadMode,
        string userAgent,
        int autoUpdateHours,
        SubscriptionDownloadResult? dlMeta,
        bool activateNow,
        CancellationToken ct)
    {
        var parsed = SubscriptionConverter.Parse(rawContent, name);
        if (!parsed.Ok)
            return OperationResult.Fail("订阅内容解析失败", parsed.Error);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var profiles = _store.LoadProfiles();

            // 根治 P1-04：如果是更新已有订阅，在锁内检查它是否仍在列表中；已被删除则立即中止绝不复活！
            SubscriptionProfile? existingItem = null;
            if (!string.IsNullOrWhiteSpace(existingProfileId))
            {
                existingItem = profiles.FirstOrDefault(p => string.Equals(p.Id, existingProfileId, StringComparison.OrdinalIgnoreCase));
                if (existingItem == null)
                    return OperationResult.Fail("该订阅在下载期间已被删除，已放弃提交本次过期更新。");
            }

            var settings = _store.LoadSettings();
            var rules = _store.LoadAppRules();
            var fixedIps = _store.LoadFixedIps();

            var portAlloc = _kernel.AllocatePortsStrict(settings, forceReallocate: false);
            int mixed = portAlloc.Ok ? portAlloc.MixedPort : settings.MixedPort;
            int ctrl = portAlloc.Ok ? portAlloc.ControllerPort : settings.ControllerPort;
            int probe = portAlloc.Ok ? portAlloc.ProbePort : settings.ProbePort;

            var ownedPorts = _kernel.IsRunning && _activeCompiled != null
                ? _activeCompiled.VerifiedProbePorts.Values.ToHashSet()
                : null;
            var trialCompiled = RuntimeConfigCompiler.Compile(
                parsed.NormalizedYaml, settings, rules, fixedIps,
                _kernel.ControllerSecret, mixed, ctrl, probe, _tunActuallyActive, _primaryNodeName, ownedPorts);

            if (!trialCompiled.Ok)
                return OperationResult.Fail("订阅配置编译失败（原配置未改动）", trialCompiled.Error);

            var valid = await _kernel.ValidateConfigAsync(trialCompiled.Yaml, ct).ConfigureAwait(false);
            if (!valid.Ok)
                return OperationResult.Fail("订阅未能通过 Mihomo 内核预检（原配置未改动）", valid.Detail);

            bool shouldActivate = activateNow || string.IsNullOrWhiteSpace(settings.ActiveProfileId);
            if (shouldActivate && _kernel.IsRunning)
            {
                var reload = await _kernel.HotReloadAsync(trialCompiled.Yaml, _mihomo, ct).ConfigureAwait(false);
                if (!reload.Ok) return OperationResult.Fail("热重载新订阅失败（原配置未改动）", reload.Detail);
                CommitActiveCompiledLocked(trialCompiled, _tunActuallyActive);
            }

            // 全部验证通过后再原子写盘
            SubscriptionProfile item;
            if (existingItem != null)
            {
                item = existingItem;
            }
            else
            {
                item = new SubscriptionProfile
                {
                    Id = "sub_" + Guid.NewGuid().ToString("N")[..8],
                    CreatedAtUtc = DateTime.UtcNow
                };
                profiles.Add(item);
            }

            item.Name = name;
            item.SourceKind = sourceKind;
            item.SourceUrl = sourceUrl;
            item.DownloadMode = downloadMode;
            item.UserAgent = userAgent;
            item.AutoUpdateHours = autoUpdateHours;
            item.ProxyCount = parsed.ProxyCount;
            item.GroupCount = parsed.GroupCount;
            item.RuleCount = parsed.RuleCount;
            item.DetectedFormat = parsed.DetectedFormat;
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

            _store.SaveProfileYaml(item.Id, parsed.NormalizedYaml);
            _store.SaveProfiles(profiles);

            if (shouldActivate)
            {
                settings.ActiveProfileId = item.Id;
                settings.Revision++;
                _store.SaveSettings(settings);
            }

            _store.CommitLastKnownGoodSnapshot();
            if (_kernel.IsRunning) await RefreshLiveKernelStateLockedAsync(settings, ct).ConfigureAwait(false);
            StateChanged?.Invoke();

            string via = dlMeta != null ? $"（经由 {dlMeta.UsedChannel}）" : "";
            string warnNote = parsed.LineWarnings.Count > 0 ? $"；跳过 {parsed.LineWarnings.Count} 行无效或不支持项" : "";
            return OperationResult.Success(
                $"已导入订阅「{item.Name}」{via} · 节点 {item.ProxyCount} · 策略组 {item.GroupCount}{warnNote}",
                item,
                detail: string.Join("\n", parsed.LineWarnings.Take(8)));
        }
        finally { _opLock.Release(); }
    }

    // ==================== 代理节点、收藏、测速 ====================

    public async Task<ProxyOverviewResponse> GetProxiesAsync(CancellationToken ct = default)
    {
        var settings = _store.LoadSettings();
        var overview = await _mihomo.GetProxiesOverviewAsync(settings.PreferredPrimaryGroup, ct).ConfigureAwait(false);
        UpdateNodeSummaryFields(overview);
        return overview;
    }

    public async Task<OperationResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken ct = default)
    {
        var res = await _mihomo.SelectProxyAsync(groupName, proxyName, ct).ConfigureAwait(false);
        if (res.Ok)
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var settings = _store.LoadSettings();
                bool changed = false;
                if (!string.Equals(groupName, "GLOBAL", StringComparison.OrdinalIgnoreCase) && string.IsNullOrWhiteSpace(settings.PreferredPrimaryGroup))
                {
                    settings.PreferredPrimaryGroup = groupName;
                    changed = true;
                }
                if (!string.IsNullOrWhiteSpace(proxyName) && !string.Equals(proxyName, "DIRECT", StringComparison.OrdinalIgnoreCase))
                {
                    settings.RecentNodes.RemoveAll(n => string.Equals(n, proxyName, StringComparison.OrdinalIgnoreCase));
                    settings.RecentNodes.Insert(0, proxyName);
                    if (settings.RecentNodes.Count > 10) settings.RecentNodes.RemoveRange(10, settings.RecentNodes.Count - 10);
                    changed = true;
                }
                if (changed)
                {
                    settings.Revision++;
                    _store.SaveSettings(settings);
                }
                await RefreshLiveKernelStateLockedAsync(settings, ct).ConfigureAwait(false);
            }
            finally { _opLock.Release(); }
            StateChanged?.Invoke();
        }
        return res;
    }

    public async Task<OperationResult> ToggleFavoriteNodeAsync(string nodeName, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(nodeName)) return OperationResult.Fail("节点名为空");
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            bool added;
            if (settings.FavoriteNodes.Any(n => string.Equals(n, nodeName, StringComparison.OrdinalIgnoreCase)))
            {
                settings.FavoriteNodes.RemoveAll(n => string.Equals(n, nodeName, StringComparison.OrdinalIgnoreCase));
                added = false;
            }
            else
            {
                settings.FavoriteNodes.Add(nodeName);
                added = true;
            }
            settings.Revision++;
            _store.SaveSettings(settings);
            StateChanged?.Invoke();
            return OperationResult.Success(added ? $"已收藏节点「{nodeName}」" : $"已取消收藏「{nodeName}」", new { favorite = added });
        }
        finally { _opLock.Release(); }
    }

    public async Task<int> TestProxyDelayAsync(string proxyName, CancellationToken ct = default)
    {
        var settings = _store.LoadSettings();
        int ms = await _mihomo.MeasureProxyDelayAsync(proxyName, settings.DelayTestUrl, 5000, ct).ConfigureAwait(false);
        if (string.Equals(proxyName, _primaryNodeName, StringComparison.OrdinalIgnoreCase))
            _primaryNodeDelayMs = ms;
        return ms;
    }

    public async Task<OperationResult> TestGroupDelayAsync(string groupName, CancellationToken ct = default)
    {
        var settings = _store.LoadSettings();
        var (ok, delays, err) = await _mihomo.MeasureGroupDelayDetailedAsync(groupName, settings.DelayTestUrl, 5000, ct).ConfigureAwait(false);
        return ok
            ? OperationResult.Success($"已完成「{groupName}」测速（{delays.Count} 个节点有效）", delays)
            : OperationResult.Fail($"「{groupName}」测速未获得有效响应", err);
    }

    // ==================== 应用分流（原子校验提交 + 局部更新，根治 P0-06/P1-10/P1-12） ====================

    public async Task<List<DiscoveredAppItem>> GetDiscoveredAppsAsync(CancellationToken ct = default)
    {
        var rules = _store.LoadAppRules();
        List<LiveConnectionItem>? conns = null;
        if (_kernel.IsRunning)
        {
            var (_, _, list) = await _mihomo.GetConnectionsAsync(ct).ConfigureAwait(false);
            conns = list;
        }
        return await Task.Run(() => _appDiscovery.DiscoverApps(rules, conns), ct).ConfigureAwait(false);
    }

    /// <summary>局部切换应用收藏状态（绝不重写规则策略或丢失未运行子进程，根治 P1-12）。</summary>
    public async Task<OperationResult> SetAppFavoriteAsync(string appName, string exeName, string fullPath, bool favorite, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var normPath = WindowsAppDiscoveryService.NormalizeWinPath(fullPath);
            var rules = _store.LoadAppRules();
            var probeRule = new AppRuleEntry { AppName = appName, ExeName = exeName, FullPath = normPath };
            var existing = FindExistingRule(rules, probeRule);

            if (existing != null)
            {
                existing.Favorite = favorite;
                existing.UpdatedAtUtc = DateTime.UtcNow;
                if (existing.Policy == AppRoutingPolicy.FollowDefault && !existing.Favorite)
                    rules.Remove(existing);
            }
            else if (favorite)
            {
                rules.Add(new AppRuleEntry
                {
                    Id = "app_" + Guid.NewGuid().ToString("N")[..8],
                    AppName = string.IsNullOrWhiteSpace(appName) ? Path.GetFileNameWithoutExtension(exeName) : appName,
                    ExeName = exeName,
                    FullPath = normPath,
                    Policy = AppRoutingPolicy.FollowDefault,
                    Favorite = true,
                    Enabled = true,
                    UpdatedAtUtc = DateTime.UtcNow
                });
            }

            _store.SaveAppRules(rules);
            _store.CommitLastKnownGoodSnapshot();
            return OperationResult.Success(favorite ? $"已置顶收藏「{appName}」" : $"已取消收藏「{appName}」");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>保存单条应用分流规则（先路径校验 + 构造候选 + 预检/热载，成功后才提交写盘，根治 P0-06 & P1-10）。</summary>
    public async Task<OperationResult> SaveAppRuleAsync(AppRuleEntry input, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(input.ExeName) && string.IsNullOrWhiteSpace(input.FullPath))
            return OperationResult.Fail("缺少应用程序可执行文件信息");

        // 先规范化与合法性校验（含逗号/换行立即拒绝，绝不污染磁盘！）
        if (!RuntimeConfigCompiler.TryNormalizeProcessPath(input.FullPath, out var normPath, out var pathErr))
            return OperationResult.Fail("应用路径不受支持，未保存更改", pathErr);
        if (!RuntimeConfigCompiler.TryNormalizeExeName(string.IsNullOrWhiteSpace(input.ExeName) ? normPath : input.ExeName, out var normExe, out var exeErr))
            return OperationResult.Fail("进程名格式无效，未保存更改", exeErr);

        var cleaned = input.Clone();
        cleaned.FullPath = normPath;
        cleaned.ExeName = normExe;
        if (string.IsNullOrWhiteSpace(cleaned.AppName))
            cleaned.AppName = Path.GetFileNameWithoutExtension(normExe);

        // 严格按最终 MatchByFullPath 校验并规整 AssociatedProcesses（不丢失未运行成员）
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            if (cleaned.Policy == AppRoutingPolicy.FixedIp && settings.RoutingMode != RoutingMode.Rule && !settings.ProtectFixedIpInGlobalMode)
            {
                return OperationResult.Fail("请先开启固定 IP 保护或切回规则模式后再绑定固定 IP。");
            }

            var currentRules = _store.LoadAppRules();
            var candidateRules = currentRules.Select(r => r.Clone()).ToList();
            var existing = FindExistingRule(candidateRules, cleaned);

            // 合并已保存的历史 AssociatedProcesses，避免子进程暂时未运行时被前端冲掉（根治 P1-12）
            var mergedAssoc = new List<string>();
            if (existing != null && cleaned.AssociatedProcesses.Count == 0 && existing.AssociatedProcesses.Count > 0)
                mergedAssoc.AddRange(existing.AssociatedProcesses);
            else
            {
                if (existing != null) mergedAssoc.AddRange(existing.AssociatedProcesses);
                mergedAssoc.AddRange(cleaned.AssociatedProcesses);
            }

            var finalAssoc = new List<string>();
            var assocDedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawA in mergedAssoc)
            {
                if (string.IsNullOrWhiteSpace(rawA)) continue;
                if (cleaned.MatchByFullPath)
                {
                    if (!RuntimeConfigCompiler.TryNormalizeProcessPath(rawA, out var ap, out var aErr))
                        return OperationResult.Fail("关联子进程路径无效，未保存更改", aErr);
                    if (ap.Contains('\\') && !string.Equals(ap, normPath, StringComparison.OrdinalIgnoreCase) && assocDedup.Add(ap))
                        finalAssoc.Add(ap);
                }
                else
                {
                    if (!RuntimeConfigCompiler.TryNormalizeExeName(rawA, out var ae, out var aErr))
                        return OperationResult.Fail("关联子进程名无效，未保存更改", aErr);
                    if (!string.IsNullOrWhiteSpace(ae) && !string.Equals(ae, normExe, StringComparison.OrdinalIgnoreCase) && assocDedup.Add(ae))
                        finalAssoc.Add(ae);
                }
            }
            cleaned.AssociatedProcesses = finalAssoc;

            if (cleaned.Policy != AppRoutingPolicy.FollowDefault)
            {
                if (!RuntimeConfigCompiler.TryBuildStrictProcessMatchers(cleaned, out _, out var matcherErr))
                    return OperationResult.Fail("规则校验未通过，未保存更改", matcherErr);
            }

            if (cleaned.Policy == AppRoutingPolicy.FollowDefault && !cleaned.Favorite)
            {
                if (existing != null) candidateRules.Remove(existing);
            }
            else if (existing != null)
            {
                existing.AppName = cleaned.AppName;
                existing.ExeName = cleaned.ExeName;
                existing.FullPath = cleaned.FullPath;
                existing.MatchByFullPath = cleaned.MatchByFullPath;
                existing.AssociatedProcesses = cleaned.AssociatedProcesses;
                existing.Policy = cleaned.Policy;
                existing.TargetProxy = cleaned.TargetProxy ?? "";
                existing.FixedIpId = cleaned.FixedIpId ?? "";
                existing.Favorite = cleaned.Favorite;
                existing.Enabled = true;
                existing.UpdatedAtUtc = DateTime.UtcNow;
            }
            else
            {
                cleaned.Id = "app_" + Guid.NewGuid().ToString("N")[..8];
                cleaned.UpdatedAtUtc = DateTime.UtcNow;
                candidateRules.Add(cleaned);
            }

            // 根治 P0-06：先编译 + 内核预检 + 热重载，全部成功后再提交落盘！
            var fixedIps = _store.LoadFixedIps();
            if (_kernel.IsRunning)
            {
                var reload = await TryCompileAndReloadCandidateLockedAsync(settings, candidateRules, fixedIps, null, _tunActuallyActive, ct).ConfigureAwait(false);
                if (!reload.Ok) return OperationResult.Fail("应用规则未生效（原规则已保持不变）", reload.Detail);
            }
            else
            {
                var trial = CompileWithCurrentPortsLocked(settings, candidateRules, fixedIps, null, _tunActuallyActive);
                if (!trial.Ok) return OperationResult.Fail("规则校验未通过", trial.Error);
            }

            _store.SaveAppRules(candidateRules);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();

            string actionDesc = cleaned.Policy switch
            {
                AppRoutingPolicy.Proxy => string.IsNullOrWhiteSpace(cleaned.TargetProxy) ? "走主代理" : $"走代理 ({cleaned.TargetProxy})",
                AppRoutingPolicy.Direct => "强制直连",
                AppRoutingPolicy.FixedIp => "走固定 IP 通道",
                _ => "跟随默认规则"
            };
            return OperationResult.Success($"已将「{cleaned.AppName}」设为{actionDesc}");
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> ClearAllAppRulesAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var empty = new List<AppRuleEntry>();
            if (_kernel.IsRunning)
            {
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    _store.LoadSettings(), empty, _store.LoadFixedIps(), null, _tunActuallyActive, ct).ConfigureAwait(false);
                if (!reload.Ok) return OperationResult.Fail("清空规则失败（原规则未改动）", reload.Detail);
            }
            _store.SaveAppRules(empty);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();
            return OperationResult.Success("已清空全部应用分流规则");
        }
        finally { _opLock.Release(); }
    }

    // ==================== 固定 IP 通道（原子提交 + 权威探针映射 + 防迟到覆盖，根治 P0-04/P0-06/P1-05） ====================

    public List<FixedIpChannel> GetFixedIps()
    {
        var list = _store.LoadFixedIps();
        var active = _activeCompiled;
        foreach (var ch in list)
        {
            if (active != null && active.ChannelHealth.TryGetValue(ch.Id, out var h))
            {
                ch.RuntimeHealthy = h.Healthy;
                ch.RuntimeHealthReason = h.Reason;
                ch.ProbeReady = active.VerifiedProbePorts.ContainsKey(ch.Id);
            }
            else
            {
                ch.RuntimeHealthy = ch.Enabled;
                ch.RuntimeHealthReason = ch.Enabled ? "" : "通道已停用";
                ch.ProbeReady = false;
            }
        }
        return list;
    }

    public async Task<OperationResult> SaveFixedIpAsync(FixedIpChannel input, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(input.Name))
            return OperationResult.Fail("请填写固定 IP 通道名称");
        if (string.IsNullOrWhiteSpace(input.Server) || input.Port is <= 0 or > 65535)
            return OperationResult.Fail("请填写有效的代理服务器地址与端口 (1-65535)");

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            var currentList = _store.LoadFixedIps();
            var candidateList = currentList.Select(c => c.Clone()).ToList();

            var existing = !string.IsNullOrWhiteSpace(input.Id)
                ? candidateList.FirstOrDefault(c => string.Equals(c.Id, input.Id, StringComparison.OrdinalIgnoreCase))
                : null;

            string protectedPwd = existing?.ProtectedPassword ?? "";
            if (input.PlainPasswordInput != null)
            {
                protectedPwd = string.IsNullOrEmpty(input.PlainPasswordInput)
                    ? ""
                    : ConfigStore.ProtectSecret(input.PlainPasswordInput);
            }

            string oldFingerprint = existing?.ConfigFingerprint ?? "";

            if (existing == null)
            {
                string desiredId = !string.IsNullOrWhiteSpace(input.Id) ? input.Id.Trim() : "";
                string finalId = !string.IsNullOrEmpty(desiredId) &&
                                 candidateList.All(c => !string.Equals(c.Id, desiredId, StringComparison.OrdinalIgnoreCase))
                    ? desiredId
                    : "fip_" + Guid.NewGuid().ToString("N")[..8];
                existing = new FixedIpChannel { Id = finalId };
                candidateList.Add(existing);
            }

            existing.Name = input.Name.Trim();
            existing.Protocol = string.Equals(input.Protocol, "http", StringComparison.OrdinalIgnoreCase) ? "http" : "socks5";
            existing.Server = input.Server.Trim();
            existing.Port = input.Port;
            existing.Username = (input.Username ?? "").Trim();
            existing.ProtectedPassword = protectedPwd;
            existing.PlainPasswordInput = null;
            existing.FrontHopMode = input.FrontHopMode;
            existing.FrontHopNode = (input.FrontHopNode ?? "").Trim();
            existing.AllowUdp = existing.Protocol == "socks5" && input.AllowUdp;
            existing.FailClosed = input.FailClosed;
            existing.ExpectedExitIp = (input.ExpectedExitIp ?? "").Trim();
            existing.Enabled = input.Enabled;

            string newFingerprint = RuntimeConfigCompiler.ComputeChannelFingerprint(existing, _primaryGroupName);
            existing.ConfigFingerprint = newFingerprint;

            // 根治 P1-05：通道入口、端口、凭据、前置或启停变更时立即清空过时的实测出口与时间！
            if (!string.Equals(oldFingerprint, newFingerprint, StringComparison.Ordinal))
            {
                existing.LastExitIp = "";
                existing.LastCountry = "";
                existing.LastCity = "";
                existing.LastAsn = "";
                existing.LastOrg = "";
                existing.LastIpType = "";
                existing.LastDelayMs = -1;
                existing.LastVerifiedAtUtc = null;
                existing.LastDataSource = "";
                existing.LastAttemptAtUtc = null;
                existing.LastCheckError = "";
                _latestProbeSeq.AddOrUpdate(existing.Id, 1, (_, v) => v + 1);
            }

            // 根治 P0-06：先验证并热重载，确认成功后再写盘！
            if (_kernel.IsRunning)
            {
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    settings, _store.LoadAppRules(), candidateList, null, _tunActuallyActive, ct).ConfigureAwait(false);
                if (!reload.Ok) return OperationResult.Fail("保存固定 IP 通道失败（内核未接受，原配置未改动）", reload.Detail);
            }

            _store.SaveFixedIps(candidateList);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();
            return OperationResult.Success($"已保存固定 IP 通道「{existing.Name}」", existing);
        }
        finally { _opLock.Release(); }
    }

    /// <summary>删除固定 IP 通道（先热重载内核确保已删通道无法继续转发新连接，再落盘，根治 P0-06）。</summary>
    public async Task<OperationResult> DeleteFixedIpAsync(string id, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var currentList = _store.LoadFixedIps();
            var target = currentList.FirstOrDefault(c => string.Equals(c.Id, id, StringComparison.OrdinalIgnoreCase));
            if (target == null) return OperationResult.Fail("未找到该固定 IP 通道");

            var candidateList = currentList.Where(c => !string.Equals(c.Id, id, StringComparison.OrdinalIgnoreCase)).Select(c => c.Clone()).ToList();

            if (_kernel.IsRunning)
            {
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    _store.LoadSettings(), _store.LoadAppRules(), candidateList, null, _tunActuallyActive, ct).ConfigureAwait(false);
                if (!reload.Ok)
                    return OperationResult.Fail($"删除固定 IP「{target.Name}」失败：内核未能热重载更新（已保留原状态）", reload.Detail);
            }

            _latestProbeSeq.AddOrUpdate(id, 1, (_, v) => v + 1);
            _store.SaveFixedIps(candidateList);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();
            return OperationResult.Success($"已删除固定 IP 通道「{target.Name}」");
        }
        finally { _opLock.Release(); }
    }

    /// <summary>
    /// 经由当前生效运行态【权威验证过的探针映射表】实测固定 IP 出口（彻底根治 P0-04 & P1-05）：
    /// - 绝不通过序号猜测端口，未映射直接拒测；
    /// - 并发请求通过 (configGen, channelFingerprint, requestSeq) 做 CAS 局部提交，迟到或已删除通道的结果绝不污染磁盘；
    /// - 失败只写 LastAttemptAtUtc + LastCheckError，绝不把旧成功时间戳改写成“刚刚”！
    /// </summary>
    public async Task<IpProbeResult> ProbeFixedIpAsync(string channelId, CancellationToken ct = default)
    {
        int probePort;
        long gen;
        string fingerprint;
        long reqSeq;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_kernel.IsRunning || _activeCompiled == null)
                return new IpProbeResult { Ok = false, Error = "代理内核当前未运行，无法探测固定 IP 出口。" };

            var ch = _store.LoadFixedIps().FirstOrDefault(c => string.Equals(c.Id, channelId, StringComparison.OrdinalIgnoreCase));
            if (ch == null)
                return new IpProbeResult { Ok = false, Error = "未找到该固定 IP 通道。" };

            if (!_activeCompiled.VerifiedProbePorts.TryGetValue(channelId, out probePort) || probePort <= 0)
            {
                string reason = _activeCompiled.ChannelHealth.TryGetValue(channelId, out var h) && !string.IsNullOrWhiteSpace(h.Reason)
                    ? h.Reason
                    : "该通道当前未处于健康监听状态（可能已停用、前置失效或无可用探针端口）";
                return new IpProbeResult { Ok = false, Error = $"已拒绝探测：{reason}" };
            }

            gen = _configGeneration;
            fingerprint = string.IsNullOrWhiteSpace(ch.ConfigFingerprint)
                ? RuntimeConfigCompiler.ComputeChannelFingerprint(ch, _primaryGroupName)
                : ch.ConfigFingerprint;
            reqSeq = _latestProbeSeq.AddOrUpdate(channelId, 1, (_, v) => v + 1);
        }
        finally { _opLock.Release(); }

        // 锁外执行网络探测，不阻塞其他通道并发测速或用户编辑/删除
        var result = await _probeExecutor(probePort, ct).ConfigureAwait(false);

        // 锁内重新读盘，做 CAS 局部提交（根治 P1-05 并发覆盖与删除复活！）
        await _opLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            // 若期间产生了更新的探测请求，或配置已切换，直接丢弃过时结果
            if (_latestProbeSeq.TryGetValue(channelId, out var curSeq) && curSeq != reqSeq)
                return result;

            var latestList = _store.LoadFixedIps();
            var target = latestList.FirstOrDefault(c => string.Equals(c.Id, channelId, StringComparison.OrdinalIgnoreCase));
            if (target == null)
                return result; // 通道在探测期间已被删除：严格放弃回写，绝不复活！

            string currentFp = string.IsNullOrWhiteSpace(target.ConfigFingerprint)
                ? RuntimeConfigCompiler.ComputeChannelFingerprint(target, _primaryGroupName)
                : target.ConfigFingerprint;
            if (!string.Equals(currentFp, fingerprint, StringComparison.Ordinal))
                return result; // 通道关键参数在探测期间已被修改：丢弃过时结果！

            target.LastAttemptAtUtc = DateTime.UtcNow;
            if (result.Ok)
            {
                target.LastExitIp = result.ExitIp;
                target.LastCountry = string.IsNullOrWhiteSpace(result.Country) ? result.CountryCode : result.Country;
                target.LastCity = result.City;
                target.LastAsn = result.Asn;
                target.LastOrg = result.Org;
                target.LastIpType = result.IpType;
                target.LastDelayMs = result.DelayMs;
                target.LastDataSource = result.DataSource;
                target.LastVerifiedAtUtc = DateTime.UtcNow;
                target.LastCheckError = "";
            }
            else
            {
                // 失败只记录本次尝试错误，不篡改 LastVerifiedAtUtc
                target.LastCheckError = result.Error;
                target.LastDelayMs = -1;
            }

            _store.SaveFixedIps(latestList);
            StateChanged?.Invoke();
        }
        finally { _opLock.Release(); }

        return result;
    }

    /// <summary>探测当前代理出口（根治 P1-08：viaProxy=true 且内核未运行时明确拒绝，绝不降级直连暴露本机 IP！）。</summary>
    public Task<IpProbeResult> ProbeCurrentExitIpAsync(bool viaProxy = true, CancellationToken ct = default)
    {
        if (viaProxy)
        {
            if (!_kernel.IsRunning || _kernel.ActiveMixedPort <= 0)
                return Task.FromResult(new IpProbeResult { Ok = false, Error = "代理内核未运行，已拒绝通过代理探测出口（未降级为直连）。" });
            return _probeExecutor(_kernel.ActiveMixedPort, ct);
        }
        return _probeExecutor(0, ct);
    }

    // ==================== 局部设置命令（根治 P1-15）、自定义规则、生效规则查看与完整迁移 ====================

    public async Task<OperationResult> SetThemeAsync(string theme, CancellationToken ct = default)
    {
        var normalized = theme is "dark" or "light" or "system" ? theme : "light";
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            settings.Theme = normalized;
            settings.Revision++;
            _store.SaveSettings(settings);
            return OperationResult.Success("界面主题已切换", new { theme = normalized });
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> SetPrivacyMaskAsync(bool maskIp, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = _store.LoadSettings();
            settings.PrivacyMaskIp = maskIp;
            settings.Revision++;
            _store.SaveSettings(settings);
            StateChanged?.Invoke();
            return OperationResult.Success(maskIp ? "已开启地址打码隐藏" : "已切换为明文显示地址", new { privacyMaskIp = maskIp });
        }
        finally { _opLock.Release(); }
    }

    public async Task<OperationResult> SaveCustomRulesAsync(List<CustomRuleOverride> customRules, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var candidate = _store.LoadSettings().Clone();
            candidate.CustomRules = customRules ?? new List<CustomRuleOverride>();
            candidate.Revision++;

            if (_kernel.IsRunning)
            {
                var reload = await TryCompileAndReloadCandidateLockedAsync(
                    candidate, _store.LoadAppRules(), _store.LoadFixedIps(), null, _tunActuallyActive, ct).ConfigureAwait(false);
                if (!reload.Ok) return OperationResult.Fail("自定义规则校验未通过（原规则未改动）", reload.Detail);
            }

            _store.SaveSettings(candidate);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();
            return OperationResult.Success($"已保存 {candidate.CustomRules.Count} 条自定义规则");
        }
        finally { _opLock.Release(); }
    }

    public List<EffectiveRuleItem> GetEffectiveRules() =>
        _activeCompiled?.EffectiveRules.ToList() ?? new List<EffectiveRuleItem>();

    public async Task<OperationResult> ImportEncryptedMigrationBundleAsync(byte[] rawBytes, string passphrase, CancellationToken ct = default)
    {
        var (preview, payload) = _store.DecryptMigrationBundle(rawBytes, passphrase);
        if (!preview.Ok || payload == null)
            return OperationResult.Fail("无法导入迁移包", preview.Error);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // 用当前机器 DPAPI 重新加密固定 IP 密码
            var nextFixed = payload.FixedIps.Select(c =>
            {
                var copy = c.Clone();
                copy.ProtectedPassword = !string.IsNullOrEmpty(c.PlainPasswordInput)
                    ? ConfigStore.ProtectSecret(c.PlainPasswordInput)
                    : "";
                copy.PlainPasswordInput = null;
                return copy;
            }).ToList();

            // 沿用本机安全接管策略（防止从他机迁移时擅自打开局域网共享或开机自启）
            var nextSettings = payload.Settings.Clone();
            nextSettings.AllowLan = false;
            nextSettings.LaunchAtStartup = false;
            nextSettings.Revision++;

            string activeYaml = !string.IsNullOrWhiteSpace(nextSettings.ActiveProfileId) &&
                                payload.ProfileYamls.TryGetValue(nextSettings.ActiveProfileId, out var y)
                ? y : "";

            // 先试编译并校验内核预检
            var portAlloc = _kernel.AllocatePortsStrict(nextSettings, forceReallocate: false);
            if (!portAlloc.Ok) return OperationResult.Fail("端口分配失败", portAlloc.Error);
            var ownedPorts = _kernel.IsRunning && _activeCompiled != null
                ? _activeCompiled.VerifiedProbePorts.Values.ToHashSet()
                : null;
            var trial = RuntimeConfigCompiler.Compile(
                activeYaml, nextSettings, payload.AppRules, nextFixed,
                _kernel.ControllerSecret, portAlloc.MixedPort, portAlloc.ControllerPort, portAlloc.ProbePort, _tunActuallyActive, _primaryNodeName, ownedPorts);
            if (!trial.Ok) return OperationResult.Fail("迁移包内配置编译校验未通过", trial.Error);
            var valid = await _kernel.ValidateConfigAsync(trial.Yaml, ct).ConfigureAwait(false);
            if (!valid.Ok) return OperationResult.Fail("迁移包未通过 Mihomo 内核预检（当前配置未改动）", valid.Detail);

            if (_kernel.IsRunning)
            {
                var reload = await _kernel.HotReloadAsync(trial.Yaml, _mihomo, ct).ConfigureAwait(false);
                if (!reload.Ok) return OperationResult.Fail("热重载迁移配置失败（当前配置未改动）", reload.Detail);
                CommitActiveCompiledLocked(trial, _tunActuallyActive);
            }

            // 提交写盘
            foreach (var kv in payload.ProfileYamls)
                _store.SaveProfileYaml(kv.Key, kv.Value);
            _store.SaveProfiles(payload.Profiles);
            _store.SaveAppRules(payload.AppRules);
            _store.SaveFixedIps(nextFixed);
            _store.SaveSettings(nextSettings);
            _store.CommitLastKnownGoodSnapshot();

            StateChanged?.Invoke();
            return OperationResult.Success($"已成功恢复迁移包：订阅 {payload.Profiles.Count}、应用规则 {payload.AppRules.Count}、固定 IP {nextFixed.Count}");
        }
        finally { _opLock.Release(); }
    }

    // ==================== 连接、日志、状态与完整设置更新（根治 P1-13 & P1-15） ====================

    public async Task<(long UpTotal, long DownTotal, List<LiveConnectionItem> Connections)> GetConnectionsAsync(CancellationToken ct = default)
    {
        var data = await _mihomo.GetConnectionsAsync(ct).ConfigureAwait(false);
        _totalUpload = data.UploadTotal;
        _totalDownload = data.DownloadTotal;
        _activeConnCount = data.Connections.Count;
        return data;
    }

    public Task<bool> CloseConnectionAsync(string id, CancellationToken ct = default) => _mihomo.CloseConnectionAsync(id, ct);

    public Task<bool> CloseAllConnectionsAsync(CancellationToken ct = default) => _mihomo.CloseAllConnectionsAsync(ct);

    public List<KernelLogItem> GetRecentLogs() => _kernel.GetRecentLogs();

    public AppSettings GetSettings() => _store.LoadSettings();

    /// <summary>
    /// 更新完整设置（根治 P1-13 与 P1-15）：
    /// - 仅更新设置页拥有的配置项，不拿陈旧客户端设置回写覆盖后台/托盘已切换的 RoutingMode / ActiveProfileId / WhitelistMode；
    /// - 只有 LaunchAtStartup 实际改变时才写注册表；
    /// - MixedPort / ControllerPort / ProbePort 任一改变时执行真实强制重绑定重启并切系统代理租约，失败自动回滚！
    /// </summary>
    public async Task<OperationResult> UpdateSettingsAsync(AppSettings incoming, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var current = _store.LoadSettings();
            var merged = current.Clone();

            // 合并设置表单字段，保留磁盘上最新的运行态路由选择（避免托盘切模式后点设置回写旧模式，根治 P1-15）
            merged.Theme = incoming.Theme;
            merged.PrivacyMaskIp = incoming.PrivacyMaskIp;
            merged.CloseToTray = incoming.CloseToTray;
            merged.LaunchAtStartup = incoming.LaunchAtStartup;
            merged.AutoStartCoreOnLaunch = incoming.AutoStartCoreOnLaunch;
            merged.AutoEnableSystemProxyOnStart = incoming.AutoEnableSystemProxyOnStart;
            merged.ProtectFixedIpInGlobalMode = incoming.ProtectFixedIpInGlobalMode;
            merged.DelayTestUrl = string.IsNullOrWhiteSpace(incoming.DelayTestUrl) ? current.DelayTestUrl : incoming.DelayTestUrl.Trim();
            merged.MixedPort = incoming.MixedPort;
            merged.ControllerPort = incoming.ControllerPort;
            merged.ProbePort = incoming.ProbePort;
            merged.AllowLan = incoming.AllowLan;
            merged.Ipv6 = incoming.Ipv6;
            merged.UnifiedDelay = incoming.UnifiedDelay;
            merged.TunStack = incoming.TunStack;
            merged.TunStrictRoute = incoming.TunStrictRoute;
            merged.SystemProxyBypass = incoming.SystemProxyBypass;
            merged.Revision = current.Revision + 1;

            bool startupChanged = current.LaunchAtStartup != merged.LaunchAtStartup;
            bool portsChanged = current.MixedPort != merged.MixedPort ||
                                current.ControllerPort != merged.ControllerPort ||
                                current.ProbePort != merged.ProbePort;
            bool kernelFieldChanged = portsChanged ||
                                      current.AllowLan != merged.AllowLan ||
                                      current.Ipv6 != merged.Ipv6 ||
                                      current.UnifiedDelay != merged.UnifiedDelay ||
                                      current.TunStack != merged.TunStack ||
                                      current.TunStrictRoute != merged.TunStrictRoute ||
                                      current.ProtectFixedIpInGlobalMode != merged.ProtectFixedIpInGlobalMode;

            if (_kernel.IsRunning && kernelFieldChanged)
            {
                var rules = _store.LoadAppRules();
                var fixedIps = _store.LoadFixedIps();
                var rawYaml = !string.IsNullOrWhiteSpace(merged.ActiveProfileId) ? _store.LoadProfileYaml(merged.ActiveProfileId) : "";

                if (portsChanged)
                {
                    // 根治 P1-13：严格校验并强制重绑定新端口（涵盖 MixedPort / ControllerPort / ProbePort）
                    var portCheck = _kernel.AllocatePortsStrict(merged, forceReallocate: true);
                    if (!portCheck.Ok)
                        return OperationResult.Fail("端口更改未生效", portCheck.Error);

                    var trial = RuntimeConfigCompiler.Compile(
                        rawYaml, merged, rules, fixedIps,
                        _kernel.ControllerSecret,
                        portCheck.MixedPort, portCheck.ControllerPort, portCheck.ProbePort,
                        _tunActuallyActive);
                    if (!trial.Ok) return OperationResult.Fail("配置编译未通过", trial.Error);

                    bool wasSysProxy = _sysProxy.IsPointingToPort(_kernel.ActiveMixedPort);
                    var prevMixed = _kernel.ActiveMixedPort;
                    var prevCtrl = _kernel.ActiveControllerPort;
                    var prevProbe = _kernel.ActiveProbePort;
                    var prevCompiled = _activeCompiled;

                    var restart = await _kernel.StartAsync(trial.Yaml, portCheck.MixedPort, portCheck.ControllerPort, portCheck.ProbePort, _mihomo, ct).ConfigureAwait(false);
                    if (!restart.Ok)
                    {
                        // 失败回滚拉回旧端口内核
                        if (prevCompiled != null && prevMixed > 0)
                            await _kernel.StartAsync(prevCompiled.Yaml, prevMixed, prevCtrl, prevProbe, _mihomo, CancellationToken.None).ConfigureAwait(false);
                        return OperationResult.Fail("新端口绑定失败，已回滚至原端口", restart.Detail);
                    }

                    CommitActiveCompiledLocked(trial, _tunActuallyActive);
                    if (wasSysProxy && !_tunActuallyActive)
                        _sysProxy.Enable(portCheck.MixedPort, merged.SystemProxyBypass);
                    StartRealtimeStreams();
                }
                else
                {
                    var reload = await TryCompileAndReloadCandidateLockedAsync(merged, rules, fixedIps, rawYaml, _tunActuallyActive, ct).ConfigureAwait(false);
                    if (!reload.Ok) return reload;
                    if (_sysProxy.IsPointingToPort(_kernel.ActiveMixedPort) && current.SystemProxyBypass != merged.SystemProxyBypass)
                        _sysProxy.Enable(_kernel.ActiveMixedPort, merged.SystemProxyBypass);
                }
            }
            else if (_kernel.IsRunning && current.SystemProxyBypass != merged.SystemProxyBypass && _sysProxy.IsPointingToPort(_kernel.ActiveMixedPort))
            {
                _sysProxy.Enable(_kernel.ActiveMixedPort, merged.SystemProxyBypass);
            }

            if (startupChanged)
                _startupWriter(merged.LaunchAtStartup);

            _store.SaveSettings(merged);
            _store.CommitLastKnownGoodSnapshot();
            StateChanged?.Invoke();
            return OperationResult.Success("设置已保存并应用");
        }
        finally { _opLock.Release(); }
    }

    public async Task<RuntimeStatusSnapshot> GetStatusSnapshotAsync(CancellationToken ct = default)
    {
        return await BuildStatusSnapshotLockedAsync(ct).ConfigureAwait(false);
    }

    private async Task<RuntimeStatusSnapshot> BuildStatusSnapshotLockedAsync(CancellationToken ct)
    {
        var settings = _store.LoadSettings();
        var profiles = _store.LoadProfiles();
        var activeProf = profiles.FirstOrDefault(p => string.Equals(p.Id, settings.ActiveProfileId, StringComparison.OrdinalIgnoreCase));
        var (spEnabled, spServer) = _sysProxy.ReadCurrentSystemProxy();

        if (_kernel.IsRunning && string.IsNullOrWhiteSpace(_primaryGroupName))
        {
            await RefreshLiveKernelStateLockedAsync(settings, ct).ConfigureAwait(false);
        }

        string effectiveLabel = settings.RoutingMode switch
        {
            RoutingMode.Direct => "直连 (DIRECT)",
            RoutingMode.Global => string.IsNullOrWhiteSpace(_globalNodeName) ? "GLOBAL" : $"GLOBAL → {_globalNodeName}",
            _ => settings.WhitelistMode
                ? "白名单模式（未选应用直连）"
                : (!string.IsNullOrWhiteSpace(_primaryNodeName) ? _primaryNodeName : "按订阅规则")
        };

        var activeComp = _activeCompiled;
        int blockedFixed = activeComp?.BlockedFixedIpAppCount ?? 0;
        int protectedFixed = activeComp?.ProtectedFixedIpAppCount ?? 0;

        return new RuntimeStatusSnapshot
        {
            ConfigGeneration = _configGeneration,
            CoreRunning = _kernel.IsRunning,
            CorePid = _kernel.RunningPid,
            CoreVersion = _kernel.CoreVersion,
            CoreError = _lastCoreError,
            StorageCorrupted = _storageCorrupted,
            StorageWarning = _storageWarning,
            RoutingMode = settings.RoutingMode,
            ActualKernelMode = _kernel.IsRunning ? _actualKernelMode : "stopped",
            ProtectedRuleGuardActive = _kernel.IsRunning && (activeComp?.ProtectedRuleGuardActive ?? false),
            WhitelistMode = settings.WhitelistMode,
            SystemProxyEnabled = _kernel.IsRunning && spEnabled && _sysProxy.IsPointingToPort(_kernel.ActiveMixedPort),
            SystemProxyServer = spServer,
            HasPendingLeaseRestore = _sysProxy.HasPendingRestore,
            TunActive = _kernel.IsRunning && _tunActuallyActive,
            IsElevatedAdmin = WindowsTunElevationService.IsCurrentProcessAdmin(),
            TunServiceInstalled = WindowsTunElevationService.IsElevatedTaskInstalledCached(),
            TunServiceRunning = WindowsTunElevationService.IsCurrentProcessAdmin(),
            MixedPort = _kernel.IsRunning ? _kernel.ActiveMixedPort : settings.MixedPort,
            ControllerPort = _kernel.IsRunning ? _kernel.ActiveControllerPort : settings.ControllerPort,
            ActiveProfileId = activeProf?.Id ?? "",
            ActiveProfileName = activeProf?.Name ?? "尚未导入订阅",
            PrimaryGroupName = _primaryGroupName,
            PrimaryNodeName = _primaryNodeName,
            PrimaryNodeDelayMs = _primaryNodeDelayMs,
            GlobalNodeName = _globalNodeName,
            EffectiveDefaultRouteLabel = effectiveLabel,
            ProtectedFixedIpAppCount = protectedFixed,
            BlockedFixedIpAppCount = blockedFixed,
            HasFixedIpAlert = blockedFixed > 0 || (activeComp != null && activeComp.ChannelHealth.Values.Any(h => !h.Healthy && _store.LoadAppRules().Any(r => r.Enabled && r.Policy == AppRoutingPolicy.FixedIp && string.Equals(r.FixedIpId, h.ChannelId, StringComparison.OrdinalIgnoreCase)))),
            UpSpeedBytes = _lastUpSpeed,
            DownSpeedBytes = _lastDownSpeed,
            TotalUploadBytes = _totalUpload,
            TotalDownloadBytes = _totalDownload,
            ActiveConnectionCount = _activeConnCount,
            Warnings = _lastWarnings.ToList(),
            ManagedFieldNotices = _lastManagedNotices.ToList()
        };
    }

    // ==================== 内部协同与定时调度 ====================

    private bool CheckStorageIntegrity(out string error)
    {
        error = "";
        var (_, stState) = _store.LoadSettingsWithState();
        var (_, rulesState) = _store.LoadAppRulesWithState();
        var (_, fixedState) = _store.LoadFixedIpsWithState();

        var issues = new List<string>();
        var recovered = new List<string>();

        if (stState == StorageReadState.Corrupted) issues.Add("设置文件 (settings.json) 损坏且无完好备份");
        else if (stState == StorageReadState.RecoveredFromLastKnownGood) recovered.Add("settings.json");

        if (rulesState == StorageReadState.Corrupted) issues.Add("应用分流规则文件 (app_rules.json) 损坏且无完好备份");
        else if (rulesState == StorageReadState.RecoveredFromLastKnownGood) recovered.Add("app_rules.json");

        if (fixedState == StorageReadState.Corrupted) issues.Add("固定 IP 配置文件 (fixed_ips.json) 损坏且无完好备份");
        else if (fixedState == StorageReadState.RecoveredFromLastKnownGood) recovered.Add("fixed_ips.json");

        if (issues.Count > 0)
        {
            _storageCorrupted = true;
            error = string.Join("；", issues) + "。为防止原本受保护的应用按空规则放行泄漏，已停止接管，请从备份恢复或修复文件。";
            _storageWarning = error;
            return false;
        }

        _storageCorrupted = false;
        _storageWarning = recovered.Count > 0
            ? $"检测到本地配置损坏，已自动从最近可用快照恢复：{string.Join("、", recovered)}。"
            : "";
        if (!string.IsNullOrEmpty(_storageWarning))
            _kernel.AppendLog("warning", "storage", _storageWarning);
        return true;
    }

    private CompiledRuntimeConfig CompileWithCurrentPortsLocked(
        AppSettings settings,
        List<AppRuleEntry> rules,
        List<FixedIpChannel> fixedIps,
        string? explicitProfileYaml,
        bool tunActive)
    {
        var rawYaml = explicitProfileYaml ?? (!string.IsNullOrWhiteSpace(settings.ActiveProfileId)
            ? _store.LoadProfileYaml(settings.ActiveProfileId)
            : "");
        int mixed = _kernel.ActiveMixedPort > 0 ? _kernel.ActiveMixedPort : settings.MixedPort;
        int ctrl = _kernel.ActiveControllerPort > 0 ? _kernel.ActiveControllerPort : settings.ControllerPort;
        int probe = _kernel.ActiveProbePort > 0 ? _kernel.ActiveProbePort : settings.ProbePort;

        var ownedPorts = _kernel.IsRunning && _activeCompiled != null
            ? _activeCompiled.VerifiedProbePorts.Values.ToHashSet()
            : null;

        return RuntimeConfigCompiler.Compile(
            rawYaml, settings, rules, fixedIps,
            _kernel.ControllerSecret, mixed, ctrl, probe, tunActive, _primaryNodeName, ownedPorts);
    }

    private async Task<OperationResult> TryCompileAndReloadCandidateLockedAsync(
        AppSettings settings,
        List<AppRuleEntry> rules,
        List<FixedIpChannel> fixedIps,
        string? explicitProfileYaml,
        bool tunActive,
        CancellationToken ct)
    {
        var compiled = CompileWithCurrentPortsLocked(settings, rules, fixedIps, explicitProfileYaml, tunActive);
        if (!compiled.Ok) return OperationResult.Fail("配置编译失败", compiled.Error);

        var reload = await _kernel.HotReloadAsync(compiled.Yaml, _mihomo, ct).ConfigureAwait(false);
        if (!reload.Ok) return reload;

        CommitActiveCompiledLocked(compiled, tunActive);
        await RefreshLiveKernelStateLockedAsync(settings, ct).ConfigureAwait(false);
        return OperationResult.Success("配置已生效");
    }

    private void CommitActiveCompiledLocked(CompiledRuntimeConfig compiled, bool tunActive)
    {
        _activeCompiled = compiled;
        _configGeneration++;
        _actualKernelMode = compiled.ActualKernelMode;
        _primaryGroupName = compiled.PrimaryGroupName;
        _lastWarnings = compiled.Warnings.ToList();
        _lastManagedNotices = compiled.ManagedFieldNotices.ToList();
        if (!string.IsNullOrEmpty(_storageWarning) && !_lastWarnings.Contains(_storageWarning))
            _lastWarnings.Insert(0, _storageWarning);
        _tunActuallyActive = tunActive;
    }

    private async Task RefreshLiveKernelStateLockedAsync(AppSettings settings, CancellationToken ct)
    {
        if (!_kernel.IsRunning) return;
        try
        {
            var (ok, mode, _) = await _mihomo.GetLiveConfigsAsync(ct).ConfigureAwait(false);
            if (ok && !string.IsNullOrWhiteSpace(mode)) _actualKernelMode = mode;

            var ov = await _mihomo.GetProxiesOverviewAsync(settings.PreferredPrimaryGroup, ct).ConfigureAwait(false);
            UpdateNodeSummaryFields(ov);
        }
        catch { }
    }

    private void UpdateNodeSummaryFields(ProxyOverviewResponse ov)
    {
        _globalNodeName = ov.GlobalLeafNode;
        if (!string.IsNullOrWhiteSpace(ov.PrimaryGroup))
        {
            _primaryGroupName = ov.PrimaryGroup;
            var pg = ov.Groups.FirstOrDefault(g => string.Equals(g.Name, ov.PrimaryGroup, StringComparison.OrdinalIgnoreCase));
            if (pg != null)
            {
                _primaryNodeName = MihomoClient.ResolveLeaf(pg.Now, ov);
                _primaryNodeDelayMs = ov.Nodes.TryGetValue(_primaryNodeName, out var ni) ? ni.DelayMs : -1;
            }
        }
    }

    private static AppRuleEntry? FindExistingRule(List<AppRuleEntry> rules, AppRuleEntry input)
    {
        if (!string.IsNullOrWhiteSpace(input.Id))
        {
            var byId = rules.FirstOrDefault(r => string.Equals(r.Id, input.Id, StringComparison.OrdinalIgnoreCase));
            if (byId != null) return byId;
        }
        var normPath = WindowsAppDiscoveryService.NormalizeWinPath(input.FullPath);
        if (!string.IsNullOrWhiteSpace(normPath))
        {
            var byPath = rules.FirstOrDefault(r => string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(r.FullPath), normPath, StringComparison.OrdinalIgnoreCase));
            if (byPath != null) return byPath;
        }
        return rules.FirstOrDefault(r =>
            !r.MatchByFullPath && string.Equals(r.ExeName, input.ExeName, StringComparison.OrdinalIgnoreCase));
    }

    private void StartAutoUpdateScheduler()
    {
        _schedulerCts = new CancellationTokenSource();
        var ct = _schedulerCts.Token;
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromMinutes(15), ct).ConfigureAwait(false);
                    var profiles = _store.LoadProfiles();
                    foreach (var p in profiles.Where(x => x.AutoUpdateHours > 0 && !string.IsNullOrWhiteSpace(x.SourceUrl)))
                    {
                        if ((DateTime.UtcNow - p.LastUpdatedAtUtc) >= TimeSpan.FromHours(p.AutoUpdateHours))
                        {
                            _kernel.AppendLog("info", "scheduler", $"触发订阅「{p.Name}」定时更新 (每 {p.AutoUpdateHours} 小时)");
                            await UpdateSubscriptionAsync(p.Id, ct).ConfigureAwait(false);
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
            while (!cts.IsCancellationRequested && _kernel.IsRunning)
            {
                try
                {
                    await _mihomo.StreamTrafficAsync((up, down) =>
                    {
                        _lastUpSpeed = up;
                        _lastDownSpeed = down;
                        TrafficUpdated?.Invoke(up, down);
                    }, cts.Token).ConfigureAwait(false);
                }
                catch { }
                if (!cts.IsCancellationRequested)
                    try { await Task.Delay(1500, cts.Token).ConfigureAwait(false); } catch { break; }
            }
        }, cts.Token);

        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested && _kernel.IsRunning)
            {
                try
                {
                    await _mihomo.StreamLogsAsync(log => _kernel.AppendLog(log.Level, log.Source, log.Message), cts.Token).ConfigureAwait(false);
                }
                catch { }
                if (!cts.IsCancellationRequested)
                    try { await Task.Delay(2500, cts.Token).ConfigureAwait(false); } catch { break; }
            }
        }, cts.Token);
    }

    private void StopRealtimeStreams()
    {
        var cts = Interlocked.Exchange(ref _streamCts, null);
        if (cts != null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    private static void ApplyWindowsStartupRegistry(bool enable)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true);
            if (key == null) return;
            if (enable)
            {
                var exe = Environment.ProcessPath;
                if (!string.IsNullOrWhiteSpace(exe))
                    key.SetValue("ProxyPickerNext", $"\"{exe}\" --minimized", RegistryValueKind.String);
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
        try { _sysProxy.Disable(); } catch { }
        _kernel.Dispose();
        _mihomo.Dispose();
        _ipQuality.Dispose();
        _opLock.Dispose();
    }
}
