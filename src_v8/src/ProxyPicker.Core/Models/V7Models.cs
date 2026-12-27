using System.Text.Json.Serialization;

namespace ProxyPicker.Core.Models;

// ==================== 1. 7.0 统一连接状态与接管模式 ====================

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ConnectionPhase
{
    NotConfigured,      // 尚未添加来源或软件
    Disconnected,       // 已配置但未连接
    Checking,           // 预检配置、端口、来源与冲突
    AwaitingAuth,       // 等待首次服务安装或权限确认
    Connecting,         // 拉起内核、接管网络并核对
    Connected,          // 全部已分配线路可用
    PartiallyAvailable, // 部分线路故障/暂停，其他线路正常
    LimitedCoverage,    // 兼容模式或覆盖受限（诚实标注）
    Disconnecting,      // 正在断开并撤销本产品持有的接管
    RestorePending      // 检测到外部代理变更或恢复待人工处理
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum TakeoverMode
{
    EnhancedService,    // 增强接管（专用 Windows 服务 + TUN 虚拟网卡，正常使用免反复 UAC）
    CompatibleProxy,    // 兼容连接（无需服务，仅覆盖遵循 Windows 系统代理的连接）
    LocalInboundOnly    // 仅本机监听端口（供外部手动指定，绝不宣称全机已连接）
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ScopeMode
{
    SelectedAppsOnly,   // 仅选中软件（其余直连，默认推荐）
    SubscriptionRules,  // 按基础订阅规则分流（已选软件优先）
    ProxyAllRemaining,  // 其余全部走指定默认代理线路（保留固定保护与例外）
    DirectAllRemaining  // 其余全部直连（保留已选软件与固定保护，区别于断开）
}

// ==================== 2. 多来源（Source）与独立节点模型 ====================

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SourceKind
{
    SubscriptionUrl,    // 远程订阅链接
    LocalYamlFile,      // 本地 YAML/文本导入
    ShareLinks,         // 多协议分享链接集合
    StaticChannel       // 独立家宽/静态 SOCKS5/HTTP 落地来源
}

/// <summary>多订阅并行架构中的独立来源（每个来源拥有独立命名空间，绝不互相覆盖）。</summary>
public sealed class SourceRecord
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public SourceKind Kind { get; set; } = SourceKind.SubscriptionUrl;
    public string SourceUrl { get; set; } = "";
    public SubscriptionDownloadMode DownloadMode { get; set; } = SubscriptionDownloadMode.Auto;
    public string UserAgent { get; set; } = "";
    public int AutoUpdateHours { get; set; }
    public bool Enabled { get; set; } = true;

    /// <summary>是否作为「订阅规则模式」下的唯一基础规则来源（其余副来源仅提供节点/出站资源，不改全机 DNS/监听/规则）。</summary>
    public bool IsBaseRuleSource { get; set; }

    public string DetectedFormat { get; set; } = "";
    public int NodeCount { get; set; }
    public int GroupCount { get; set; }
    public int RuleCount { get; set; }
    public bool HasQuota { get; set; }
    public long UploadBytes { get; set; }
    public long DownloadBytes { get; set; }
    public long TotalBytes { get; set; }
    public DateTime? ExpireAtUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastUpdatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? LastAttemptAtUtc { get; set; }
    public string LastError { get; set; } = "";
    public long Revision { get; set; } = 1;

    /// <summary>解析出的本来源静态节点目录（每个节点带来源隔离的稳定内部 ID）。</summary>
    public List<SourceNodeRecord> Nodes { get; set; } = new();

    /// <summary>不支持字段、跳过行与隔离说明。</summary>
    public List<string> ParseWarnings { get; set; } = new();

    /// <summary>当 Kind == StaticChannel 时的静态入口信息（密码通过 DPAPI 加密）。</summary>
    public StaticLandingSpec? StaticLanding { get; set; }
}

public sealed class StaticLandingSpec
{
    public string Protocol { get; set; } = "socks5"; // socks5 | http
    public string Server { get; set; } = "";
    public int Port { get; set; } = 1080;
    public string Username { get; set; } = "";
    public string ProtectedPassword { get; set; } = "";
    public string? PlainPasswordInput { get; set; }
    public bool HasPassword => !string.IsNullOrEmpty(ProtectedPassword);
    public bool AllowUdp { get; set; }
    public string ExpectedExitIp { get; set; } = "";
    public string SupplierLabel { get; set; } = ""; // 例如用户自定义备注“美西家宽”，不冒充实测属性
}

/// <summary>来源内部的独立节点记录（即使两个来源都叫“东京 01”，内部 ID 和运行名彻底隔离）。</summary>
public sealed class SourceNodeRecord
{
    /// <summary>跨刷新尽量保持稳定的内部 ID（基于来源 ID + 协议 + 服务器 + 端口指纹或唯一名）。</summary>
    public string NodeId { get; set; } = "";
    public string SourceId { get; set; } = "";

    /// <summary>上游展示名称（例如“东京 01”）。</summary>
    public string DisplayName { get; set; } = "";

    /// <summary>编译到 Mihomo 里的唯一隔离名称（如 PP_S_src1_N01）。</summary>
    public string RuntimeProxyName { get; set; } = "";

    public string Protocol { get; set; } = "";
    public string Server { get; set; } = "";
    public int Port { get; set; }
    public bool SupportsUdp { get; set; } = true;

    /// <summary>节点名称/标签推断出的 ISO 两位国家代码（空表示未知）。</summary>
    public string InferredRegionCode { get; set; } = "";

    /// <summary>通过独立实测得到的 ISO 两位国家代码（空表示未实测）。</summary>
    public string VerifiedRegionCode { get; set; } = "";

    /// <summary>名称推断与实测地区是否发生冲突（冲突时严格池不盲猜）。</summary>
    public bool RegionConflict => !string.IsNullOrEmpty(InferredRegionCode) &&
                                  !string.IsNullOrEmpty(VerifiedRegionCode) &&
                                  !string.Equals(InferredRegionCode, VerifiedRegionCode, StringComparison.OrdinalIgnoreCase);

    public string EffectiveRegionCode => !string.IsNullOrEmpty(VerifiedRegionCode) ? VerifiedRegionCode : InferredRegionCode;
    public int LastDelayMs { get; set; } = -1;
    public double LastThroughputMBps { get; set; }
    public bool Alive { get; set; } = true;
    public string LastExitIp { get; set; } = "";
    public DateTime? LastCheckedAtUtc { get; set; }
}

// ==================== 3. 用途线路（RouteProfile）与选线策略 ====================

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RoutePurpose
{
    WorkFixed,          // 工作家宽 / 固定出口（故障暂停已识别新连接，不自动替换其他出口）
    DailyBrowse,        // 日常浏览（同地区/候选池内故障切换）
    DownloadDedicated,  // 大流量下载专线（支持故障 + 持续变慢换线，永不借用工作出口）
    Custom              // 自定义用途线路
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RegionConstraintMode
{
    Any,                // 不限地区
    SameAsAnchor,       // 与当前锁定锚点同地区（保存初始解析国家，绝不漂移）
    SpecificRegions     // 指定一个或多个 ISO 国家代码（如 JP, SG）
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum CandidatePoolMode
{
    ManualLock,         // 手选锁定单一节点/落地，不自动切换
    StrictPool,         // 严格候选池：只在勾选节点中选，空池绝不放宽
    PreferPool,         // 优先候选池：优先勾选节点，全部不可用时才在原允许来源/地区边界内扩展
    AllAllowed          // 允许边界内全部节点（仍严格受来源与地区约束）
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AutoSwitchMode
{
    Locked,             // 锁定出口（仅失效告警/暂停，绝不自动切换）
    FaultOnly,          // 连续两轮多目标失败且有合格同边界备用时自动切换
    FaultAndSustainedSlow // 故障切换 + 持续变慢（连续 3 窗口低速 + 真实需求 + 对照优 30% + 防抖/预算）时切换新连接
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FailureAction
{
    PauseNewConnections, // 严格阻断新连接（REJECT），不降级不借线（固定出口默认）
    NotifyOnly,          // 保留原目标或阻断并显著提醒，不静默切主组
    SwitchWithinBoundary // 仅在允许来源/地区/池内切换，无合格项则暂停并提示
}

public sealed class RouteProfile
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public RoutePurpose Purpose { get; set; } = RoutePurpose.DailyBrowse;
    public string AccentColor { get; set; } = "teal"; // teal | blue | amber | slate
    public bool Enabled { get; set; } = true;

    /// <summary>本线路明确允许使用的来源 ID 集合（按优先级排序；绝不跨出允许集借线）。</summary>
    public List<string> AllowedSourceIds { get; set; } = new();

    /// <summary>是否允许跨多个勾选来源做备用（必须由用户显式勾选）。</summary>
    public bool AllowCrossSourceFailover { get; set; }

    /// <summary>国家/地区约束。</summary>
    public RegionConstraintMode RegionMode { get; set; } = RegionConstraintMode.Any;
    public List<string> AllowedRegions { get; set; } = new(); // 例如 ["JP"] 或 ["SG","JP"]
    public string AnchorRegionCode { get; set; } = "";        // SameAsAnchor 模式锁定的原始国家码

    /// <summary>候选池策略与用户手选节点 ID 集合。</summary>
    public CandidatePoolMode PoolMode { get; set; } = CandidatePoolMode.AllAllowed;
    public List<string> CandidateNodeIds { get; set; } = new();

    /// <summary>当前生效/锁定的目标节点 ID（或静态通道来源 ID）。</summary>
    public string CurrentNodeId { get; set; } = "";
    public string ManualLockNodeId { get; set; } = "";
    public DateTime? ManualLockUntilUtc { get; set; }         // 空且 ManualLockNodeId 非空表示锁定至手动解除

    /// <summary>自动换线模式与失效动作。</summary>
    public AutoSwitchMode SwitchMode { get; set; } = AutoSwitchMode.FaultOnly;
    public FailureAction OnFailure { get; set; } = FailureAction.SwitchWithinBoundary;

    /// <summary>固定出口专属设置（前置节点、预期公网 IP 核对、UDP 防漏）。</summary>
    public bool IsFixedExit { get; set; }
    public string FixedFrontHopSourceId { get; set; } = "";
    public string FixedFrontHopNodeId { get; set; } = "";     // 空则直连固定落地或跟随指定来源首节点
    public FrontHopMode FrontHopMode { get; set; } = FrontHopMode.Direct;
    public bool RequireExpectedExitMatch { get; set; }
    public string ExpectedExitIp { get; set; } = "";
    public bool AllowUdp { get; set; } = true;

    /// <summary>持续慢速换线防抖与预算参数（T77 建议初值，可调可关）。</summary>
    public double BaselineMBps { get; set; } = 8.0;
    public int CooldownMinutes { get; set; } = 5;
    public int MaxAutoSwitchesPer30Min { get; set; } = 2;
    public int BackoffMinutes { get; set; } = 10;
    public bool AllowActiveThroughputProbe { get; set; }
    public double DailyProbeBudgetMiB { get; set; } = 10.0;
    public double UsedProbeTodayMiB { get; set; }
    public string ProbeBudgetDate { get; set; } = "";

    /// <summary>运行期实时状态（严格区分预期、上次成功、本次尝试与故障）。</summary>
    public string LastVerifiedExitIp { get; set; } = "";
    public string LastVerifiedRegion { get; set; } = "";
    public string LastVerifiedOrg { get; set; } = "";
    public int LastDelayMs { get; set; } = -1;
    public DateTime? LastVerifiedAtUtc { get; set; }
    public DateTime? LastAttemptAtUtc { get; set; }
    public string LastCheckError { get; set; } = "";
    public string RuntimeHealthState { get; set; } = "Ready"; // Ready | Healthy | Paused | Fault | Unverified
    public string RuntimeHealthReason { get; set; } = "";
    public int AssignedProbePort { get; set; } = -1;

    /// <summary>若此线路为某款软件的独立专属策略，记录归属软件 ID（8.0 自由分流：每软件默认独立，互不干扰）。</summary>
    public string OwnerAppId { get; set; } = "";

    /// <summary>最近一次自动换线的可撤销快照。</summary>
    public RouteSwitchRecord? LastSwitch { get; set; }
}

public sealed class RouteSwitchRecord
{
    public string Id { get; set; } = "";
    public string RouteId { get; set; } = "";
    public string RouteName { get; set; } = "";
    public DateTime AtUtc { get; set; } = DateTime.UtcNow;
    public string FromNodeId { get; set; } = "";
    public string FromNodeLabel { get; set; } = "";
    public string ToNodeId { get; set; } = "";
    public string ToNodeLabel { get; set; } = "";
    public string TriggerType { get; set; } = "";  // Fault | SustainedSlow | Manual | Undo
    public string ReasonSummary { get; set; } = "";
    public List<string> ExcludedCandidates { get; set; } = new();
    public string ImpactNote { get; set; } = "仅作用于后续新连接，已建立的长连接保持原路径";
    public bool CanUndo { get; set; } = true;
}

// ==================== 4. 应用身份、成员、待确认候选与绑定 ====================

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum MemberConfidence
{
    ConfirmedPrimary,       // 用户选定的主程序文件或包入口
    ConfirmedCompanion,     // 同专属安装根 + 同发布者/产品名或明确 Helper 自动纳入
    UserConfirmed,          // 经用户确认一次记住的独立成员
    PendingReview,          // 同名独立安装 / 独立 CLI / 父子唤起：待用户确认，不自动扩权
    UserRejected,           // 用户明确选择“分开，保持原网络”并记住
    SharedHostLimited       // 共享解释器/WebView2/系统宿主：严禁全局横扫，诚实标明受限
}

public sealed class AppMemberRecord
{
    public string FullPath { get; set; } = "";
    public string ExeName { get; set; } = "";
    public string Publisher { get; set; } = "";
    public string ProductName { get; set; } = "";
    public MemberConfidence Confidence { get; set; } = MemberConfidence.ConfirmedPrimary;
    public string Reason { get; set; } = "";
    public DateTime FirstSeenAtUtc { get; set; } = DateTime.UtcNow;
    public bool FileExists { get; set; } = true;
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum BindingDuration
{
    Permanent,              // 长期记住
    CurrentSessionOnly,     // 仅本次连接有效
    UntilEndOfToday         // 持续到今天结束
}

/// <summary>用户“选一次软件”的持久化应用身份与线路绑定（彻底独立于实时 PID 和进程快照）。</summary>
public sealed class AppBindingRecord
{
    public string Id { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string InstallId { get; set; } = "";       // 稳定安装键（PackageFamilyName 或规范化安装根+主文件）
    public string PrimaryExePath { get; set; } = "";
    public string PrimaryExeName { get; set; } = "";
    public string InstallRoot { get; set; } = "";
    public string Publisher { get; set; } = "";
    public string ProductName { get; set; } = "";
    public string AppUserModelId { get; set; } = "";
    public string PackageFamilyName { get; set; } = "";  // MSIX 稳定包族名（不含版本号，升级换目录后身份延续）
    public string PackageEntryId { get; set; } = "";     // MSIX 入口 ID（同包多独立产品区分键）
    public List<string> Aliases { get; set; } = new();   // 真实别名表（开始菜单名/产品名/主文件名/已确认后台名）
    public string CatalogSource { get; set; } = "";   // StartMenu | StoreApp | Uninstall | ManualFile | WindowPick | Running

    /// <summary>绑定的独立/共享策略 ID（空表示已移出或直连）。</summary>
    public string RouteId { get; set; } = "";
    public bool DirectOverride { get; set; }          // 显式强制直连例外
    public bool ProtectFromGlobal { get; set; }       // 禁止全局代理/全局直连覆盖此软件分配

    /// <summary>任意软件自愿随开随关联动（T67-L02）。</summary>
    public bool FollowAppAutoConnect { get; set; }
    public bool FollowAppAutoDisconnect { get; set; }

    /// <summary>已确认随本软件一起走该线路的程序文件成员。</summary>
    public List<AppMemberRecord> Members { get; set; } = new();

    /// <summary>更新或扫描发现的待用户确认的独立组件/CLI。</summary>
    public List<AppMemberRecord> PendingMembers { get; set; } = new();

    /// <summary>用户明确要求“分开”的成员路径（防止重复打扰）。</summary>
    public List<string> RejectedMemberPaths { get; set; } = new();

    public BindingDuration Duration { get; set; } = BindingDuration.Permanent;
    public DateTime? ExpiresAtUtc { get; set; }
    public bool Enabled { get; set; } = true;
    public bool Favorite { get; set; }
    public bool Hidden { get; set; }
    public int ManualSortOrder { get; set; }
    public int UseCount { get; set; }
    public DateTime? LastUsedAtUtc { get; set; }
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;

    /// <summary>运行期非持久化汇总字段（供首页与详情页展示真实证据）。</summary>
    public string IconDataUrl { get; set; } = "";
    public bool IconNeedsLightBackdrop { get; set; }  // 深色单色图标在深色主题下自动衬浅底，不反色
    public bool IsRunning { get; set; }
    public int RunningInstanceCount { get; set; }
    public int ActiveConnectionCount { get; set; }
    public string ObservedStatusLabel { get; set; } = "等待连接";
    public string LastObservedRoute { get; set; } = "";
    public DateTime? LastObservedAtUtc { get; set; }
    public bool HasSharedHostLimitation { get; set; }
    public string CoverageNote { get; set; } = "";
    public bool HasMixedOldConnections { get; set; }  // 换线后检测到仍有旧连接留在原出口
}

/// <summary>供“添加软件”与首次引导检索的统一应用目录项（未启动即可选，支持别名定位，绝不要求用户懂进程）。</summary>
public sealed class SoftwareCatalogEntry
{
    public string CatalogKey { get; set; } = "";
    public string StableIdentityKey { get; set; } = "";  // msix:<family>!<entry> 或 path:<norm>
    public string DisplayName { get; set; } = "";
    public string PrimaryExePath { get; set; } = "";
    public string PrimaryExeName { get; set; } = "";
    public string InstallRoot { get; set; } = "";
    public string Publisher { get; set; } = "";
    public string ProductName { get; set; } = "";
    public string AppUserModelId { get; set; } = "";
    public string PackageFamilyName { get; set; } = "";
    public string PackageEntryId { get; set; } = "";
    public List<string> Aliases { get; set; } = new();
    public string SourceTag { get; set; } = "";
    public string IconDataUrl { get; set; } = "";
    public bool IconNeedsLightBackdrop { get; set; }
    public bool IsRunning { get; set; }
    public bool IsAlreadySelected { get; set; }
    public string SelectedBindingId { get; set; } = "";
    public bool HasDuplicateName { get; set; }
    public bool IsSharedRuntime { get; set; }
    public List<AppMemberRecord> DiscoveredCompanions { get; set; } = new();
}

/// <summary>跨软件同路径规则冲突项（编译器前置唯一归属表拦截，绝不按列表顺序静默裁决）。</summary>
public sealed class PathOwnershipConflict
{
    public string Path { get; set; } = "";
    public List<string> AppIds { get; set; } = new();
    public List<string> AppNames { get; set; } = new();
    public List<string> Targets { get; set; } = new();
}

/// <summary>旧配置迁移时检测到的同软件重复记录策略冲突（必须由用户按订阅选择并支持撤销）。</summary>
public sealed class DuplicateBindingConflict
{
    public string SoftwareDisplayName { get; set; } = "";
    public string StableIdentityKey { get; set; } = "";
    public List<string> ConflictingBindingIds { get; set; } = new();
    public List<string> OptionLabels { get; set; } = new();
}

/// <summary>T67-A14 分通道实时时间序列采样点（与悬浮窗及自动换线监测共享同一事实源）。</summary>
public sealed class ChannelTimeSeriesPoint
{
    public long TimestampMs { get; set; }
    public Dictionary<string, long> DownBytesPerSecByChannel { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, long> UpBytesPerSecByChannel { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> ChannelLabels { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>受控独立目录 Windows 服务详细运行状态（区分便携目录与系统服务目录，支持已停止/旧路径清理）。</summary>
public sealed class ServiceRuntimeDetail
{
    public bool Installed { get; set; }
    public bool Running { get; set; }
    public string ServiceStatusText { get; set; } = "未安装";
    public string RegisteredBinaryPath { get; set; } = "";
    public string ExpectedManagedDir { get; set; } = "";
    public bool IsLegacyPortablePath { get; set; }
    public bool IsRunningPortable { get; set; }
    public bool CanUninstall { get; set; }
    public bool MihomoHashMismatch { get; set; }
    public bool ServiceBinaryOutdated { get; set; }
    public string OutdatedSummary { get; set; } = "";
}

// ==================== 5. 工作区、审计事件、变更预览与 7.0 总状态 ====================

public sealed class WorkspaceProfile
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";            // 如：开工、会议、夜间下载
    public string Description { get; set; } = "";
    public ScopeMode ScopeMode { get; set; } = ScopeMode.SelectedAppsOnly;
    public Dictionary<string, string> AppToRouteMap { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> LaunchOrderAppIds { get; set; } = new();
    public bool RequireRoutesReadyBeforeLaunch { get; set; } = true;
    public bool CloseOnlyLaunchedInstancesOnExit { get; set; } = true;
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class ActivityEventRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public DateTime AtUtc { get; set; } = DateTime.UtcNow;
    public string Level { get; set; } = "info";       // info | success | warn | error
    public string Category { get; set; } = "system";  // connection | switch | app | source | fault | migration
    public string Title { get; set; } = "";
    public string Detail { get; set; } = "";
    public string? RouteId { get; set; }
    public string? AppId { get; set; }
    public string? UndoSwitchId { get; set; }
}

public sealed class ChangePreviewItem
{
    public string AppName { get; set; } = "";
    public string OldRoute { get; set; } = "";
    public string NewRoute { get; set; } = "";
    public bool AffectsExistingConnections { get; set; }
    public string Note { get; set; } = "";
}

public sealed class ChangeImpactPreview
{
    public string Summary { get; set; } = "";
    public List<ChangePreviewItem> Items { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public bool HasProtectedRouteRisk { get; set; }
}

public sealed class V7Preferences
{
    public TakeoverMode PreferredTakeover { get; set; } = TakeoverMode.CompatibleProxy;
    public ScopeMode ScopeMode { get; set; } = ScopeMode.SelectedAppsOnly;
    public string DefaultRemainingRouteId { get; set; } = "";
    /// <summary>按软件模式下「其他软件」默认使用的订阅 ID（空表示其余软件直连）。</summary>
    public string DefaultRemainingSourceId { get; set; } = "";
    /// <summary>规则分流模式下的基础订阅 ID。</summary>
    public string BaseRuleSourceId { get; set; } = "";
    /// <summary>全局代理模式下统一使用的订阅 ID（失效时绝不隐式直连）。</summary>
    public string GlobalProxySourceId { get; set; } = "";
    public string Theme { get; set; } = "light"; // light | dark | system
    public bool PrivacyMaskIp { get; set; } = true;
    public bool CloseToTray { get; set; } = true;
    public bool LaunchAtStartup { get; set; }
    public bool AutoConnectOnLaunch { get; set; }
    public bool OpenWindowOnStartup { get; set; } = true;
    public bool ShowMiniMonitor { get; set; }
    public bool AllowLan { get; set; }
    public bool Ipv6 { get; set; }
    public int MixedPort { get; set; } = 7897;
    public int ControllerPort { get; set; } = 19090;
    public int ProbePort { get; set; } = 17899;
    public string TunStack { get; set; } = "mixed";
    public bool TunStrictRoute { get; set; } = true;
    public string SystemProxyBypass { get; set; } = "localhost;127.*;192.168.*;10.*;<local>";
    public string DelayTestUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public List<string> LanDirectExceptions { get; set; } = new() { "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12" };
    public List<CustomRuleOverride> CustomRules { get; set; } = new();
    public string AppSortMode { get; set; } = "smart"; // smart | manual | name
    public string LastWindowBounds { get; set; } = "";
    public bool MeteredNetworkPauseProbe { get; set; } = true;
    public bool PauseNormalRoutesActive { get; set; }
    public DateTime? PauseUntilUtc { get; set; }
    public string ActiveWorkspaceId { get; set; } = "";
    /// <summary>8.0 真实后台自动换线监测间隔（秒），允许用户按需调快或关闭。</summary>
    public int AutoMonitorIntervalSeconds { get; set; } = 10;
    public bool AutoMonitorEnabled { get; set; } = true;
    /// <summary>自定义单站/延迟测试超时期限（毫秒）。</summary>
    public int DelayTestTimeoutMs { get; set; } = 4000;
    public long Revision { get; set; } = 1;
}

/// <summary>持久化在磁盘的 8.0 统一根状态（向后兼容读取 7.0 状态，原子落盘 + last_known_good 快照保护）。</summary>
public sealed class V7PersistedState
{
    public int SchemaVersion { get; set; } = 8;
    public V7Preferences Preferences { get; set; } = new();
    public List<SourceRecord> Sources { get; set; } = new();
    public List<RouteProfile> Routes { get; set; } = new();
    public List<AppBindingRecord> AppBindings { get; set; } = new();
    public List<WorkspaceProfile> Workspaces { get; set; } = new();
    public List<ActivityEventRecord> Activities { get; set; } = new();
    public Dictionary<string, string> LearnedNodeRegions { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>向前端、托盘、悬浮小窗统一推送的权威实时状态快照（严格携带操作代次防过期翻绿）。</summary>
public sealed class V7StatusSnapshot
{
    public long Generation { get; set; }
    public string OperationId { get; set; } = "";
    public long StateRevision { get; set; }
    public ConnectionPhase Phase { get; set; } = ConnectionPhase.NotConfigured;
    public string Headline { get; set; } = "先添加一份订阅";
    public string Subtitle { get; set; } = "";
    public string PrimaryActionLabel { get; set; } = "添加订阅";
    public TakeoverMode ActiveTakeover { get; set; } = TakeoverMode.CompatibleProxy;
    public ScopeMode ScopeMode { get; set; } = ScopeMode.SelectedAppsOnly;
    public bool CoreRunning { get; set; }
    public int CorePid { get; set; }
    public string CoreVersion { get; set; } = "";
    public int MixedPort { get; set; }
    public bool ServiceInstalled { get; set; }
    public bool ServiceRunning { get; set; }
    public bool LegacyTaskDetected { get; set; }
    public bool SystemProxyActive { get; set; }
    public bool TunActive { get; set; }
    public bool HasPendingRestore { get; set; }
    public bool PauseNormalRoutesActive { get; set; }
    public DateTime? PauseUntilUtc { get; set; }
    public int SourceCount { get; set; }
    public int SelectedAppCount { get; set; }
    public int ProtectedAppCount { get; set; }
    public int PausedAppCount { get; set; }
    public int PendingMemberReviewCount { get; set; }
    public long UpSpeedBytes { get; set; }
    public long DownSpeedBytes { get; set; }
    public int ActiveConnectionCount { get; set; }
    public string CoreError { get; set; } = "";
    public List<string> Warnings { get; set; } = new();
    public List<string> ManagedNotices { get; set; } = new();
    public Dictionary<string, RouteTrafficSample> RouteSpeeds { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>8.0 后台自动换线监测器真实运行摘要。</summary>
    public bool AutoMonitorRunning { get; set; }
    public long AutoMonitorCycles { get; set; }
    public DateTime? AutoMonitorLastSampleAtUtc { get; set; }
    public string AutoMonitorSummary { get; set; } = "";
    /// <summary>8.0 随开随关守望状态（T67-L02）。</summary>
    public bool AppFollowWatchActive { get; set; }
    public string AppFollowWatchSummary { get; set; } = "";
    /// <summary>受控 Windows 服务详情（含是否已停止可卸载、是否旧便携路径）。</summary>
    public ServiceRuntimeDetail? ServiceDetail { get; set; }
    /// <summary>旧配置重复软件策略冲突清单（如有，阻断静默覆盖并提示用户选择）。</summary>
    public List<DuplicateBindingConflict> DuplicateConflicts { get; set; } = new();
    /// <summary>实时检测到的外部环境干扰摘要（第三方 TUN 网卡 / 外部系统代理 / 残留失效死代理）。</summary>
    public string ExternalTunConflict { get; set; } = "";
    public string ExternalProxyConflict { get; set; } = "";
    public bool ExternalProxyStale { get; set; }
}

public sealed class RouteTrafficSample
{
    public string RouteId { get; set; } = "";
    public string RouteName { get; set; } = "";
    public long UpBytesPerSec { get; set; }
    public long DownBytesPerSec { get; set; }
    public int ActiveConnections { get; set; }
    public int DelayMs { get; set; } = -1;
}

public sealed class MigrationPreviewResult
{
    public bool FoundLegacyData { get; set; }
    public string LegacyVersionLabel { get; set; } = "";
    public int SourceCount { get; set; }
    public int FixedChannelCount { get; set; }
    public int AppRuleCount { get; set; }
    public List<string> Notices { get; set; } = new();
    public List<string> UnsupportedFields { get; set; } = new();
}

/// <summary>单软件一键诊断检查项（真实核查结果 + 可直接执行的一键修复动作键）。</summary>
public sealed class AppDiagnosticCheckItem
{
    public string Title { get; set; } = "";
    public string Status { get; set; } = "unknown"; // ok | warn | error | unknown
    public string Detail { get; set; } = "";
    public string ActionKey { get; set; } = "";     // close_stale | switch_fastest | review_pending | clear_stale_proxy | connect_now
    public string ActionLabel { get; set; } = "";
}

/// <summary>单软件一键「为什么打不开」真实验证诊断报告。</summary>
public sealed class AppDiagnosticReport
{
    public string AppId { get; set; } = "";
    public string AppName { get; set; } = "";
    public DateTime CheckedAtUtc { get; set; } = DateTime.UtcNow;
    public string OverallStatus { get; set; } = "unknown"; // ok | warn | error | unknown
    public string Summary { get; set; } = "";
    public string CurrentNodeName { get; set; } = "";
    public int CurrentNodeDelayMs { get; set; } = -1;
    public string VerifiedExitIp { get; set; } = "";
    public string VerifiedExitRegion { get; set; } = "";
    public int ActiveProxyConnections { get; set; }
    public int ActiveDirectConnections { get; set; }
    public int ActiveRejectConnections { get; set; }
    public int PendingMemberCount { get; set; }
    public List<AppDiagnosticCheckItem> Checks { get; set; } = new();
}
