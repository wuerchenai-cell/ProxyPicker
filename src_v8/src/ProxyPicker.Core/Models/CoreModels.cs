using System.Text.Json.Serialization;

namespace ProxyPicker.Core.Models;

/// <summary>用户选择的顶层路由模式。</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RoutingMode
{
    Rule,
    Global,
    Direct
}

/// <summary>单个应用（进程组）的新连接分流策略。</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AppRoutingPolicy
{
    FollowDefault,
    Proxy,
    Direct,
    FixedIp
}

/// <summary>订阅来源类型。</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProfileSourceKind
{
    Url,
    LocalFile,
    YamlText,
    ShareLinks
}

/// <summary>订阅拉取通道策略。</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SubscriptionDownloadMode
{
    Auto,
    Direct,
    SystemProxy,
    CoreProxy
}

/// <summary>固定 IP 通道的前置中转策略。</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FrontHopMode
{
    FollowPrimary,
    PinnedNode,
    Direct
}

/// <summary>本地配置文件读取状态（严格区分初次无文件与文件损坏）。</summary>
public enum StorageReadState
{
    NotFound,
    Ok,
    RecoveredFromLastKnownGood,
    Corrupted
}

/// <summary>订阅配置项。</summary>
public sealed class SubscriptionProfile
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public ProfileSourceKind SourceKind { get; set; } = ProfileSourceKind.Url;
    public string SourceUrl { get; set; } = "";
    public SubscriptionDownloadMode DownloadMode { get; set; } = SubscriptionDownloadMode.Auto;
    public string UserAgent { get; set; } = "clash-verge/v2.2.3";
    public int AutoUpdateHours { get; set; } = 0;

    public int ProxyCount { get; set; }
    public int GroupCount { get; set; }
    public int RuleCount { get; set; }
    public string DetectedFormat { get; set; } = "";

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
}

/// <summary>应用分流规则（面向真实软件，支持自动多进程归组与规范路径精确隔离）。</summary>
public sealed class AppRuleEntry
{
    public string Id { get; set; } = "";
    public string AppName { get; set; } = "";
    public string ExeName { get; set; } = "";
    public string FullPath { get; set; } = "";

    /// <summary>是否按完整路径精确匹配（用于区分同名不同安装目录的软件）。</summary>
    public bool MatchByFullPath { get; set; }

    /// <summary>归属同一软件的额外可执行文件名或完整路径（随 MatchByFullPath 保持一致作用域）。</summary>
    public List<string> AssociatedProcesses { get; set; } = new();

    public AppRoutingPolicy Policy { get; set; } = AppRoutingPolicy.Proxy;

    /// <summary>当 Policy=Proxy 时，可指定特定策略组或节点名；留空表示走当前主策略组。</summary>
    public string TargetProxy { get; set; } = "";

    /// <summary>当 Policy=FixedIp 时，指向 FixedIpChannel.Id。</summary>
    public string FixedIpId { get; set; } = "";

    public bool Favorite { get; set; }
    public bool Enabled { get; set; } = true;
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;

    public AppRuleEntry Clone() => new()
    {
        Id = Id,
        AppName = AppName,
        ExeName = ExeName,
        FullPath = FullPath,
        MatchByFullPath = MatchByFullPath,
        AssociatedProcesses = new List<string>(AssociatedProcesses),
        Policy = Policy,
        TargetProxy = TargetProxy,
        FixedIpId = FixedIpId,
        Favorite = Favorite,
        Enabled = Enabled,
        UpdatedAtUtc = UpdatedAtUtc
    };
}

/// <summary>可视化链式固定 IP 落地通道。</summary>
public sealed class FixedIpChannel
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Protocol { get; set; } = "socks5"; // socks5 | http
    public string Server { get; set; } = "";
    public int Port { get; set; } = 1080;
    public string Username { get; set; } = "";

    /// <summary>落盘时仅存储 DPAPI 加密后的密文 Base64；运行时内存中按需解密。</summary>
    public string ProtectedPassword { get; set; } = "";

    /// <summary>仅用于前端提交新密码时临时承载，落盘前会被清空并转存入 ProtectedPassword。</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PlainPasswordInput { get; set; }

    public bool HasPassword => !string.IsNullOrEmpty(ProtectedPassword);

    public FrontHopMode FrontHopMode { get; set; } = FrontHopMode.FollowPrimary;
    public string FrontHopNode { get; set; } = "";

    /// <summary>是否允许 UDP（关闭时自动拦截绑定应用的 UDP/QUIC 防止绕过固定 IP 泄漏）。</summary>
    public bool AllowUdp { get; set; }

    /// <summary>前置节点或通道失效时严格阻断（REJECT），绝不静默降级直连。</summary>
    public bool FailClosed { get; set; } = true;

    public string ExpectedExitIp { get; set; } = "";
    public bool Enabled { get; set; } = true;

    /// <summary>通道关键路由参数的指纹，用于修改后立即让旧探测结果失效并拒绝迟到异步结果回写。</summary>
    public string ConfigFingerprint { get; set; } = "";

    // 最近一次成功探测结果（与“本次尝试失败”严格分离）
    public string LastExitIp { get; set; } = "";
    public string LastCountry { get; set; } = "";
    public string LastCity { get; set; } = "";
    public string LastAsn { get; set; } = "";
    public string LastOrg { get; set; } = "";
    public string LastIpType { get; set; } = "";
    public int LastDelayMs { get; set; } = -1;
    public DateTime? LastVerifiedAtUtc { get; set; }
    public string LastDataSource { get; set; } = "";

    // 最近一次探测尝试状态（成功时清空错误；失败时绝不覆盖 LastVerifiedAtUtc）
    public DateTime? LastAttemptAtUtc { get; set; }
    public string LastCheckError { get; set; } = "";

    // 编译期健康摘要（仅运行时回填）
    public bool RuntimeHealthy { get; set; } = true;
    public string RuntimeHealthReason { get; set; } = "";
    public bool ProbeReady { get; set; }

    public FixedIpChannel Clone() => new()
    {
        Id = Id,
        Name = Name,
        Protocol = Protocol,
        Server = Server,
        Port = Port,
        Username = Username,
        ProtectedPassword = ProtectedPassword,
        PlainPasswordInput = PlainPasswordInput,
        FrontHopMode = FrontHopMode,
        FrontHopNode = FrontHopNode,
        AllowUdp = AllowUdp,
        FailClosed = FailClosed,
        ExpectedExitIp = ExpectedExitIp,
        Enabled = Enabled,
        ConfigFingerprint = ConfigFingerprint,
        LastExitIp = LastExitIp,
        LastCountry = LastCountry,
        LastCity = LastCity,
        LastAsn = LastAsn,
        LastOrg = LastOrg,
        LastIpType = LastIpType,
        LastDelayMs = LastDelayMs,
        LastVerifiedAtUtc = LastVerifiedAtUtc,
        LastDataSource = LastDataSource,
        LastAttemptAtUtc = LastAttemptAtUtc,
        LastCheckError = LastCheckError,
        RuntimeHealthy = RuntimeHealthy,
        RuntimeHealthReason = RuntimeHealthReason,
        ProbeReady = ProbeReady
    };
}

/// <summary>用户独立自定义规则覆写项（与订阅解耦，订阅更新永不冲掉）。</summary>
public sealed class CustomRuleOverride
{
    public string Id { get; set; } = "";
    public string RuleExpression { get; set; } = ""; // 例如 DOMAIN-SUFFIX,example.com,DIRECT
    public string Note { get; set; } = "";
    public bool Enabled { get; set; } = true;
}

/// <summary>全局客户端设置。</summary>
public sealed class AppSettings
{
    public long Revision { get; set; } = 1;
    public RoutingMode RoutingMode { get; set; } = RoutingMode.Rule;

    /// <summary>白名单模式：在规则模式下未配置的应用默认直连，仅明确设为走代理/固定IP的应用走代理。</summary>
    public bool WhitelistMode { get; set; } = false;

    /// <summary>切全局/直连模式时是否仍优先保护固定 IP 应用（防止敏感业务账号串 IP 或泄漏真实 IP）。</summary>
    public bool ProtectFixedIpInGlobalMode { get; set; } = true;

    public string ActiveProfileId { get; set; } = "";
    public string PreferredPrimaryGroup { get; set; } = "";

    public int MixedPort { get; set; } = 7897;
    public int ControllerPort { get; set; } = 19090;
    public int ProbePort { get; set; } = 17899;

    public bool AllowLan { get; set; } = false;
    public bool Ipv6 { get; set; } = false;
    public bool UnifiedDelay { get; set; } = true;

    /// <summary>默认保守：初次未配置订阅时绝不擅自覆盖系统代理，用户导入订阅并启动后按需开启。</summary>
    public bool AutoStartCoreOnLaunch { get; set; } = false;
    public bool AutoEnableSystemProxyOnStart { get; set; } = false;
    public bool TunEnabledDesired { get; set; } = false;
    public string TunStack { get; set; } = "mixed"; // mixed | system | gvisor
    public bool TunStrictRoute { get; set; } = true;

    public string SystemProxyBypass { get; set; } =
        "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    public string DelayTestUrl { get; set; } = "https://www.gstatic.com/generate_204";
    public string Theme { get; set; } = "light"; // light | dark | system（默认清透工业浅色）
    public bool CloseToTray { get; set; } = true;
    public bool LaunchAtStartup { get; set; } = false;
    public bool PrivacyMaskIp { get; set; } = true;

    /// <summary>节点收藏与最近使用（高频日用切换）。</summary>
    public List<string> FavoriteNodes { get; set; } = new();
    public List<string> RecentNodes { get; set; } = new();

    /// <summary>用户独立前置自定义规则（与订阅分离）。</summary>
    public List<CustomRuleOverride> CustomRules { get; set; } = new();

    public AppSettings Clone() => new()
    {
        Revision = Revision,
        RoutingMode = RoutingMode,
        WhitelistMode = WhitelistMode,
        ProtectFixedIpInGlobalMode = ProtectFixedIpInGlobalMode,
        ActiveProfileId = ActiveProfileId,
        PreferredPrimaryGroup = PreferredPrimaryGroup,
        MixedPort = MixedPort,
        ControllerPort = ControllerPort,
        ProbePort = ProbePort,
        AllowLan = AllowLan,
        Ipv6 = Ipv6,
        UnifiedDelay = UnifiedDelay,
        AutoStartCoreOnLaunch = AutoStartCoreOnLaunch,
        AutoEnableSystemProxyOnStart = AutoEnableSystemProxyOnStart,
        TunEnabledDesired = TunEnabledDesired,
        TunStack = TunStack,
        TunStrictRoute = TunStrictRoute,
        SystemProxyBypass = SystemProxyBypass,
        DelayTestUrl = DelayTestUrl,
        Theme = Theme,
        CloseToTray = CloseToTray,
        LaunchAtStartup = LaunchAtStartup,
        PrivacyMaskIp = PrivacyMaskIp,
        FavoriteNodes = new List<string>(FavoriteNodes),
        RecentNodes = new List<string>(RecentNodes),
        CustomRules = CustomRules.Select(r => new CustomRuleOverride
        {
            Id = r.Id,
            RuleExpression = r.RuleExpression,
            Note = r.Note,
            Enabled = r.Enabled
        }).ToList()
    };
}

/// <summary>生效规则可视化检查项。</summary>
public sealed class EffectiveRuleItem
{
    public int Index { get; set; }
    public string Source { get; set; } = ""; // 应用分流 | 固定IP防漏 | 自定义规则 | 订阅规则 | 模式兜底
    public string Expression { get; set; } = "";
}

/// <summary>Mihomo 内核与接管运行态快照（策略、实际内核模式、接管状态、出口观测完全分层）。</summary>
public sealed class RuntimeStatusSnapshot
{
    public long ConfigGeneration { get; set; }
    public bool CoreRunning { get; set; }
    public int CorePid { get; set; }
    public string CoreVersion { get; set; } = "";
    public string CoreError { get; set; } = "";
    public bool StorageCorrupted { get; set; }
    public string StorageWarning { get; set; } = "";

    public RoutingMode RoutingMode { get; set; } = RoutingMode.Rule;
    /// <summary>Mihomo 内核当前实际运行的底层 mode（rule / global / direct）。受保护模式下可能为 rule 实现等效全局/直连。</summary>
    public string ActualKernelMode { get; set; } = "rule";
    public bool ProtectedRuleGuardActive { get; set; }
    public bool WhitelistMode { get; set; }

    public bool SystemProxyEnabled { get; set; }
    public string SystemProxyServer { get; set; } = "";
    public bool HasPendingLeaseRestore { get; set; }
    public bool TunActive { get; set; }
    public bool IsElevatedAdmin { get; set; }
    public bool TunServiceInstalled { get; set; }
    public bool TunServiceRunning { get; set; }

    public int MixedPort { get; set; }
    public int ControllerPort { get; set; }
    public string ActiveProfileId { get; set; } = "";
    public string ActiveProfileName { get; set; } = "";

    // 规则模式主组与 GLOBAL 组叶节点分开汇报，杜绝 P1-09 张冠李戴
    public string PrimaryGroupName { get; set; } = "";
    public string PrimaryNodeName { get; set; } = "";
    public int PrimaryNodeDelayMs { get; set; } = -1;
    public string GlobalNodeName { get; set; } = "";
    public string EffectiveDefaultRouteLabel { get; set; } = "";

    public int ProtectedFixedIpAppCount { get; set; }
    public int BlockedFixedIpAppCount { get; set; }
    public bool HasFixedIpAlert { get; set; }

    public long UpSpeedBytes { get; set; }
    public long DownSpeedBytes { get; set; }
    public long TotalUploadBytes { get; set; }
    public long TotalDownloadBytes { get; set; }
    public int ActiveConnectionCount { get; set; }

    public List<string> Warnings { get; set; } = new();
    public List<string> ManagedFieldNotices { get; set; } = new();
}

/// <summary>通用操作回执。</summary>
public sealed class OperationResult
{
    public bool Ok { get; set; }
    public string Message { get; set; } = "";
    public string Detail { get; set; } = "";
    public object? Data { get; set; }

    public static OperationResult Success(string message, object? data = null, string detail = "") =>
        new() { Ok = true, Message = message, Data = data, Detail = detail };

    public static OperationResult Fail(string message, string detail = "") =>
        new() { Ok = false, Message = message, Detail = detail };
}

/// <summary>策略组与代理节点信息。</summary>
public sealed class ProxyNodeInfo
{
    public string Name { get; set; } = "";
    public string Type { get; set; } = "";
    public bool Udp { get; set; }
    public int DelayMs { get; set; } = -1;
    public bool Alive { get; set; }
}

public sealed class ProxyGroupInfo
{
    public string Name { get; set; } = "";
    public string Type { get; set; } = "";
    public string Now { get; set; } = "";
    public List<string> All { get; set; } = new();
    public bool IsSelectable =>
        string.Equals(Type, "Selector", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Type, "Fallback", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Type, "URLTest", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Type, "LoadBalance", StringComparison.OrdinalIgnoreCase);
}

public sealed class ProxyOverviewResponse
{
    public string PrimaryGroup { get; set; } = "";
    public string GlobalLeafNode { get; set; } = "";
    public List<ProxyGroupInfo> Groups { get; set; } = new();
    public Dictionary<string, ProxyNodeInfo> Nodes { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>发现并归组后的 Windows 应用视图项。</summary>
public sealed class DiscoveredAppItem
{
    public string AppKey { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string ExeName { get; set; } = "";
    public string FullPath { get; set; } = "";
    public string InstallDir { get; set; } = "";
    public string IconDataUrl { get; set; } = "";
    public bool IsRunning { get; set; }
    public int ProcessCount { get; set; }
    public long MemoryBytes { get; set; }
    public List<ProcessMemberItem> Processes { get; set; } = new();

    // 实时连接聚合（支持多条不同出口并存计数，不以末项覆盖）
    public int ActiveConnections { get; set; }
    public long UpSpeedBytes { get; set; }
    public long DownSpeedBytes { get; set; }
    public string LastObservedChain { get; set; } = "";
    public Dictionary<string, int> ObservedChainCounts { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    // 已保存规则映射
    public string? RuleId { get; set; }
    public AppRoutingPolicy Policy { get; set; } = AppRoutingPolicy.FollowDefault;
    public string TargetProxy { get; set; } = "";
    public string FixedIpId { get; set; } = "";
    public bool MatchByFullPath { get; set; }
    public bool Favorite { get; set; }
    public bool HasSameNameConflict { get; set; }
    public List<string> SavedAssociatedProcesses { get; set; } = new();
}

public sealed class ProcessMemberItem
{
    public int Pid { get; set; }
    public string ExeName { get; set; } = "";
    public string FullPath { get; set; } = "";
    public long MemoryBytes { get; set; }
    public string WindowTitle { get; set; } = "";
    public int ParentPid { get; set; }
}

/// <summary>实时连接明细项。</summary>
public sealed class LiveConnectionItem
{
    public string Id { get; set; } = "";
    public string Process { get; set; } = "";
    public string ProcessPath { get; set; } = "";
    public string Host { get; set; } = "";
    public string DestinationIp { get; set; } = "";
    public string DestinationPort { get; set; } = "";
    public string Network { get; set; } = "";
    public string Type { get; set; } = "";
    public string Rule { get; set; } = "";
    public string RulePayload { get; set; } = "";
    public List<string> Chains { get; set; } = new();
    public long Upload { get; set; }
    public long Download { get; set; }
    public string StartTime { get; set; } = "";
}

/// <summary>日志条目。</summary>
public sealed class KernelLogItem
{
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public string Level { get; set; } = "info";
    public string Source { get; set; } = "core";
    public string Message { get; set; } = "";
}

/// <summary>出口 IP 质量探测结果。</summary>
public sealed class IpProbeResult
{
    public bool Ok { get; set; }
    public string Error { get; set; } = "";
    public string ExitIp { get; set; } = "";
    public string Country { get; set; } = "";
    public string CountryCode { get; set; } = "";
    public string Region { get; set; } = "";
    public string City { get; set; } = "";
    public string Asn { get; set; } = "";
    public string Org { get; set; } = "";
    public string IpType { get; set; } = "未知";
    public int DelayMs { get; set; } = -1;
    public string DataSource { get; set; } = "";
    public DateTime CheckedAtUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>加密完整迁移包预览信息。</summary>
public sealed class MigrationBundlePreview
{
    public bool Ok { get; set; }
    public string Error { get; set; } = "";
    public DateTime ExportedAtUtc { get; set; }
    public int ProfileCount { get; set; }
    public int AppRuleCount { get; set; }
    public int FixedIpCount { get; set; }
    public bool IncludesFixedIpPasswords { get; set; }
}
