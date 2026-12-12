using System;
using System.Collections.Generic;
using System.Linq;

namespace ProxyPicker.Core.Models
{
    public enum RouteChannel
    {
        Direct = 0,
        PrimaryProxy = 1,
        StaticChannel = 2
    }

    public enum SplitMode
    {
        Whitelist = 0,
        Compat = 1
    }

    public enum ThemePreference
    {
        System = 0,
        Dark = 1,
        Light = 2
    }

    public enum StaticHopMode
    {
        Auto = 0,
        Follow = 1,
        Pin = 2,
        Direct = 3
    }

    /// <summary>用户意图账本加载四态（T59 第 2 节：严格区分正常加载、零软件、无旧账本、读盘错误）。</summary>
    public enum IntentLoadState
    {
        NoLedger = 0,
        EmptyList = 1,
        Loaded = 2,
        ReadError = 3
    }

    /// <summary>settings.json 加载状态（R02：严格区分文件不存在、正常加载、与损坏不可读，损坏时禁止推定恢复接管）。</summary>
    public enum SettingsLoadState
    {
        NotFound = 0,
        Loaded = 1,
        ReadError = 2
    }

    /// <summary>内核同步多态透明标识：严格区分等待 Clash、磁盘已保存、内核已确认、已观察到实际连接、暂停、以及错误。</summary>
    public enum RoutingSyncState
    {
        WaitingForClash = 0,
        Idle = 1,
        SavedPendingKernel = 2,
        KernelConfirmed = 3,
        ObservedConnected = 4,
        AwaitingRecovery = 5,
        Suspended = 6,
        Error = 7
    }

    /// <summary>外网服务体检四档状态：明确区分能连到服务、接口需登录、被限流、服务端异常、与超时不可达。</summary>
    public enum ServiceProbeStatus
    {
        Unknown = 0,
        Reachable = 1,
        AuthRequired = 2,
        RateLimited = 3,
        ServerError = 4,
        TimeoutOrUnreachable = 5
    }

    /// <summary>固定 IP 通道健康状态：严格区分配置存在、通道可连、出口已核实、出口不一致与通道不可用。</summary>
    public enum StaticHealthStage
    {
        NotConfigured = 0,
        ConfiguredOnly = 1,
        ChannelReachable = 2,
        ExitVerified = 3,
        Unavailable = 4,
        ExitMismatch = 5
    }

    /// <summary>单条活跃连接相对最近一次规则生效时间的建立时序关系。</summary>
    public enum ConnectionAgeRelation
    {
        Unknown = 0,
        BeforePolicyEffective = 1,
        AfterPolicyEffective = 2
    }

    /// <summary>单个应用四维观测中的“实际连接走向”唯一判定结论（首页、连接页、托盘与故障报告共用）。</summary>
    public enum AppObservationVerdict
    {
        NoSample = 0,
        LocalOnly = 1,
        MatchedExpected = 2,
        LegacyOnly = 3,
        UnknownAgeConflict = 4,
        NewMismatch = 5,
        MixedLegacyAndMatched = 6,
        Blocked = 7
    }

    /// <summary>线路与业务连通性测试目标预设（默认通用办公，不再绑定特定 AI 业务）。</summary>
    public enum ProbePresetKind
    {
        GeneralOffice = 0,
        Developer = 1,
        AiServices = 2,
        Custom = 3
    }

    /// <summary>共享运行时分类：区分可独立启动的业务/脚本运行时与系统共享 UI 渲染宿主（如 WebView2）。</summary>
    public enum SharedRuntimeKind
    {
        CliOrServiceRuntime = 0,
        EmbeddedUiRenderer = 1
    }

    /// <summary>检测到多个应用共用同一运行时可执行文件（如公共 node.exe）时的显式诚实告警。</summary>
    public sealed class SharedRuntimeWarning
    {
        public SharedRuntimeKind Kind { get; set; } = SharedRuntimeKind.CliOrServiceRuntime;
        public string OwnerExe { get; set; } = "";
        public string SharedExePath { get; set; } = "";
        public List<string> ConflictingApps { get; set; } = new List<string>();
        public string Message { get; set; } = "";
        /// <summary>供用户独立启动该 Agent 的进程级代理参考命令（仅对可命令行独立启动的业务运行时提供，绝不对 WebView2 等 UI 渲染组件生成）。</summary>
        public string StandaloneLaunchHint { get; set; } = "";
        /// <summary>是否真正构成需要首页横幅提醒的双业务应用运行时冲突（单一判断源，首页顶栏与底栏共用）。</summary>
        public bool RequiresBannerAlert => Kind == SharedRuntimeKind.CliOrServiceRuntime && ConflictingApps != null && ConflictingApps.Count > 0;

        public SharedRuntimeWarning Clone() => new SharedRuntimeWarning
        {
            Kind = Kind,
            OwnerExe = OwnerExe ?? "",
            SharedExePath = SharedExePath ?? "",
            ConflictingApps = ConflictingApps != null ? new List<string>(ConflictingApps) : new List<string>(),
            Message = Message ?? "",
            StandaloneLaunchHint = StandaloneLaunchHint ?? ""
        };
    }

    /// <summary>单条软件或路径分流规则。</summary>
    public sealed class AppRouteRule
    {
        public string Exe { get; set; } = "";
        public string PathRegex { get; set; } = "";
        public RouteChannel Channel { get; set; } = RouteChannel.PrimaryProxy;
        public string StaticChannelId { get; set; } = StaticChannelProfile.DefaultChannelId;
        public string CustomPolicy { get; set; } = "";

        public bool IsPathRule => !string.IsNullOrWhiteSpace(PathRegex);

        public AppRouteRule Clone() => new AppRouteRule
        {
            Exe = Exe ?? "",
            PathRegex = PathRegex ?? "",
            Channel = Channel,
            StaticChannelId = string.IsNullOrWhiteSpace(StaticChannelId) ? StaticChannelProfile.DefaultChannelId : StaticChannelId,
            CustomPolicy = CustomPolicy ?? ""
        };
    }

    /// <summary>单个专属固定 IP 通道配置（仅通过 DPAPI 加密持久化，绝不明文落盘）。</summary>
    public sealed class StaticChannelProfile
    {
        public const string DefaultChannelId = "default";
        public const string DefaultProxyName = "PP-STATIC-OUT";
        public const string DefaultHopGroupName = "PP-STATIC-HOP";

        public string Id { get; set; } = DefaultChannelId;
        public string Name { get; set; } = "独立固定IP";
        public bool Enabled { get; set; }
        public string Protocol { get; set; } = "socks5";
        public string Host { get; set; } = "";
        public int Port { get; set; }
        public string Username { get; set; } = "";
        public string Password { get; set; } = "";
        public bool AllowUdp { get; set; }
        public StaticHopMode HopMode { get; set; } = StaticHopMode.Auto;
        public string PinnedHopNode { get; set; } = "";
        public string AutoBestHopNode { get; set; } = "";
        public int AutoBestDelayMs { get; set; } = -1;
        public long AutoBestUpdatedAtTicks { get; set; }
        public List<string> AutoBestHopPool { get; set; } = new List<string>();

        public bool IsUsable => Enabled && !string.IsNullOrWhiteSpace(Host) && Port > 0 && Port <= 65535;

        public string ClashProxyName => string.Equals(Id, DefaultChannelId, StringComparison.OrdinalIgnoreCase)
            ? DefaultProxyName
            : ("PP-STATIC-OUT-" + Id.Trim().ToUpperInvariant());

        public string ClashHopGroupName => string.Equals(Id, DefaultChannelId, StringComparison.OrdinalIgnoreCase)
            ? DefaultHopGroupName
            : ("PP-STATIC-HOP-" + Id.Trim().ToUpperInvariant());

        public string MaskedEndpoint => string.IsNullOrWhiteSpace(Host)
            ? "未配置"
            : (MaskHost(Host) + ":" + Port);

        static string MaskHost(string host)
        {
            string h = (host ?? "").Trim();
            string[] parts = h.Split('.');
            if (parts.Length == 4) return parts[0] + "." + parts[1] + ".*.*";
            if (h.Length > 6) return h.Substring(0, 3) + "***" + h.Substring(h.Length - 3);
            return h;
        }

        public StaticChannelProfile Clone() => new StaticChannelProfile
        {
            Id = string.IsNullOrWhiteSpace(Id) ? DefaultChannelId : Id,
            Name = Name ?? "独立固定IP",
            Enabled = Enabled,
            Protocol = string.IsNullOrWhiteSpace(Protocol) ? "socks5" : Protocol.Trim().ToLowerInvariant(),
            Host = (Host ?? "").Trim(),
            Port = Port,
            Username = Username ?? "",
            Password = Password ?? "",
            AllowUdp = AllowUdp,
            HopMode = HopMode,
            PinnedHopNode = PinnedHopNode ?? "",
            AutoBestHopNode = AutoBestHopNode ?? "",
            AutoBestDelayMs = AutoBestDelayMs,
            AutoBestUpdatedAtTicks = AutoBestUpdatedAtTicks,
            AutoBestHopPool = AutoBestHopPool != null ? new List<string>(AutoBestHopPool) : new List<string>()
        };
    }

    public sealed class StaticChannelVault
    {
        public string ActiveDefaultChannelId { get; set; } = StaticChannelProfile.DefaultChannelId;
        public List<StaticChannelProfile> Channels { get; set; } = new List<StaticChannelProfile>();

        public List<StaticChannelProfile> GetActiveChannels() =>
            (Channels ?? new List<StaticChannelProfile>()).Where(c => c != null && c.IsUsable).ToList();

        /// <summary>
        /// 严格按通道 ID 精确查找固定 IP 配置：
        /// - 若指定了非空 id 且该 id 已被删除，必须返回 null（触发 Fail-Closed 阻断），严禁静默回退到其他通道造成串 IP！
        /// - 仅当 id 为空时解析 ActiveDefaultChannelId（同样只精确匹配该 ID）。
        /// </summary>
        public StaticChannelProfile FindById(string id)
        {
            string key = string.IsNullOrWhiteSpace(id) ? ActiveDefaultChannelId : id.Trim();
            if (string.IsNullOrWhiteSpace(key)) return null;
            return Channels?.FirstOrDefault(c => c != null && string.Equals(c.Id, key, StringComparison.OrdinalIgnoreCase));
        }

        public StaticChannelVault Clone() => new StaticChannelVault
        {
            ActiveDefaultChannelId = string.IsNullOrWhiteSpace(ActiveDefaultChannelId) ? StaticChannelProfile.DefaultChannelId : ActiveDefaultChannelId,
            Channels = (Channels ?? new List<StaticChannelProfile>()).Where(c => c != null).Select(c => c.Clone()).ToList()
        };
    }

    public sealed class CompanionConfig
    {
        public bool FollowEnabled { get; set; }
        public string FollowAppExe { get; set; } = "";
        public string FollowAppPath { get; set; } = "";
        public string FollowAppName { get; set; } = "";
        public bool FollowAutoExit { get; set; } = true;
        public bool FollowWatchAtLogon { get; set; } = true;
        public bool LaunchAppsEnabled { get; set; }
        public bool LaunchAppsOnFollow { get; set; } = true;
        public List<string> LaunchAppPaths { get; set; } = new List<string>();
        public int GracefulCloseTimeoutMs { get; set; } = 5000;

        public CompanionConfig Clone() => new CompanionConfig
        {
            FollowEnabled = FollowEnabled,
            FollowAppExe = FollowAppExe ?? "",
            FollowAppPath = FollowAppPath ?? "",
            FollowAppName = FollowAppName ?? "",
            FollowAutoExit = FollowAutoExit,
            FollowWatchAtLogon = FollowWatchAtLogon,
            LaunchAppsEnabled = LaunchAppsEnabled,
            LaunchAppsOnFollow = LaunchAppsOnFollow,
            LaunchAppPaths = LaunchAppPaths != null ? new List<string>(LaunchAppPaths) : new List<string>(),
            GracefulCloseTimeoutMs = GracefulCloseTimeoutMs
        };
    }

    /// <summary>持久化全局设置（100% 兼容读取既有 settings.json 字段）。</summary>
    public sealed class AppSettingsData
    {
        public SplitMode Mode { get; set; } = SplitMode.Whitelist;
        public ThemePreference Theme { get; set; } = ThemePreference.System;
        public bool RepairSuspended { get; set; }
        /// <summary>R03：点击暂停或退出时若控制接口失联，记录待补做撤销标志；控制恢复后仅补做未完成的撤销并核验干净。</summary>
        public bool PendingRestoreOnReconnect { get; set; }
        /// <summary>首版默认关闭后台自动换线，保留手动体检与手动一键换线，防止单个服务限流误切整线。</summary>
        public bool AutoFailoverEnabled { get; set; } = false;
        public string AutoFailoverRegion { get; set; } = "SAME";
        /// <summary>记住用户选择的可手选主策略组（不同电脑未必叫 🚀 节点选择）。</summary>
        public string PreferredPrimaryGroup { get; set; } = "";
        /// <summary>T59 固定 IP 失败阻断铁律（已退役允许降级开关，恒为 true 严禁静默降级为直连或普通代理）。</summary>
        public bool StaticFailClosedBlock { get; set; } = true;
        public Dictionary<string, string> LearnedNodeRegions { get; set; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> KnownAppPaths { get; set; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        /// <summary>v4.0 新增：记录各主程序曾通过真进程树拉起的跨包/专属子进程路径（下次开机第 1 秒即预埋，零断网空窗）。</summary>
        public Dictionary<string, List<string>> LearnedRuntimePaths { get; set; } = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        public List<string> CustomApps { get; set; } = new List<string>();
        public List<string> HiddenApps { get; set; } = new List<string>();
        public List<string> CandidateNodes { get; set; } = new List<string>();
        public CompanionConfig Companion { get; set; } = new CompanionConfig();
        public int WindowWidth { get; set; } = 1040;
        public int WindowHeight { get; set; } = 680;
        public bool ExpertMode { get; set; }
        /// <summary>T60：连通性测试预设（默认通用办公，可选开发协作 / AI 服务 / 自定义目标）。</summary>
        public ProbePresetKind ProbePreset { get; set; } = ProbePresetKind.GeneralOffice;
        /// <summary>T60：自定义业务测试目标列表（每项为 "显示名|https://..." 或直接 URL）。</summary>
        public List<string> CustomProbeTargets { get; set; } = new List<string>();
        /// <summary>T60：多个可用代理客户端并存时记录用户显式选择的客户端键（ClientExe|ConfigPath）。</summary>
        public string PreferredClientKey { get; set; } = "";

        public AppSettingsData Clone()
        {
            var runtimeCopy = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            if (LearnedRuntimePaths != null)
            {
                foreach (var kv in LearnedRuntimePaths)
                    runtimeCopy[kv.Key] = kv.Value != null ? new List<string>(kv.Value) : new List<string>();
            }
            return new AppSettingsData
            {
                Mode = Mode,
                Theme = Theme,
                RepairSuspended = RepairSuspended,
                PendingRestoreOnReconnect = PendingRestoreOnReconnect,
                AutoFailoverEnabled = AutoFailoverEnabled,
                AutoFailoverRegion = string.IsNullOrWhiteSpace(AutoFailoverRegion) ? "SAME" : AutoFailoverRegion.Trim().ToUpperInvariant(),
                PreferredPrimaryGroup = PreferredPrimaryGroup ?? "",
                StaticFailClosedBlock = StaticFailClosedBlock,
                LearnedNodeRegions = LearnedNodeRegions != null ? new Dictionary<string, string>(LearnedNodeRegions, StringComparer.OrdinalIgnoreCase) : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                KnownAppPaths = KnownAppPaths != null ? new Dictionary<string, string>(KnownAppPaths, StringComparer.OrdinalIgnoreCase) : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                LearnedRuntimePaths = runtimeCopy,
                CustomApps = CustomApps != null ? new List<string>(CustomApps) : new List<string>(),
                HiddenApps = HiddenApps != null ? new List<string>(HiddenApps) : new List<string>(),
                CandidateNodes = CandidateNodes != null ? new List<string>(CandidateNodes) : new List<string>(),
                Companion = Companion != null ? Companion.Clone() : new CompanionConfig(),
                WindowWidth = WindowWidth,
                WindowHeight = WindowHeight,
                ExpertMode = ExpertMode,
                ProbePreset = ProbePreset,
                CustomProbeTargets = CustomProbeTargets != null ? new List<string>(CustomProbeTargets) : new List<string>(),
                PreferredClientKey = PreferredClientKey ?? ""
            };
        }
    }

    /// <summary>
    /// Windows 进程树单节点快照（来自 Win32 Toolhelp32 + QueryFullProcessImageName + GetProcessTimes + ProcessIdToSessionId + TokenUser SID + GetPackageFamilyName）。
    /// </summary>
    public sealed class ProcessSnapshot
    {
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public string Exe { get; set; } = "";
        public string FullPath { get; set; } = "";
        /// <summary>进程创建 UTC 时间戳（Ticks），用于校验父子先后顺序防止 PID 复用误认父进程。</summary>
        public long StartTimeUtcTicks { get; set; }
        /// <summary>Windows 会话 ID（0 = 系统服务隔离会话；>= 1 = 交互用户会话；-1 = 测试替身未提供）。</summary>
        public int SessionId { get; set; } = -1;
        /// <summary>是否运行在当前交互用户会话且进程 Token User SID 与当前用户一致（默认 true 以向后兼容离线模拟测试）。</summary>
        public bool IsCurrentUserSession { get; set; } = true;
        /// <summary>是否由 OS 确定为系统/服务隔离边界进程（Pid <= 4、Session 0、无权查询的提权/系统服务或非当前用户 SID）。</summary>
        public bool IsOsSystemProcess { get; set; }
        /// <summary>由 Win32 GetPackageFamilyName 直接读取的 MSIX/Store 官方包族身份（空表示传统 Win32 桌面进程）。</summary>
        public string PackageFamilyName { get; set; } = "";
        /// <summary>该进程是否拥有可见顶层桌面窗口（由 Win32 EnumWindows 实时采集）。</summary>
        public bool HasVisibleWindow { get; set; }
        /// <summary>可见顶层桌面窗口标题（用于通用展示名回退与中文/本地化名称搜索）。</summary>
        public string WindowTitle { get; set; } = "";
    }

    /// <summary>从 Windows 快捷方式（.lnk）、卸载注册表或 PE 版本信息通用的已安装桌面软件元数据。</summary>
    public sealed class InstalledAppDescriptor
    {
        public string Exe { get; set; } = "";
        public string FullPath { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public List<string> Aliases { get; set; } = new List<string>();
    }

    public sealed class ClientEnvironment
    {
        public string ClientName { get; set; } = "未检测到代理软件";
        public string ClientExe { get; set; } = "";
        public string ClientExePath { get; set; } = "";
        public string ConfigPath { get; set; } = "";
        public string PipeName { get; set; } = "";
        public string ControllerUrl { get; set; } = "";
        public string Secret { get; set; } = "";
        public bool IsAvailable => !string.IsNullOrEmpty(PipeName) || !string.IsNullOrEmpty(ControllerUrl);
        public string ClientKey => (ClientExe ?? "").Trim().ToLowerInvariant() + "|" + (ConfigPath ?? "").Trim().ToLowerInvariant() + "|" + (PipeName ?? "").Trim().ToLowerInvariant() + "|" + (ControllerUrl ?? "").Trim().ToLowerInvariant();
        public string DisplayLabel => string.IsNullOrWhiteSpace(ControllerUrl)
            ? (ClientName + (string.IsNullOrWhiteSpace(PipeName) ? "" : (" (" + PipeName + ")")))
            : (ClientName + " (" + ControllerUrl + ")");

        public ClientEnvironment Clone() => new ClientEnvironment
        {
            ClientName = ClientName ?? "",
            ClientExe = ClientExe ?? "",
            ClientExePath = ClientExePath ?? "",
            ConfigPath = ConfigPath ?? "",
            PipeName = PipeName ?? "",
            ControllerUrl = ControllerUrl ?? "",
            Secret = Secret ?? ""
        };
    }

    /// <summary>单个外网关键服务探针定义。</summary>
    public sealed class ConnectivityProbeTarget
    {
        public string Id { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string Url { get; set; } = "";
        public bool Required { get; set; } = true;
    }

    /// <summary>单个外网服务在指定通道/节点上的实测结果。</summary>
    public sealed class ServiceProbeResult
    {
        public string TargetId { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string Url { get; set; } = "";
        public bool Reachable { get; set; }
        public ServiceProbeStatus Status { get; set; } = ServiceProbeStatus.Unknown;
        /// <summary>仅表示网络层 TCP/TLS/HTTP 到达接口，不等同于账号额度或业务未被限流。</summary>
        public bool RateLimitedOrBlocked { get; set; }
        public int DelayMs { get; set; } = -1;
        public string Error { get; set; } = "";

        public string StatusLabel
        {
            get
            {
                switch (Status)
                {
                    case ServiceProbeStatus.Reachable:
                        return DelayMs > 0 ? ("可连通 · " + DelayMs + " ms") : "可连通";
                    case ServiceProbeStatus.AuthRequired:
                        return "接口需登录" + (DelayMs > 0 ? ("（网络可达 " + DelayMs + " ms）") : "（网络可达）");
                    case ServiceProbeStatus.RateLimited:
                        return "被限流 (429)" + (DelayMs > 0 ? (" · " + DelayMs + " ms") : "");
                    case ServiceProbeStatus.ServerError:
                        return "服务异常 (5xx)";
                    case ServiceProbeStatus.TimeoutOrUnreachable:
                        return "超时/不可达" + (string.IsNullOrEmpty(Error) ? "" : (" · " + Error));
                    default:
                        return Reachable ? ("可连通 · " + DelayMs + " ms") : ("超时/不可达");
                }
            }
        }

        public ServiceProbeResult Clone() => new ServiceProbeResult
        {
            TargetId = TargetId,
            DisplayName = DisplayName,
            Url = Url,
            Reachable = Reachable,
            Status = Status,
            RateLimitedOrBlocked = RateLimitedOrBlocked,
            DelayMs = DelayMs,
            Error = Error
        };
    }

    /// <summary>某条通道或节点的多目标全外网连通性报告。</summary>
    public sealed class ChannelConnectivityReport
    {
        public string ChannelName { get; set; } = "";
        public string OutboundNode { get; set; } = "";
        public DateTime CheckedAtUtc { get; set; } = DateTime.UtcNow;
        public List<ServiceProbeResult> Services { get; set; } = new List<ServiceProbeResult>();

        public int PassedCount => Services?.Count(s => s != null && s.Reachable) ?? 0;
        public int TotalCount => Services?.Count ?? 0;
        public bool AllPassed => TotalCount > 0 && PassedCount == TotalCount;
        public int AverageDelayMs
        {
            get
            {
                var ok = (Services ?? new List<ServiceProbeResult>()).Where(s => s != null && s.Reachable && s.DelayMs > 0).ToList();
                return ok.Count > 0 ? (int)Math.Round(ok.Average(s => s.DelayMs)) : -1;
            }
        }
        public bool ChatGptReachable =>
            Services != null && Services.Any(s => s != null && s.TargetId.Equals("chatgpt", StringComparison.OrdinalIgnoreCase) && s.Reachable);

        public string SummaryText
        {
            get
            {
                if (TotalCount == 0) return "未体检";
                if (AllPassed) return "全通 " + PassedCount + "/" + TotalCount + (AverageDelayMs > 0 ? (" · 均 " + AverageDelayMs + "ms") : "");
                var failed = Services.Where(s => s != null && !s.Reachable).Select(s => s.DisplayName).Take(2);
                return "部分不通 " + PassedCount + "/" + TotalCount + "（" + string.Join("、", failed) + "）";
            }
        }

        public ChannelConnectivityReport Clone() => new ChannelConnectivityReport
        {
            ChannelName = ChannelName,
            OutboundNode = OutboundNode,
            CheckedAtUtc = CheckedAtUtc,
            Services = (Services ?? new List<ServiceProbeResult>()).Select(s => s.Clone()).ToList()
        };
    }

    public sealed class ProxyNodeInfo
    {
        public string Name { get; set; } = "";
        public string Type { get; set; } = "";
        public bool IsGroup { get; set; }
        public string GroupCurrentNode { get; set; } = "";
        public int DelayMs { get; set; } = -1;
        public int ChatGptDelayMs { get; set; } = -1;
        public bool? ChatGptReachable { get; set; }
        public int ServicesPassed { get; set; }
        public int ServicesTotal { get; set; }
        public bool IsCurrent { get; set; }
        public bool IsCandidate { get; set; }
        public string RegionCode { get; set; } = "";
        public string RegionLabel { get; set; } = "";

        public ProxyNodeInfo Clone() => new ProxyNodeInfo
        {
            Name = Name,
            Type = Type,
            IsGroup = IsGroup,
            GroupCurrentNode = GroupCurrentNode,
            DelayMs = DelayMs,
            ChatGptDelayMs = ChatGptDelayMs,
            ChatGptReachable = ChatGptReachable,
            ServicesPassed = ServicesPassed,
            ServicesTotal = ServicesTotal,
            IsCurrent = IsCurrent,
            IsCandidate = IsCandidate,
            RegionCode = RegionCode,
            RegionLabel = RegionLabel
        };
    }

    public sealed class StaticRuntimeStatus
    {
        public string ChannelId { get; set; } = StaticChannelProfile.DefaultChannelId;
        public string ChannelName { get; set; } = "独立固定IP";
        public bool Enabled { get; set; }
        public bool InKernel { get; set; }
        public StaticHealthStage HealthStage { get; set; } = StaticHealthStage.NotConfigured;
        /// <summary>R04：是否已观察到业务连接经由该固定通道传输字节（仅证明流量经过此通道，不等于公网出口已独立核实）。</summary>
        public bool ObservedChannelTraffic { get; set; }
        /// <summary>R04：仅由独立公网出口探测写入的观测结果；未执行独立观测时必须为空，绝不可用配置入口 Host:Port 冒充。</summary>
        public string VerifiedExitHint { get; set; } = "";
        public string ObservedExitIp { get; set; } = "";
        public string ObservedExitExpectedIp { get; set; } = "";
        public string ObservedExitVerifier { get; set; } = "";
        public DateTime? ObservedExitAtUtc { get; set; }
        public string CurrentHopNode { get; set; } = "";
        public int DelayMs { get; set; } = -1;
        public bool TimedOut { get; set; }
        public ChannelConnectivityReport Connectivity { get; set; }

        public string StageLabel
        {
            get
            {
                switch (HealthStage)
                {
                    case StaticHealthStage.ExitVerified: return "公网出口已核实";
                    case StaticHealthStage.ExitMismatch: return "公网出口不一致";
                    case StaticHealthStage.ChannelReachable: return ObservedChannelTraffic ? "已有通道流量（公网出口待核实）" : "通道可连（公网出口待核实）";
                    case StaticHealthStage.ConfiguredOnly: return InKernel ? "规则已应用（通道未测通）" : "仅保存配置（未入内核）";
                    case StaticHealthStage.Unavailable: return "通道不可用（已阻止新连接）";
                    default: return "未配置";
                }
            }
        }

        public StaticRuntimeStatus Clone() => new StaticRuntimeStatus
        {
            ChannelId = ChannelId,
            ChannelName = ChannelName,
            Enabled = Enabled,
            InKernel = InKernel,
            HealthStage = HealthStage,
            ObservedChannelTraffic = ObservedChannelTraffic,
            VerifiedExitHint = VerifiedExitHint,
            ObservedExitIp = ObservedExitIp,
            ObservedExitExpectedIp = ObservedExitExpectedIp,
            ObservedExitVerifier = ObservedExitVerifier,
            ObservedExitAtUtc = ObservedExitAtUtc,
            CurrentHopNode = CurrentHopNode,
            DelayMs = DelayMs,
            TimedOut = TimedOut,
            Connectivity = Connectivity?.Clone()
        };
    }

    public sealed class LiveConnectionItem
    {
        public string Id { get; set; } = "";
        public string Process { get; set; } = "";
        public string ProcessPath { get; set; } = "";
        public string Host { get; set; } = "";
        public string Network { get; set; } = "tcp";
        public string Rule { get; set; } = "";
        public string RulePayload { get; set; } = "";
        public List<string> Chains { get; set; } = new List<string>();
        public long UploadBytes { get; set; }
        public long DownloadBytes { get; set; }
        public RouteChannel ExpectedChannel { get; set; } = RouteChannel.Direct;
        public string ExpectedStaticChannelId { get; set; } = "";
        public bool AttributionUncertain { get; set; }
        public bool IsMismatched { get; set; }
        /// <summary>T60：mihomo /connections 原生连接建立 UTC 时间；缺失时为 null。</summary>
        public DateTime? StartTimeUtc { get; set; }
        /// <summary>T60：连接建立时间与最近一次规则确认生效时间的严格关系。</summary>
        public ConnectionAgeRelation AgeRelation { get; set; } = ConnectionAgeRelation.Unknown;
        public bool IsLocalOrLanDirect { get; set; }
        public string ActualRouteCategory { get; set; } = "";

        public string ChainDisplay => Chains != null && Chains.Count > 0 ? string.Join(" → ", Chains) : "--";
        public string AgeRelationLabel
        {
            get
            {
                switch (AgeRelation)
                {
                    case ConnectionAgeRelation.BeforePolicyEffective: return "切换前旧连接";
                    case ConnectionAgeRelation.AfterPolicyEffective: return "生效后新连接";
                    default: return "建立时间未知";
                }
            }
        }

        public LiveConnectionItem Clone() => new LiveConnectionItem
        {
            Id = Id,
            Process = Process,
            ProcessPath = ProcessPath,
            Host = Host,
            Network = Network,
            Rule = Rule,
            RulePayload = RulePayload,
            Chains = Chains != null ? new List<string>(Chains) : new List<string>(),
            UploadBytes = UploadBytes,
            DownloadBytes = DownloadBytes,
            ExpectedChannel = ExpectedChannel,
            ExpectedStaticChannelId = ExpectedStaticChannelId ?? "",
            AttributionUncertain = AttributionUncertain,
            IsMismatched = IsMismatched,
            StartTimeUtc = StartTimeUtc,
            AgeRelation = AgeRelation,
            IsLocalOrLanDirect = IsLocalOrLanDirect,
            ActualRouteCategory = ActualRouteCategory ?? ""
        };
    }

    public sealed class AppViewItem
    {
        public string Exe { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string FullPath { get; set; } = "";
        /// <summary>同名多路径软件（如两个目录的 agent.exe）用精确路径正则区分独立行身份，绝不合并！</summary>
        public string RulePathRegex { get; set; } = "";
        public string IdentityKey => !string.IsNullOrWhiteSpace(RulePathRegex) ? ("P:" + RulePathRegex) : ("N:" + (Exe ?? "").ToLowerInvariant());
        public bool Running { get; set; }
        public int ProcessCount { get; set; }
        public int ActiveConnections { get; set; }
        public bool IsMismatched { get; set; }
        /// <summary>T60：仅当确证存在早于规则生效时间的旧连接时为 true；未知建立时间绝不归类为旧连接。</summary>
        public bool HasLegacyRouteConnection { get; set; }
        public bool HasUnknownAgeConflict { get; set; }
        public bool HasNewMismatch { get; set; }
        public bool HasNewMatchedConnection { get; set; }
        public int ObservedLegacyCount { get; set; }
        public int ObservedUnknownConflictCount { get; set; }
        public int ObservedNewMismatchCount { get; set; }
        public int ObservedNewMatchedCount { get; set; }
        public AppObservationVerdict ObservationVerdict { get; set; } = AppObservationVerdict.NoSample;
        public bool HasObservedConnection { get; set; }
        public string ObservedRouteText { get; set; } = "待观察";
        public RouteChannel Channel { get; set; } = RouteChannel.Direct;
        public string StaticChannelId { get; set; } = StaticChannelProfile.DefaultChannelId;
        public List<string> ChildExes { get; set; } = new List<string>();
        /// <summary>该软件是否当前拥有可见桌面窗口（优先排序，防止被后台守护进程淹没）。</summary>
        public bool HasVisibleWindow { get; set; }
        /// <summary>通用搜索别名集合（快捷方式中文名、注册表 DisplayName、窗口标题、PE 产品名、子进程名等，供跨软件通用搜索）。</summary>
        public List<string> SearchAliases { get; set; } = new List<string>();

        public AppViewItem Clone() => new AppViewItem
        {
            Exe = Exe,
            DisplayName = DisplayName,
            FullPath = FullPath,
            RulePathRegex = RulePathRegex ?? "",
            Running = Running,
            ProcessCount = ProcessCount,
            ActiveConnections = ActiveConnections,
            IsMismatched = IsMismatched,
            HasLegacyRouteConnection = HasLegacyRouteConnection,
            HasUnknownAgeConflict = HasUnknownAgeConflict,
            HasNewMismatch = HasNewMismatch,
            HasNewMatchedConnection = HasNewMatchedConnection,
            ObservedLegacyCount = ObservedLegacyCount,
            ObservedUnknownConflictCount = ObservedUnknownConflictCount,
            ObservedNewMismatchCount = ObservedNewMismatchCount,
            ObservedNewMatchedCount = ObservedNewMatchedCount,
            ObservationVerdict = ObservationVerdict,
            HasObservedConnection = HasObservedConnection,
            ObservedRouteText = ObservedRouteText ?? "待观察",
            Channel = Channel,
            StaticChannelId = StaticChannelId,
            ChildExes = ChildExes != null ? new List<string>(ChildExes) : new List<string>(),
            HasVisibleWindow = HasVisibleWindow,
            SearchAliases = SearchAliases != null ? new List<string>(SearchAliases) : new List<string>()
        };
    }

    public sealed class KernelSnapshot
    {
        public bool Connected { get; set; }
        public string ClientName { get; set; } = "未检测到代理软件";
        public string ClientExe { get; set; } = "";
        public string ClientExePath { get; set; } = "";
        public string ConfigPath { get; set; } = "";
        public string Version { get; set; } = "";
        public string Mode { get; set; } = "rule";
        public bool TunEnabled { get; set; }
        public bool DnsEnabled { get; set; }
        public string FindProcessMode { get; set; } = "";
        public string PrimaryPolicyGroup { get; set; } = "";
        public List<string> AvailableSelectorGroups { get; set; } = new List<string>();
        public string PrimarySelectedTarget { get; set; } = "";
        public string PrimaryOutboundNode { get; set; } = "";
        public int PrimaryDelayMs { get; set; } = -1;
        public bool PrimaryTimedOut { get; set; }
        public bool RulesApplied { get; set; }
        public RoutingSyncState SyncState { get; set; } = RoutingSyncState.Idle;
        public DateTime? LastConfirmedAtLocal { get; set; }
        /// <summary>T60：最近一次规则经内核回读确认生效的 UTC 时间戳（用于严格区分切换前旧连接与生效后新连接）。</summary>
        public DateTime? PolicyEffectiveAtUtc { get; set; }
        /// <summary>T60：当前代理内核实例标识，用于重启或切换客户端时重置旧连接基线。</summary>
        public string KernelInstanceKey { get; set; } = "";
        /// <summary>T60：本机检测到的所有可用代理客户端列表（支持多客户端显式选择）。</summary>
        public List<ClientEnvironment> AvailableClients { get; set; } = new List<ClientEnvironment>();
        public bool HasMultipleAvailableClients => AvailableClients != null && AvailableClients.Count > 1;
        public int LastRecoveryWindowMs { get; set; }
        public int RuleCount { get; set; }
        public string Error { get; set; } = "";

        public KernelSnapshot Clone() => new KernelSnapshot
        {
            Connected = Connected,
            ClientName = ClientName,
            ClientExe = ClientExe,
            ClientExePath = ClientExePath,
            ConfigPath = ConfigPath,
            Version = Version,
            Mode = Mode,
            TunEnabled = TunEnabled,
            DnsEnabled = DnsEnabled,
            FindProcessMode = FindProcessMode,
            PrimaryPolicyGroup = PrimaryPolicyGroup,
            AvailableSelectorGroups = AvailableSelectorGroups != null ? new List<string>(AvailableSelectorGroups) : new List<string>(),
            PrimarySelectedTarget = PrimarySelectedTarget,
            PrimaryOutboundNode = PrimaryOutboundNode,
            PrimaryDelayMs = PrimaryDelayMs,
            PrimaryTimedOut = PrimaryTimedOut,
            RulesApplied = RulesApplied,
            SyncState = SyncState,
            LastConfirmedAtLocal = LastConfirmedAtLocal,
            PolicyEffectiveAtUtc = PolicyEffectiveAtUtc,
            KernelInstanceKey = KernelInstanceKey ?? "",
            AvailableClients = (AvailableClients ?? new List<ClientEnvironment>()).Select(c => c.Clone()).ToList(),
            LastRecoveryWindowMs = LastRecoveryWindowMs,
            RuleCount = RuleCount,
            Error = Error
        };
    }

    public sealed class AppHealthReport
    {
        public bool AllHealthy { get; set; }
        public string Summary { get; set; } = "";
        public List<string> Issues { get; set; } = new List<string>();
        public List<string> MissingRules { get; set; } = new List<string>();
        public List<string> WrongPolicyRules { get; set; } = new List<string>();
        public List<string> UnexpectedPreMatchRules { get; set; } = new List<string>();
        public List<string> MissingStaticProxies { get; set; } = new List<string>();
        public ChannelConnectivityReport PrimaryConnectivity { get; set; }
        public List<ChannelConnectivityReport> StaticConnectivities { get; set; } = new List<ChannelConnectivityReport>();

        public AppHealthReport Clone() => new AppHealthReport
        {
            AllHealthy = AllHealthy,
            Summary = Summary,
            Issues = new List<string>(Issues ?? new List<string>()),
            MissingRules = new List<string>(MissingRules ?? new List<string>()),
            WrongPolicyRules = new List<string>(WrongPolicyRules ?? new List<string>()),
            UnexpectedPreMatchRules = new List<string>(UnexpectedPreMatchRules ?? new List<string>()),
            MissingStaticProxies = new List<string>(MissingStaticProxies ?? new List<string>()),
            PrimaryConnectivity = PrimaryConnectivity?.Clone(),
            StaticConnectivities = (StaticConnectivities ?? new List<ChannelConnectivityReport>()).Select(c => c.Clone()).ToList()
        };
    }

    public sealed class AuditEntry
    {
        public string Timestamp { get; set; } = "";
        public string Category { get; set; } = "INFO";
        public string Message { get; set; } = "";
    }

    public sealed class KernelOpResult
    {
        public bool Ok { get; set; }
        /// <summary>磁盘意图或凭据已落盘但内核推送未完成时置 true，区分“彻底失败”与“已存磁盘待内核确认”，避免误报绿灯。</summary>
        public bool PartialSuccess { get; set; }
        public string Message { get; set; } = "";
        /// <summary>失败或退出还原异常时明确标出具体失败阶段，绝不伪装成功。</summary>
        public string FailedStep { get; set; } = "";
        public bool RollbackFailed { get; set; }
        public string RollbackDetail { get; set; } = "";
        public long Revision { get; set; }
    }

    /// <summary>最近事件时间线单条脱敏记录（供「记录刚才的问题」回放分析）。</summary>
    public sealed class IncidentEventRecord
    {
        public DateTime TimestampLocal { get; set; } = DateTime.Now;
        public string Category { get; set; } = "INFO";
        public string AppExe { get; set; } = "";
        public string Summary { get; set; } = "";
        public string ProgramAction { get; set; } = "";

        public IncidentEventRecord Clone() => new IncidentEventRecord
        {
            TimestampLocal = TimestampLocal,
            Category = Category,
            AppExe = AppExe,
            Summary = Summary,
            ProgramAction = ProgramAction
        };
    }

    /// <summary>「记录刚才的问题」单应用五问诊断记录。</summary>
    public sealed class IncidentAppFinding
    {
        public string AppName { get; set; } = "";
        public string ExpectedRoute { get; set; } = "";
        /// <summary>无实际观测连接时必须如实写「未知」。</summary>
        public string ObservedRoute { get; set; } = "未知";
        public string RecentChange { get; set; } = "";
        public string ProgramAction { get; set; } = "未主动断开任何连接";

        public IncidentAppFinding Clone() => new IncidentAppFinding
        {
            AppName = AppName,
            ExpectedRoute = ExpectedRoute,
            ObservedRoute = ObservedRoute,
            RecentChange = RecentChange,
            ProgramAction = ProgramAction
        };
    }

    /// <summary>「记录刚才的问题」完整本地脱敏故障快照。</summary>
    public sealed class IncidentReport
    {
        public DateTime CapturedAtLocal { get; set; } = DateTime.Now;
        public string HeadlineSummary { get; set; } = "";
        public string SavedFilePath { get; set; } = "";
        public List<IncidentAppFinding> Findings { get; set; } = new List<IncidentAppFinding>();
        public List<IncidentEventRecord> RecentEvents { get; set; } = new List<IncidentEventRecord>();
        public string FullRedactedMarkdown { get; set; } = "";

        public IncidentReport Clone() => new IncidentReport
        {
            CapturedAtLocal = CapturedAtLocal,
            HeadlineSummary = HeadlineSummary,
            SavedFilePath = SavedFilePath,
            Findings = (Findings ?? new List<IncidentAppFinding>()).Select(f => f.Clone()).ToList(),
            RecentEvents = (RecentEvents ?? new List<IncidentEventRecord>()).Select(e => e.Clone()).ToList(),
            FullRedactedMarkdown = FullRedactedMarkdown ?? ""
        };
    }

    public sealed class AppStateSnapshot
    {
        public KernelSnapshot Kernel { get; set; } = new KernelSnapshot();
        public AppSettingsData Settings { get; set; } = new AppSettingsData();
        public StaticChannelVault StaticVault { get; set; } = new StaticChannelVault();
        public List<AppRouteRule> SavedRules { get; set; } = new List<AppRouteRule>();
        public List<AppViewItem> Apps { get; set; } = new List<AppViewItem>();
        public List<ProxyNodeInfo> Nodes { get; set; } = new List<ProxyNodeInfo>();
        public List<StaticRuntimeStatus> StaticRuntimes { get; set; } = new List<StaticRuntimeStatus>();
        public List<LiveConnectionItem> Connections { get; set; } = new List<LiveConnectionItem>();
        /// <summary>T60：最近一次规则确认生效瞬间采集到的同实例活跃连接 ID 基线。</summary>
        public List<string> PreSwitchConnectionIds { get; set; } = new List<string>();
        public ChannelConnectivityReport PrimaryConnectivity { get; set; }
        public AppHealthReport LastHealthReport { get; set; }
        public List<SharedRuntimeWarning> SharedRuntimeWarnings { get; set; } = new List<SharedRuntimeWarning>();
        public List<string> BlockedStaticApps { get; set; } = new List<string>();
        public List<string> UnprotectedCoverageWarnings { get; set; } = new List<string>();
        public IntentLoadState IntentState { get; set; } = IntentLoadState.NoLedger;
        public string RulesError { get; set; } = "";
        public SettingsLoadState SettingsState { get; set; } = SettingsLoadState.NotFound;
        public string SettingsError { get; set; } = "";
        public bool VaultCorrupted { get; set; }
        public string VaultError { get; set; } = "";
        public long IntentRevision { get; set; }
        /// <summary>用户刚刚取消勾选某个软件时记录，供首页提示“已有连接可能仍走旧路径”并提供一键「仅重连此软件」。</summary>
        public string RecentlyUncheckedExe { get; set; } = "";
        public string RecentlyUncheckedName { get; set; } = "";
        public IncidentReport LastIncidentReport { get; set; }
        public long PrimaryBytesPerSec { get; set; }
        public long StaticBytesPerSec { get; set; }
        public long DirectBytesPerSec { get; set; }
        public bool CompanionWatcherAlive { get; set; }
        public string StatusMessage { get; set; } = "等待 Clash 连接…";
        public string StatusTone { get; set; } = "info";

        public AppStateSnapshot Clone() => new AppStateSnapshot
        {
            Kernel = Kernel?.Clone() ?? new KernelSnapshot(),
            Settings = Settings?.Clone() ?? new AppSettingsData(),
            StaticVault = StaticVault?.Clone() ?? new StaticChannelVault(),
            SavedRules = (SavedRules ?? new List<AppRouteRule>()).Select(r => r.Clone()).ToList(),
            Apps = (Apps ?? new List<AppViewItem>()).Select(a => a.Clone()).ToList(),
            Nodes = (Nodes ?? new List<ProxyNodeInfo>()).Select(n => n.Clone()).ToList(),
            StaticRuntimes = (StaticRuntimes ?? new List<StaticRuntimeStatus>()).Select(s => s.Clone()).ToList(),
            Connections = (Connections ?? new List<LiveConnectionItem>()).Select(c => c.Clone()).ToList(),
            PreSwitchConnectionIds = new List<string>(PreSwitchConnectionIds ?? new List<string>()),
            PrimaryConnectivity = PrimaryConnectivity?.Clone(),
            LastHealthReport = LastHealthReport?.Clone(),
            SharedRuntimeWarnings = (SharedRuntimeWarnings ?? new List<SharedRuntimeWarning>()).Select(w => w.Clone()).ToList(),
            BlockedStaticApps = new List<string>(BlockedStaticApps ?? new List<string>()),
            UnprotectedCoverageWarnings = new List<string>(UnprotectedCoverageWarnings ?? new List<string>()),
            IntentState = IntentState,
            RulesError = RulesError ?? "",
            SettingsState = SettingsState,
            SettingsError = SettingsError ?? "",
            VaultCorrupted = VaultCorrupted,
            VaultError = VaultError ?? "",
            IntentRevision = IntentRevision,
            RecentlyUncheckedExe = RecentlyUncheckedExe ?? "",
            RecentlyUncheckedName = RecentlyUncheckedName ?? "",
            LastIncidentReport = LastIncidentReport?.Clone(),
            PrimaryBytesPerSec = PrimaryBytesPerSec,
            StaticBytesPerSec = StaticBytesPerSec,
            DirectBytesPerSec = DirectBytesPerSec,
            CompanionWatcherAlive = CompanionWatcherAlive,
            StatusMessage = StatusMessage ?? "",
            StatusTone = StatusTone ?? "info"
        };
    }
}
