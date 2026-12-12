using System;
using System.Collections.Generic;
using ProxyPicker.Core.Models;

namespace ProxyPicker.App.ViewModels
{
    public sealed class RegionOption
    {
        public string Code { get; set; } = "SAME";
        public string Label { get; set; } = "";
        public override string ToString() => Label;
    }

    public sealed class StaticOption
    {
        public string Id { get; set; } = StaticChannelProfile.DefaultChannelId;
        public string Name { get; set; } = "独立固定IP";
        public override string ToString() => Name;
    }

    public sealed class ClientOption
    {
        public string Key { get; set; } = "";
        public string Label { get; set; } = "";
        public override string ToString() => Label;
    }

    public sealed class ProbePresetOption
    {
        public ProbePresetKind Kind { get; set; } = ProbePresetKind.GeneralOffice;
        public string Label { get; set; } = "";
        public override string ToString() => Label;
    }

    /// <summary>应用分流列表行：四维观测唯一口径（用户选择 / 规则态 / 实际连接走向 / 出口核实），彻底消除“无证据标新连接已生效”误报。</summary>
    public sealed class AppRowVm : ViewModelBase
    {
        readonly Action<AppRowVm> _onChanged;
        RouteChannel _channel;
        string _staticChannelId = StaticChannelProfile.DefaultChannelId;
        bool _running;
        int _activeConnections;
        bool _isMismatched;
        bool _hasLegacyRouteConnection;
        bool _hasUnknownAgeConflict;
        bool _hasNewMismatch;
        bool _hasNewMatchedConnection;
        AppObservationVerdict _observationVerdict = AppObservationVerdict.NoSample;
        bool _hasObservedConnection;
        string _observedRouteText = "待观察";
        string _displayName = "";
        string _fullPath = "";
        List<string> _childExes = new List<string>();

        public string Exe { get; set; } = "";
        public string DisplayName
        {
            get => _displayName;
            set => SetProperty(ref _displayName, value ?? "");
        }
        public string FullPath
        {
            get => _fullPath;
            set
            {
                if (SetProperty(ref _fullPath, value ?? ""))
                {
                    RaisePropertyChanged(nameof(Subtitle));
                    RaisePropertyChanged(nameof(HasSubtitle));
                    RaisePropertyChanged(nameof(TooltipText));
                }
            }
        }
        public string RulePathRegex { get; set; } = "";
        public List<string> SearchAliases { get; set; } = new List<string>();
        public string IdentityKey => !string.IsNullOrWhiteSpace(RulePathRegex) ? ("P:" + RulePathRegex) : ("N:" + (Exe ?? "").ToLowerInvariant());
        public string RadioGroupName => "V4Route_" + IdentityKey;

        public bool Running
        {
            get => _running;
            set { if (SetProperty(ref _running, value)) RaiseObservationDerivedProperties(); }
        }

        public int ActiveConnections
        {
            get => _activeConnections;
            set { if (SetProperty(ref _activeConnections, value)) RaiseObservationDerivedProperties(); }
        }

        public bool IsMismatched
        {
            get => _isMismatched;
            set { if (SetProperty(ref _isMismatched, value)) RaiseObservationDerivedProperties(); }
        }

        public bool HasLegacyRouteConnection
        {
            get => _hasLegacyRouteConnection;
            set { if (SetProperty(ref _hasLegacyRouteConnection, value)) RaiseObservationDerivedProperties(); }
        }

        public bool HasUnknownAgeConflict
        {
            get => _hasUnknownAgeConflict;
            set { if (SetProperty(ref _hasUnknownAgeConflict, value)) RaiseObservationDerivedProperties(); }
        }

        public bool HasNewMismatch
        {
            get => _hasNewMismatch;
            set { if (SetProperty(ref _hasNewMismatch, value)) RaiseObservationDerivedProperties(); }
        }

        public bool HasNewMatchedConnection
        {
            get => _hasNewMatchedConnection;
            set { if (SetProperty(ref _hasNewMatchedConnection, value)) RaiseObservationDerivedProperties(); }
        }

        public AppObservationVerdict ObservationVerdict
        {
            get => _observationVerdict;
            set { if (SetProperty(ref _observationVerdict, value)) RaiseObservationDerivedProperties(); }
        }

        public bool HasObservedConnection
        {
            get => _hasObservedConnection;
            set { if (SetProperty(ref _hasObservedConnection, value)) RaiseObservationDerivedProperties(); }
        }

        public string ObservedRouteText
        {
            get => _observedRouteText;
            set { if (SetProperty(ref _observedRouteText, value)) RaisePropertyChanged(nameof(StatusTooltip)); }
        }

        public List<string> ChildExes
        {
            get => _childExes;
            set
            {
                _childExes = value != null ? new List<string>(value) : new List<string>();
                RaisePropertyChanged(nameof(Subtitle));
                RaisePropertyChanged(nameof(HasSubtitle));
                RaisePropertyChanged(nameof(TooltipText));
            }
        }

        void RaiseObservationDerivedProperties()
        {
            RaisePropertyChanged(nameof(StatusLabel));
            RaisePropertyChanged(nameof(StatusTone));
            RaisePropertyChanged(nameof(StatusTooltip));
            RaisePropertyChanged(nameof(ShowReconnectAction));
            RaisePropertyChanged(nameof(ShowInspectAction));
        }

        /// <summary>严格以四维观测结论为准：无新样本绝不显示“新连接已生效”；未知时间绝不归类为旧连接。</summary>
        public string StatusLabel
        {
            get
            {
                switch (_observationVerdict)
                {
                    case AppObservationVerdict.NewMismatch:
                        return "新连接未按设置走";
                    case AppObservationVerdict.UnknownAgeConflict:
                        return "连接异常 · 时间未知";
                    case AppObservationVerdict.LegacyOnly:
                        return "旧连接未结束";
                    case AppObservationVerdict.MixedLegacyAndMatched:
                        return "已观察目标 · 含旧连";
                    case AppObservationVerdict.Blocked:
                        return "新连接已阻止";
                    case AppObservationVerdict.MatchedExpected:
                        return _channel == RouteChannel.StaticChannel
                            ? "已观察固定出口"
                            : (_channel == RouteChannel.PrimaryProxy ? "已观察走代理" : "已观察直连");
                    case AppObservationVerdict.LocalOnly:
                        return _running ? "仅本机/局域网" : "未打开";
                    default:
                        return _running ? "正在运行" : "未打开";
                }
            }
        }

        public string StatusTone
        {
            get
            {
                switch (_observationVerdict)
                {
                    case AppObservationVerdict.NewMismatch:
                    case AppObservationVerdict.UnknownAgeConflict:
                    case AppObservationVerdict.Blocked:
                        return "danger";
                    case AppObservationVerdict.LegacyOnly:
                        return "warn";
                    case AppObservationVerdict.MixedLegacyAndMatched:
                        return "info";
                    case AppObservationVerdict.MatchedExpected:
                        return _channel == RouteChannel.Direct ? "muted" : "ok";
                    default:
                        return "muted";
                }
            }
        }

        public bool ShowReconnectAction =>
            _observationVerdict == AppObservationVerdict.LegacyOnly ||
            _observationVerdict == AppObservationVerdict.MixedLegacyAndMatched ||
            _observationVerdict == AppObservationVerdict.NewMismatch ||
            _observationVerdict == AppObservationVerdict.UnknownAgeConflict;

        public bool ShowInspectAction => _activeConnections > 0 || ShowReconnectAction;

        public string StatusTooltip
        {
            get
            {
                switch (_observationVerdict)
                {
                    case AppObservationVerdict.NewMismatch:
                        return "检测到规则生效后新建的连接未按所选方式走目标出口。请点击「查看连接」排查或核对客户端规则模式。";
                    case AppObservationVerdict.UnknownAgeConflict:
                        return "观察到与设置不符的公网连接，但缺少可靠建立时间证据，暂无法确认规则是否已对新连接生效。可点击「查看连接」或「重连」后再观察新连接。";
                    case AppObservationVerdict.LegacyOnly:
                        return "当前仅观察到切换规则前建立的旧连接仍在沿用原线路，尚未观察到新连接。为避免打断进行中的任务，程序未自动断开旧连接；可点击「重连」仅刷新该应用连接。";
                    case AppObservationVerdict.MixedLegacyAndMatched:
                        return "已观察到新连接走目标出口，同时仍有切换前的旧连接尚未结束。如需全部切换，可点击「重连」仅刷新该应用连接。";
                    case AppObservationVerdict.Blocked:
                        return "因绑定的固定出口当前不可用，已阻止该应用的新连接（未降级为直连或普通代理）。";
                    case AppObservationVerdict.LocalOnly:
                        return "仅观察到本机回环或局域网直连，尚无外网连接样本。";
                    default:
                        return string.IsNullOrEmpty(ObservedRouteText) ? StatusLabel : (StatusLabel + " · " + ObservedRouteText);
                }
            }
        }

        public string Subtitle => !string.IsNullOrWhiteSpace(RulePathRegex)
            ? FullPath
            : (_childExes.Count > 0 ? ("已关联 " + _childExes.Count + " 个专属后台组件") : "");
        public bool HasSubtitle => !string.IsNullOrWhiteSpace(Subtitle);
        public string TooltipText => _childExes.Count > 0
            ? (Exe + "\n已自动追踪进程树专属子组件：\n• " + string.Join("\n• ", _childExes))
            : (string.IsNullOrEmpty(FullPath) ? Exe : (Exe + "\n" + FullPath));

        public RouteChannel Channel
        {
            get => _channel;
            set
            {
                if (SetProperty(ref _channel, value))
                {
                    RaisePropertyChanged(nameof(IsDirect));
                    RaisePropertyChanged(nameof(IsPrimaryProxy));
                    RaisePropertyChanged(nameof(IsStaticChannel));
                    RaiseObservationDerivedProperties();
                    _onChanged?.Invoke(this);
                }
            }
        }

        public string StaticChannelId
        {
            get => _staticChannelId;
            set
            {
                // 防御 WPF ComboBox.ItemsSource 清空重建时写回 null 洗掉用户已选通道
                if (string.IsNullOrWhiteSpace(value)) return;
                if (SetProperty(ref _staticChannelId, value))
                    _onChanged?.Invoke(this);
            }
        }

        public bool IsDirect { get => _channel == RouteChannel.Direct; set { if (value) Channel = RouteChannel.Direct; } }
        public bool IsPrimaryProxy { get => _channel == RouteChannel.PrimaryProxy; set { if (value) Channel = RouteChannel.PrimaryProxy; } }
        public bool IsStaticChannel { get => _channel == RouteChannel.StaticChannel; set { if (value) Channel = RouteChannel.StaticChannel; } }

        public RelayCommand SetChannelCommand { get; }

        public AppRowVm(AppViewItem item, Action<AppRowVm> onChanged)
        {
            _onChanged = onChanged;
            Exe = item.Exe;
            DisplayName = item.DisplayName;
            FullPath = item.FullPath;
            RulePathRegex = item.RulePathRegex ?? "";
            SearchAliases = item.SearchAliases != null ? new List<string>(item.SearchAliases) : new List<string>();
            _channel = item.Channel;
            _staticChannelId = string.IsNullOrWhiteSpace(item.StaticChannelId) ? StaticChannelProfile.DefaultChannelId : item.StaticChannelId;
            _running = item.Running;
            _activeConnections = item.ActiveConnections;
            _isMismatched = item.IsMismatched;
            _hasLegacyRouteConnection = item.HasLegacyRouteConnection;
            _hasUnknownAgeConflict = item.HasUnknownAgeConflict;
            _hasNewMismatch = item.HasNewMismatch;
            _hasNewMatchedConnection = item.HasNewMatchedConnection;
            _observationVerdict = item.ObservationVerdict;
            _hasObservedConnection = item.HasObservedConnection;
            _observedRouteText = string.IsNullOrWhiteSpace(item.ObservedRouteText) ? "待观察" : item.ObservedRouteText;
            _childExes = item.ChildExes != null ? new List<string>(item.ChildExes) : new List<string>();

            SetChannelCommand = new RelayCommand(p =>
            {
                string s = p?.ToString() ?? "";
                if (s.Equals("Direct", StringComparison.OrdinalIgnoreCase)) Channel = RouteChannel.Direct;
                else if (s.Equals("Primary", StringComparison.OrdinalIgnoreCase)) Channel = RouteChannel.PrimaryProxy;
                else if (s.Equals("Static", StringComparison.OrdinalIgnoreCase)) Channel = RouteChannel.StaticChannel;
            });
        }

        public void SyncSilent(AppViewItem item, bool preserveUserChannel = false)
        {
            DisplayName = item.DisplayName;
            FullPath = item.FullPath;
            RulePathRegex = item.RulePathRegex ?? "";
            SearchAliases = item.SearchAliases != null ? new List<string>(item.SearchAliases) : new List<string>();
            Running = item.Running;
            ActiveConnections = item.ActiveConnections;
            IsMismatched = item.IsMismatched;
            HasLegacyRouteConnection = item.HasLegacyRouteConnection;
            HasUnknownAgeConflict = item.HasUnknownAgeConflict;
            HasNewMismatch = item.HasNewMismatch;
            HasNewMatchedConnection = item.HasNewMatchedConnection;
            ObservationVerdict = item.ObservationVerdict;
            HasObservedConnection = item.HasObservedConnection;
            ObservedRouteText = string.IsNullOrWhiteSpace(item.ObservedRouteText) ? "待观察" : item.ObservedRouteText;
            ChildExes = item.ChildExes;
            if (!preserveUserChannel)
            {
                if (_channel != item.Channel)
                {
                    _channel = item.Channel;
                    RaisePropertyChanged(nameof(Channel));
                    RaisePropertyChanged(nameof(IsDirect));
                    RaisePropertyChanged(nameof(IsPrimaryProxy));
                    RaisePropertyChanged(nameof(IsStaticChannel));
                    RaiseObservationDerivedProperties();
                }
                string sid = string.IsNullOrWhiteSpace(item.StaticChannelId) ? StaticChannelProfile.DefaultChannelId : item.StaticChannelId;
                if (!string.Equals(_staticChannelId, sid, StringComparison.OrdinalIgnoreCase))
                {
                    _staticChannelId = sid;
                    RaisePropertyChanged(nameof(StaticChannelId));
                }
            }
        }
    }

    /// <summary>代理节点列表行（显示节点名、地区徽章、平均延迟与所选预设目标通过率）。</summary>
    public sealed class NodeRowVm : ViewModelBase
    {
        string _groupCurrentNode = "";
        int _delayMs = -1;
        int _servicesPassed;
        int _servicesTotal;
        bool _isCurrent;
        string _regionLabel = "";

        public string Name { get; set; } = "";
        public string Type { get; set; } = "";
        public bool IsGroup { get; set; }

        public string GroupCurrentNode
        {
            get => _groupCurrentNode;
            set { if (SetProperty(ref _groupCurrentNode, value)) { RaisePropertyChanged(nameof(GroupSubtitle)); RaisePropertyChanged(nameof(HasGroupSubtitle)); } }
        }

        public int DelayMs
        {
            get => _delayMs;
            set { if (SetProperty(ref _delayMs, value)) { RaisePropertyChanged(nameof(DelayText)); RaisePropertyChanged(nameof(DelayTone)); } }
        }

        public int ServicesPassed
        {
            get => _servicesPassed;
            set { if (SetProperty(ref _servicesPassed, value)) RaiseTargetBadgeProperties(); }
        }

        public int ServicesTotal
        {
            get => _servicesTotal;
            set { if (SetProperty(ref _servicesTotal, value)) RaiseTargetBadgeProperties(); }
        }

        void RaiseTargetBadgeProperties()
        {
            RaisePropertyChanged(nameof(HasTargetBadge));
            RaisePropertyChanged(nameof(TargetBadgeText));
            RaisePropertyChanged(nameof(TargetBadgeTone));
        }

        public bool IsCurrent
        {
            get => _isCurrent;
            set { if (SetProperty(ref _isCurrent, value)) { RaisePropertyChanged(nameof(ButtonLabel)); RaisePropertyChanged(nameof(CanSwitch)); } }
        }

        public string RegionLabel
        {
            get => _regionLabel;
            set { if (SetProperty(ref _regionLabel, value)) RaisePropertyChanged(nameof(HasRegionBadge)); }
        }

        public bool HasRegionBadge => !string.IsNullOrWhiteSpace(RegionLabel);
        public bool HasGroupSubtitle => IsGroup && !string.IsNullOrWhiteSpace(GroupCurrentNode);
        public string GroupSubtitle => HasGroupSubtitle ? ("当前：" + GroupCurrentNode) : "";
        public bool CanSwitch => !IsCurrent;
        public string ButtonLabel => IsCurrent ? "使用中" : (IsGroup ? "切自动" : "使用");

        public string DelayText
        {
            get
            {
                if (DelayMs <= 0) return "--";
                if (DelayMs < 160) return DelayMs + " ms · 快";
                if (DelayMs < 400) return DelayMs + " ms · 正常";
                return DelayMs + " ms · 较慢";
            }
        }

        public string DelayTone => DelayMs <= 0 ? "muted" : (DelayMs < 160 ? "ok" : (DelayMs < 400 ? "warn" : "danger"));
        public bool HasTargetBadge => !IsGroup && ServicesTotal > 0;
        public string TargetBadgeText => !HasTargetBadge ? "" : (ServicesPassed == ServicesTotal ? ("通过 " + ServicesPassed + "/" + ServicesTotal) : (ServicesPassed + "/" + ServicesTotal + " 可达"));
        public string TargetBadgeTone => !HasTargetBadge ? "muted" : (ServicesPassed == ServicesTotal ? "ok" : (ServicesPassed > 0 ? "warn" : "danger"));

        public void UpdateFrom(ProxyNodeInfo src)
        {
            Type = src.Type;
            IsGroup = src.IsGroup;
            GroupCurrentNode = src.GroupCurrentNode ?? "";
            DelayMs = src.DelayMs;
            ServicesPassed = src.ServicesPassed;
            ServicesTotal = src.ServicesTotal;
            IsCurrent = src.IsCurrent;
            RegionLabel = src.RegionLabel ?? "";
        }
    }

    public sealed class StaticCardVm : ViewModelBase
    {
        public string ChannelId { get; set; } = "";
        public string Name { get; set; } = "";
        public string EndpointSummary { get; set; } = "";
        public bool Enabled { get; set; }
        public bool InKernel { get; set; }
        public StaticHealthStage HealthStage { get; set; } = StaticHealthStage.NotConfigured;
        public string StatusBadge
        {
            get
            {
                if (!Enabled) return "已停用";
                switch (HealthStage)
                {
                    case StaticHealthStage.ExitVerified: return "公网出口已核实";
                    case StaticHealthStage.ExitMismatch: return "公网出口不一致";
                    case StaticHealthStage.ChannelReachable: return "通道可连·出口待核实";
                    case StaticHealthStage.Unavailable: return "通道不可用";
                    default: return InKernel ? "规则已应用·待测通" : "仅保存配置";
                }
            }
        }
        public string StatusTone
        {
            get
            {
                if (!Enabled) return "muted";
                switch (HealthStage)
                {
                    case StaticHealthStage.ExitVerified: return "ok";
                    case StaticHealthStage.ChannelReachable: return "info";
                    case StaticHealthStage.ExitMismatch:
                    case StaticHealthStage.Unavailable: return "danger";
                    default: return "warn";
                }
            }
        }
        public string DelaySummary { get; set; } = "未测试";
    }

    public sealed class ServiceCheckRowVm
    {
        public string ChannelName { get; set; } = "";
        public string ServiceName { get; set; } = "";
        public string CheckedAtText { get; set; } = "";
        public bool Reachable { get; set; }
        public ServiceProbeStatus ProbeStatus { get; set; } = ServiceProbeStatus.Unknown;
        public string StatusText { get; set; } = "";
        public string Tone
        {
            get
            {
                switch (ProbeStatus)
                {
                    case ServiceProbeStatus.Reachable: return "ok";
                    case ServiceProbeStatus.AuthRequired: return "info";
                    case ServiceProbeStatus.RateLimited: return "warn";
                    case ServiceProbeStatus.ServerError:
                    case ServiceProbeStatus.TimeoutOrUnreachable: return "danger";
                    default: return Reachable ? "ok" : "danger";
                }
            }
        }
    }
}
