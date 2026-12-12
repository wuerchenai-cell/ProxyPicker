using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using ProxyPicker.Core;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Connectivity;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Engine;

namespace ProxyPicker.App.ViewModels
{
    /// <summary>
    /// ProxyPicker v4.0 精简主 ViewModel：
    /// - 保留你喜欢的 3 页极简风格（选软件 / 线路与固定IP / 常用设置）+ 专业模式一键解锁「实时连接与全外网体检」；
    /// - 彻底内置防 ComboBox.Clear() 空值回写守卫，确保「锁定国家（日本）」永不丢失；
    /// - 严格呈现三态同步状态（磁盘已保存 / 内核已确认 / 等待恢复）与共享运行时/固定 IP 阻断告警。
    /// </summary>
    public sealed class MainViewModel : ViewModelBase
    {
        readonly ProxyPickerRuntime _runtime;
        readonly IAutostartStore _autostart;
        readonly string _selfExePath;
        readonly Action<ThemePreference> _applyTheme;
        readonly Dispatcher _dispatcher;

        readonly DispatcherTimer _saveDebounceTimer;
        /// <summary>T59 §3.1-#4 / J07：暂存未满 450ms 防抖期的用户点击，任何迟到的旧快照绝不可静默覆写它。</summary>
        readonly Dictionary<string, Tuple<RouteChannel, string>> _pendingUserEdits = new Dictionary<string, Tuple<RouteChannel, string>>(StringComparer.OrdinalIgnoreCase);
        bool _rebuildingRegions;
        bool _rebuildingSelectors;
        bool _rebuildingClients;
        bool _applyingSnapshot;
        int _primaryGroupSelectGen;
        int _clientSelectGen;

        /// <summary>破坏性操作（清空名单 / 删除固定 IP）二次确认委托，默认弹出标准 MessageBox，支持自动化注入确认/取消。</summary>
        public Func<string, string, bool> ConfirmDestructiveAction { get; set; } = (title, msg) =>
            MessageBox.Show(msg, title, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes;

        int _selectedNavIndex; // 0=选软件 1=线路与固定IP 2=常用设置 3=实时连接与全外网体检
        int _appFilterIndex;   // 0=全部 1=正在运行 2=走代理 3=固定IP
        string _appSearchText = "";
        bool _expertMode;

        // 顶部状态与三态透明读数
        string _clientName = "未检测到代理软件";
        bool _kernelConnected;
        string _syncBadgeText = "等待连接";
        string _syncBadgeTone = "muted";
        string _statusMessage = "正在连接代理软件…";
        string _statusTone = "info";
        string _primaryNodeName = "--";
        string _primarySubtitle = "等待连接 Clash";
        string _primaryDelayText = "--";
        string _primaryDelayTone = "muted";
        string _staticSummaryName = "未配置固定 IP";
        string _staticSubtitle = "可在「线路与固定IP」一步粘贴添加";
        string _staticDelayText = "--";
        string _staticDelayTone = "muted";

        string _primarySpeedText = "0 B/s";
        string _staticSpeedText = "0 B/s";
        string _directSpeedText = "0 B/s";

        // 顶部异常提醒横幅（清晰呈现全局模式 / 固定 IP 阻断防泄漏 / 共用运行时 / 刚取消勾选提醒）
        bool _hasAlertBanner;
        string _alertTitle = "";
        string _alertBody = "";
        string _alertActionLabel = "";
        string _alertTone = "warn";
        string _alertActionKind = "";
        string _alertActionPayload = "";

        // 「记录刚才的问题」弹出诊断卡片
        bool _incidentPanelVisible;
        string _incidentHeadline = "";
        string _incidentSavedPath = "";
        string _incidentRawMarkdown = "";

        // 锁定国家与自定义主策略组
        bool _autoFailoverOn;
        string _selectedFailoverRegion = "SAME";
        string _selectedPrimaryGroup = "";

        // 一步粘贴固定 IP 与折叠高级表单
        string _quickPasteStaticText = "";
        bool _showStaticAdvancedForm;
        string _editStaticId = StaticChannelProfile.DefaultChannelId;
        string _editStaticName = "独立固定IP";
        string _editStaticHost = "";
        string _editStaticPort = "1080";
        string _editStaticUser = "";
        string _editStaticPass = "";
        int _editStaticProtocolIndex;
        int _editStaticHopIndex;
        bool _editStaticEnabled = true;

        // 设置项与业务测试预设
        bool _followClashOn;
        bool _mainAutostartOn;
        bool _isPaused;
        bool _hasPendingRestore;
        int _themeIndex;
        int _splitModeIndex;
        string _selectedClientKey = "";
        int _selectedProbePresetIndex;
        string _customProbeTargetsText = "";
        string _connectionFilterText = "";
        string _healthSummaryText = "选择业务测试预设后点击「测试所选服务」，结果仅代表网络层可达性，不代表账号权限或限额";

        // Toast
        bool _toastVisible;
        string _toastTitle = "";
        string _toastBody = "";
        string _toastTone = "info";

        List<AppRowVm> _allAppRows = new List<AppRowVm>();
        List<LiveConnectionItem> _allLiveConnections = new List<LiveConnectionItem>();

        public ObservableCollection<AppRowVm> FilteredApps { get; } = new ObservableCollection<AppRowVm>();
        public ObservableCollection<NodeRowVm> Nodes { get; } = new ObservableCollection<NodeRowVm>();
        public ObservableCollection<StaticCardVm> StaticCards { get; } = new ObservableCollection<StaticCardVm>();
        public ObservableCollection<StaticOption> ActiveStaticOptions { get; } = new ObservableCollection<StaticOption>();
        public ObservableCollection<RegionOption> FailoverRegionOptions { get; } = new ObservableCollection<RegionOption>();
        public ObservableCollection<string> SelectorGroupOptions { get; } = new ObservableCollection<string>();
        public ObservableCollection<ClientOption> AvailableClientOptions { get; } = new ObservableCollection<ClientOption>();
        public ObservableCollection<ProbePresetOption> ProbePresetOptions { get; } = new ObservableCollection<ProbePresetOption>
        {
            new ProbePresetOption { Kind = ProbePresetKind.GeneralOffice, Label = "通用办公（默认）" },
            new ProbePresetOption { Kind = ProbePresetKind.Developer, Label = "开发协作" },
            new ProbePresetOption { Kind = ProbePresetKind.AiServices, Label = "AI 服务预设" },
            new ProbePresetOption { Kind = ProbePresetKind.Custom, Label = "自定义目标" }
        };
        public ObservableCollection<ServiceCheckRowVm> ConnectivityMatrix { get; } = new ObservableCollection<ServiceCheckRowVm>();
        public ObservableCollection<LiveConnectionItem> LiveConnections { get; } = new ObservableCollection<LiveConnectionItem>();
        public ObservableCollection<IncidentAppFinding> IncidentFindings { get; } = new ObservableCollection<IncidentAppFinding>();

        public bool IncidentPanelVisible { get => _incidentPanelVisible; set => SetProperty(ref _incidentPanelVisible, value); }
        public string IncidentHeadline { get => _incidentHeadline; set => SetProperty(ref _incidentHeadline, value); }
        public string IncidentSavedPath { get => _incidentSavedPath; set => SetProperty(ref _incidentSavedPath, value); }

        public event Action<long, long, long> TrafficSampleReceived;
        public event Action<string, string, string> ToastRequested;

        public string VersionTitle => "v" + ProductInfo.Version;
        public string BuildIdText => ProductInfo.BuildId;
        public string VersionBuildDisplay => "v" + ProductInfo.Version + " · " + ProductInfo.BuildId;
        public bool HasMultipleStaticChannels => ActiveStaticOptions.Count > 1;
        public bool HasMultipleSelectorGroups => SelectorGroupOptions.Count > 1;
        public bool HasMultipleClients => AvailableClientOptions.Count > 1;
        public string DefaultChannelPillText => _splitModeIndex == 1 ? "跟随订阅" : "默认直连";
        public string SplitModeShortSummary => _splitModeIndex == 1 ? "未设置的应用跟随订阅" : "未设置的应用默认直连";
        public bool ShowSearchEmptyState => !string.IsNullOrWhiteSpace(_appSearchText) && FilteredApps.Count == 0;
        public bool ShowNoRulesHint => KernelConnected && string.IsNullOrWhiteSpace(_appSearchText) && !_isPaused && _allAppRows.All(r => r.Channel == RouteChannel.Direct);
        public string CurrentProbePresetLabel => RegionAndConnectivityPolicy.PresetDisplayName((ProbePresetKind)Math.Max(0, Math.Min(3, _selectedProbePresetIndex)));
        public bool IsCustomProbePreset => _selectedProbePresetIndex == (int)ProbePresetKind.Custom;
        public bool HasPendingRestore { get => _hasPendingRestore; set => SetProperty(ref _hasPendingRestore, value); }

        public int SelectedNavIndex
        {
            get => _selectedNavIndex;
            set
            {
                if (SetProperty(ref _selectedNavIndex, value))
                    FlushPendingEditsIfAny();
            }
        }
        public int AppFilterIndex { get => _appFilterIndex; set { if (SetProperty(ref _appFilterIndex, value)) ApplyAppFilter(); } }
        public string AppSearchText { get => _appSearchText; set { if (SetProperty(ref _appSearchText, value)) ApplyAppFilter(); } }

        public bool ExpertMode
        {
            get => _expertMode;
            set
            {
                if (SetProperty(ref _expertMode, value))
                {
                    if (!value && SelectedNavIndex == 3) SelectedNavIndex = 0;
                    if (!_applyingSnapshot) _runtime?.UpdateSettings(s => s.ExpertMode = value);
                }
            }
        }

        public string ClientName { get => _clientName; set => SetProperty(ref _clientName, value); }
        public bool KernelConnected { get => _kernelConnected; set => SetProperty(ref _kernelConnected, value); }
        public string SyncBadgeText { get => _syncBadgeText; set => SetProperty(ref _syncBadgeText, value); }
        public string SyncBadgeTone { get => _syncBadgeTone; set => SetProperty(ref _syncBadgeTone, value); }
        public string StatusMessage { get => _statusMessage; set => SetProperty(ref _statusMessage, value); }
        public string StatusTone { get => _statusTone; set => SetProperty(ref _statusTone, value); }
        public string PrimaryNodeName { get => _primaryNodeName; set => SetProperty(ref _primaryNodeName, value); }
        public string PrimarySubtitle { get => _primarySubtitle; set => SetProperty(ref _primarySubtitle, value); }
        public string PrimaryDelayText { get => _primaryDelayText; set => SetProperty(ref _primaryDelayText, value); }
        public string PrimaryDelayTone { get => _primaryDelayTone; set => SetProperty(ref _primaryDelayTone, value); }
        public string StaticSummaryName { get => _staticSummaryName; set => SetProperty(ref _staticSummaryName, value); }
        public string StaticSubtitle { get => _staticSubtitle; set => SetProperty(ref _staticSubtitle, value); }
        public string StaticDelayText { get => _staticDelayText; set => SetProperty(ref _staticDelayText, value); }
        public string StaticDelayTone { get => _staticDelayTone; set => SetProperty(ref _staticDelayTone, value); }
        public string PrimarySpeedText { get => _primarySpeedText; set => SetProperty(ref _primarySpeedText, value); }
        public string StaticSpeedText { get => _staticSpeedText; set => SetProperty(ref _staticSpeedText, value); }
        public string DirectSpeedText { get => _directSpeedText; set => SetProperty(ref _directSpeedText, value); }

        public bool HasAlertBanner { get => _hasAlertBanner; set => SetProperty(ref _hasAlertBanner, value); }
        public string AlertTitle { get => _alertTitle; set => SetProperty(ref _alertTitle, value); }
        public string AlertBody { get => _alertBody; set => SetProperty(ref _alertBody, value); }
        public string AlertActionLabel { get => _alertActionLabel; set { if (SetProperty(ref _alertActionLabel, value)) RaisePropertyChanged(nameof(HasAlertAction)); } }
        public bool HasAlertAction => !string.IsNullOrWhiteSpace(AlertActionLabel);
        public string AlertTone { get => _alertTone; set => SetProperty(ref _alertTone, value); }

        public bool AutoFailoverOn
        {
            get => _autoFailoverOn;
            set
            {
                if (SetProperty(ref _autoFailoverOn, value) && !_applyingSnapshot)
                {
                    _runtime?.UpdateSettings(s => s.AutoFailoverEnabled = value);
                    ShowToast(value ? "已开启自动换线" : "已关闭自动换线（手动控制）", value ? "仅在所选测试目标全部连续不可达时，于所限地区内切换（不断开既有连接）" : "后续仅手动切线，不会自动换节点", "ok");
                }
            }
        }

        /// <summary>限制自动切换的地区：内置重建期与空值双重守卫，绝不因节点列表刷新丢失已选地区。</summary>
        public string SelectedFailoverRegion
        {
            get => _selectedFailoverRegion;
            set
            {
                if (_rebuildingRegions || string.IsNullOrWhiteSpace(value)) return;
                string norm = RegionAndConnectivityPolicy.NormalizeFailoverRegion(value);
                if (SetProperty(ref _selectedFailoverRegion, norm) && !_applyingSnapshot)
                {
                    _runtime?.UpdateSettings(s => s.AutoFailoverRegion = norm);
                    string label = norm == "SAME" ? "仅限当前所在地区" : (norm == "ANY" ? "不限地区" : ("仅限 " + RegionAndConnectivityPolicy.RegionDisplayName(norm) + " 线路"));
                    ShowToast("已保存自动切换地区限制", label, "ok");
                }
            }
        }

        public string SelectedClientKey
        {
            get => _selectedClientKey;
            set
            {
                if (_rebuildingClients || string.IsNullOrWhiteSpace(value)) return;
                if (SetProperty(ref _selectedClientKey, value) && !_applyingSnapshot && _runtime != null)
                {
                    int gen = Interlocked.Increment(ref _clientSelectGen);
                    _ = ApplySelectedClientAsync(value, gen);
                }
            }
        }

        async Task ApplySelectedClientAsync(string clientKey, int gen)
        {
            try
            {
                var res = await _runtime.SelectProxyClientAsync(clientKey);
                if (Volatile.Read(ref _clientSelectGen) != gen) return;
                ShowToast(res.Ok ? "已切换代理客户端" : "切换代理客户端未完成", res.Message, res.Ok ? "ok" : "warn");
            }
            catch (Exception ex)
            {
                if (Volatile.Read(ref _clientSelectGen) == gen)
                    ShowToast("切换代理客户端失败", ex.Message, "danger");
            }
        }

        public int SelectedProbePresetIndex
        {
            get => _selectedProbePresetIndex;
            set
            {
                int clamped = Math.Max(0, Math.Min(3, value));
                if (SetProperty(ref _selectedProbePresetIndex, clamped))
                {
                    RaisePropertyChanged(nameof(CurrentProbePresetLabel));
                    RaisePropertyChanged(nameof(IsCustomProbePreset));
                    if (!_applyingSnapshot && _runtime != null)
                    {
                        var kind = (ProbePresetKind)clamped;
                        _runtime.UpdateProbePreset(kind, kind == ProbePresetKind.Custom ? ParseCustomTargetLines(_customProbeTargetsText) : null);
                        ShowToast("已切换业务测试预设", "当前预设：" + RegionAndConnectivityPolicy.PresetDisplayName(kind), "ok");
                    }
                }
            }
        }

        public string CustomProbeTargetsText
        {
            get => _customProbeTargetsText;
            set => SetProperty(ref _customProbeTargetsText, value ?? "");
        }

        public string ConnectionFilterText
        {
            get => _connectionFilterText;
            set
            {
                if (SetProperty(ref _connectionFilterText, value ?? ""))
                    ApplyConnectionFilter();
            }
        }

        public string SelectedPrimaryGroup
        {
            get => _selectedPrimaryGroup;
            set
            {
                if (_rebuildingSelectors || string.IsNullOrWhiteSpace(value)) return;
                if (SetProperty(ref _selectedPrimaryGroup, value) && !_applyingSnapshot && _runtime != null)
                {
                    int gen = Interlocked.Increment(ref _primaryGroupSelectGen);
                    _ = ApplySelectedPrimaryGroupAsync(value, gen);
                }
            }
        }

        async Task ApplySelectedPrimaryGroupAsync(string groupName, int gen)
        {
            try
            {
                var res = await _runtime.SelectPrimaryPolicyGroupDetailedAsync(groupName);
                if (Volatile.Read(ref _primaryGroupSelectGen) != gen) return;
                if (res.Ok)
                    ShowToast("主策略组已更新", res.Message, "ok");
                else if (res.PartialSuccess)
                    ShowToast("已保存偏好，但内核未应用", res.Message, "warn");
                else
                    ShowToast("切换主策略组失败", res.Message, "danger");
            }
            catch (Exception ex)
            {
                if (Volatile.Read(ref _primaryGroupSelectGen) == gen)
                    ShowToast("切换主策略组失败", ex.Message, "danger");
            }
        }

        public string QuickPasteStaticText { get => _quickPasteStaticText; set => SetProperty(ref _quickPasteStaticText, value); }
        public bool ShowStaticAdvancedForm { get => _showStaticAdvancedForm; set => SetProperty(ref _showStaticAdvancedForm, value); }
        public string EditStaticId { get => _editStaticId; set => SetProperty(ref _editStaticId, value); }
        public string EditStaticName { get => _editStaticName; set => SetProperty(ref _editStaticName, value); }
        public string EditStaticHost { get => _editStaticHost; set => SetProperty(ref _editStaticHost, value); }
        public string EditStaticPort { get => _editStaticPort; set => SetProperty(ref _editStaticPort, value); }
        public string EditStaticUser { get => _editStaticUser; set => SetProperty(ref _editStaticUser, value); }
        public string EditStaticPass { get => _editStaticPass; set => SetProperty(ref _editStaticPass, value); }
        public int EditStaticProtocolIndex { get => _editStaticProtocolIndex; set => SetProperty(ref _editStaticProtocolIndex, value); }
        public int EditStaticHopIndex { get => _editStaticHopIndex; set => SetProperty(ref _editStaticHopIndex, value); }
        public bool EditStaticEnabled { get => _editStaticEnabled; set => SetProperty(ref _editStaticEnabled, value); }

        public bool FollowClashOn
        {
            get => _followClashOn;
            set
            {
                if (SetProperty(ref _followClashOn, value) && !_applyingSnapshot)
                {
                    _runtime?.ConfigureCompanionFollow(value);
                    ShowToast(value ? "已开启与 Clash 同开同关" : "已关闭同开同关", value ? "开 Clash 自动在托盘启动，关 Clash 自动干净退出" : "后续手动管理启停", "ok");
                }
            }
        }

        public bool MainAutostartOn
        {
            get => _mainAutostartOn;
            set
            {
                if (SetProperty(ref _mainAutostartOn, value) && !_applyingSnapshot)
                {
                    _autostart?.SetMainAutostart(value, _selfExePath);
                    ShowToast(value ? "已开启开机自启" : "已取消开机自启", "", "ok");
                }
            }
        }

        public bool IsPaused { get => _isPaused; set => SetProperty(ref _isPaused, value); }
        public int ThemeIndex
        {
            get => _themeIndex;
            set
            {
                if (SetProperty(ref _themeIndex, value) && !_applyingSnapshot)
                {
                    var pref = value == 1 ? ThemePreference.Dark : (value == 2 ? ThemePreference.Light : ThemePreference.System);
                    _runtime?.UpdateSettings(s => s.Theme = pref);
                    _applyTheme?.Invoke(pref);
                }
            }
        }

        public int SplitModeIndex
        {
            get => _splitModeIndex;
            set
            {
                if (SetProperty(ref _splitModeIndex, value))
                {
                    RaisePropertyChanged(nameof(DefaultChannelPillText));
                    RaisePropertyChanged(nameof(SplitModeShortSummary));
                    if (!_applyingSnapshot)
                    {
                        var mode = value == 1 ? SplitMode.Compat : SplitMode.Whitelist;
                        _ = SaveCurrentAppsAsync(mode);
                    }
                }
            }
        }

        public string HealthSummaryText { get => _healthSummaryText; set => SetProperty(ref _healthSummaryText, value); }
        public bool ToastVisible { get => _toastVisible; set => SetProperty(ref _toastVisible, value); }
        public string ToastTitle { get => _toastTitle; set => SetProperty(ref _toastTitle, value); }
        public string ToastBody { get => _toastBody; set => SetProperty(ref _toastBody, value); }
        public string ToastTone { get => _toastTone; set => SetProperty(ref _toastTone, value); }

        public RelayCommand GoToNodesCommand { get; }
        public RelayCommand GoToHealthCommand { get; }
        public RelayCommand OpenClashCommand { get; }
        public RelayCommand DismissToastCommand { get; }
        public RelayCommand AddManualAppCommand { get; }
        public RelayCommand ToggleStaticAdvancedCommand { get; }
        public RelayCommand EditStaticCardCommand { get; }
        public RelayCommand CopyDiagnosticCommand { get; }
        public RelayCommand CaptureIncidentCommand { get; }
        public RelayCommand CopyIncidentReportCommand { get; }
        public RelayCommand DismissIncidentPanelCommand { get; }
        public RelayCommand ExportPortableVaultCommand { get; }
        public AsyncRelayCommand ImportPortableVaultCommand { get; }
        public RelayCommand ExitAppCommand { get; }
        public RelayCommand ClearSearchCommand { get; }
        public RelayCommand InspectAppConnectionsCommand { get; }
        public RelayCommand SaveCustomProbeTargetsCommand { get; }
        public AsyncRelayCommand RecheckPendingRestoreCommand { get; }

        public event Action ExitRequested;

        /// <summary>向用户请求跨机迁移口令的可注入委托（默认弹 WPF 密码框，测试可替换）。</summary>
        public Func<string, string, string> PromptPassphrase { get; set; }

        public AsyncRelayCommand RefreshAllCommand { get; }
        public AsyncRelayCommand RunFullConnectivityCheckCommand { get; }
        public AsyncRelayCommand BenchmarkNodesCommand { get; }
        public AsyncRelayCommand SwitchBestLockedNodeCommand { get; }
        public AsyncRelayCommand AlertActionCommand { get; }
        public AsyncRelayCommand SwitchNodeCommand { get; }
        public AsyncRelayCommand QuickAddStaticCommand { get; }
        public AsyncRelayCommand SaveAdvancedStaticCommand { get; }
        public AsyncRelayCommand DeleteEditingStaticCommand { get; }
        public AsyncRelayCommand MeasureStaticCommand { get; }
        public AsyncRelayCommand PauseOrResumeRoutingCommand { get; }
        public AsyncRelayCommand ClearRulesCommand { get; }
        public AsyncRelayCommand CloseConnectionCommand { get; }
        public AsyncRelayCommand ReconnectSingleAppCommand { get; }

        public MainViewModel(
            ProxyPickerRuntime runtime,
            IAutostartStore autostart,
            string selfExePath,
            Action<ThemePreference> applyTheme)
        {
            _runtime = runtime;
            _autostart = autostart;
            _selfExePath = selfExePath ?? "";
            _applyTheme = applyTheme;
            _dispatcher = Application.Current?.Dispatcher ?? Dispatcher.CurrentDispatcher;

            _saveDebounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(450) };
            _saveDebounceTimer.Tick += async (_, __) =>
            {
                _saveDebounceTimer.Stop();
                await SaveCurrentAppsAsync(null);
            };

            GoToNodesCommand = new RelayCommand(() => SelectedNavIndex = 1);
            GoToHealthCommand = new RelayCommand(() => { ExpertMode = true; SelectedNavIndex = 3; });
            OpenClashCommand = new RelayCommand(() =>
            {
                if (_runtime != null && !_runtime.OpenClashWindow())
                    ShowToast("未找到代理软件窗口", "请确认 Clash Verge 已启动", "warn");
            });
            DismissToastCommand = new RelayCommand(() => ToastVisible = false);
            ToggleStaticAdvancedCommand = new RelayCommand(() => ShowStaticAdvancedForm = !ShowStaticAdvancedForm);
            AddManualAppCommand = new RelayCommand(AddManualAppFromDialog);
            EditStaticCardCommand = new RelayCommand(LoadStaticIntoEditor);
            CopyDiagnosticCommand = new RelayCommand(() =>
            {
                try
                {
                    if (_runtime != null) Clipboard.SetText(_runtime.BuildDiagnosticSummary());
                    ShowToast("已复制脱敏诊断报告", "已自动隐藏所有固定 IP 地址与密码", "ok");
                }
                catch (Exception ex)
                {
                    ShowToast("复制诊断报告失败", "剪贴板当前被其他程序占用：" + ex.Message, "warn");
                }
            });
            CaptureIncidentCommand = new RelayCommand(CaptureIncidentNow);
            CopyIncidentReportCommand = new RelayCommand(() =>
            {
                try
                {
                    if (!string.IsNullOrEmpty(_incidentRawMarkdown))
                    {
                        Clipboard.SetText(_incidentRawMarkdown);
                        ShowToast("已复制问题记录", "已自动脱敏，不含密码、聊天内容或完整 URL", "ok");
                    }
                }
                catch (Exception ex)
                {
                    ShowToast("复制问题记录失败", "剪贴板当前被其他程序占用：" + ex.Message, "warn");
                }
            });
            DismissIncidentPanelCommand = new RelayCommand(() => IncidentPanelVisible = false);
            ExportPortableVaultCommand = new RelayCommand(ExportPortableVaultFromDialog);
            ImportPortableVaultCommand = new AsyncRelayCommand(ImportPortableVaultFromDialogAsync, OnUiError);
            ExitAppCommand = new RelayCommand(() => ExitRequested?.Invoke());
            ClearSearchCommand = new RelayCommand(() => { AppSearchText = ""; AppFilterIndex = 0; });
            InspectAppConnectionsCommand = new RelayCommand(param =>
            {
                if (param is AppRowVm row)
                    ConnectionFilterText = row.Exe;
                else if (param is string s)
                    ConnectionFilterText = s;
                SelectedNavIndex = 3;
            });
            SaveCustomProbeTargetsCommand = new RelayCommand(() =>
            {
                var lines = ParseCustomTargetLines(_customProbeTargetsText);
                var valid = RegionAndConnectivityPolicy.ParseCustomProbeTargets(lines);
                if (valid.Count == 0)
                {
                    ShowToast("未识别有效 URL", "请每行输入一个 http:// 或 https:// 地址（可选“名称|URL”格式）", "warn");
                    return;
                }
                _runtime?.UpdateProbePreset(ProbePresetKind.Custom, lines);
                ShowToast("已保存自定义测试目标", "共保存 " + valid.Count + " 个有效目标", "ok");
            });
            RecheckPendingRestoreCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                var r = await _runtime.RecheckPendingRestoreAsync();
                ShowToast(r.Ok ? "已核实交还代理客户端" : "恢复仍未确认", r.Message, r.Ok ? "ok" : "danger");
            }, OnUiError);

            RefreshAllCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime != null) await _runtime.RefreshAllAsync(true);
            }, OnUiError);

            RunFullConnectivityCheckCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                string presetName = CurrentProbePresetLabel;
                ShowToast("正在测试所选服务…", "预设：" + presetName + "（仅验证网络层可达性，不含账号权限判断）", "info");
                var rep = await _runtime.Connectivity.RunFullConnectivityCheckAsync();
                SelectedNavIndex = 3;
                ShowToast(rep.AllHealthy ? "所选服务网络可达" : "测试发现异常项", rep.Summary, rep.AllHealthy ? "ok" : "warn");
            }, OnUiError);

            BenchmarkNodesCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                string presetName = CurrentProbePresetLabel;
                ShowToast("正在测试线路延迟与目标可达性…", "按预设「" + presetName + "」测试各节点", "info");
                int okCnt = await _runtime.Connectivity.BenchmarkAllNodesAsync();
                ShowToast("线路测试完成", "按「" + presetName + "」共 " + okCnt + " 条线路全部目标可达", "ok");
            }, OnUiError);

            SwitchBestLockedNodeCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                var res = await _runtime.Connectivity.SwitchToBestNodeInLockedRegionAsync(isAutoFailover: false);
                if (!res.Ok) ShowToast("未能切换线路", res.Message, "warn");
            }, OnUiError);

            AlertActionCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                if (_alertActionKind == "enable_routing")
                {
                    var r = await _runtime.EnableRoutingNowAsync();
                    if (r.Ok) await _runtime.RefreshAllAsync(false);
                    ShowToast(r.Ok ? ("已启用按软件分流（" + SplitModeShortSummary + "）") : "启用失败", r.Message, r.Ok ? "ok" : "danger");
                }
                else if (_alertActionKind == "recheck_restore")
                {
                    var r = await _runtime.RecheckPendingRestoreAsync();
                    ShowToast(r.Ok ? "已核实恢复代理客户端规则" : "恢复仍未确认", r.Message, r.Ok ? "ok" : "danger");
                }
                else if (_alertActionKind == "inspect_app_connections")
                {
                    ConnectionFilterText = _alertActionPayload ?? "";
                    SelectedNavIndex = 3;
                }
                else if (_alertActionKind == "reset_corrupted_settings")
                {
                    var r = await _runtime.ResetCorruptedSettingsToPausedAsync();
                    ShowToast(r.Ok ? "已重建为安全暂停态" : "重置失败", r.Message, r.Ok ? "ok" : "danger");
                }
                else if (_alertActionKind == "switch_rule_and_resume")
                {
                    var r = await _runtime.SwitchToRuleAndResumeAsync();
                    ShowToast(r.Ok ? "已切回规则并恢复按软件分流" : "恢复失败", r.Message, r.Ok ? "ok" : "danger");
                }
                else if (_alertActionKind == "resume_routing")
                {
                    var r = await _runtime.Routing.ResumeSavedRoutingAsync();
                    if (r.Ok)
                    {
                        await _runtime.RefreshAllAsync(false);
                        _ = _runtime.StaticTunnel.MeasureAllActiveStaticAsync();
                    }
                    ShowToast(r.Ok ? "已恢复按软件分流" : "恢复失败", r.Message, r.Ok ? "ok" : "danger");
                }
                else if (_alertActionKind == "switch_rule")
                {
                    var r = await _runtime.SwitchClashModeToRuleAsync();
                    ShowToast(r.Ok ? "已切回按软件分流" : "切换失败", r.Message, r.Ok ? "ok" : "danger");
                }
                else if (_alertActionKind == "reapply_rules")
                {
                    var snap = _runtime.State.GetSnapshot();
                    bool nonRule = !string.IsNullOrEmpty(snap.Kernel.Mode) && !snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase);
                    KernelOpResult r;
                    if (snap.Settings.RepairSuspended && nonRule)
                    {
                        r = await _runtime.SwitchToRuleAndResumeAsync();
                    }
                    else if (snap.Settings.RepairSuspended)
                    {
                        r = await _runtime.Routing.ResumeSavedRoutingAsync();
                    }
                    else
                    {
                        r = await _runtime.Routing.PushRulesToKernelAsync(snap.SavedRules, snap.Settings.Mode, caller: "UserReapply", reason: "用户点击重新应用规则", requireRuleMode: false, expectedRevision: 0, isAutomatic: false);
                    }
                    if (r.Ok)
                    {
                        await _runtime.RefreshAllAsync(false);
                        _ = _runtime.StaticTunnel.MeasureAllActiveStaticAsync();
                    }
                    ShowToast(r.Ok ? "已重新应用并完整核验规则" : "重新应用失败", r.Message, r.Ok ? "ok" : "danger");
                }
                else if (_alertActionKind == "reconnect_app" && !string.IsNullOrWhiteSpace(_alertActionPayload))
                {
                    int n = await _runtime.Routing.ExplicitReconnectAppsAsync(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { _alertActionPayload });
                    ShowToast("仅重连此软件完成", n > 0 ? ("已刷新 " + _alertActionPayload + " 的 " + n + " 条旧连接，未断开其他软件") : "该软件当前没有残留旧连接", "ok");
                }
                else if (_alertActionKind == "copy_launch_hint" && !string.IsNullOrWhiteSpace(_alertActionPayload))
                {
                    try { Clipboard.SetText(_alertActionPayload); } catch { }
                    ShowToast("已复制独立启动命令", "可在终端里按此命令独立拉起该 Agent，不干扰共享运行时的其他任务", "ok");
                }
                else if (_alertActionKind == "goto_static")
                {
                    SelectedNavIndex = 1;
                }
                else if (_alertActionKind == "goto_health")
                {
                    ExpertMode = true;
                    SelectedNavIndex = 3;
                }
                else if (_alertActionKind == "open_clash")
                {
                    _runtime.OpenClashWindow();
                }
            }, OnUiError);

            SwitchNodeCommand = new AsyncRelayCommand(async param =>
            {
                if (_runtime == null || !(param is NodeRowVm row)) return;
                var res = await _runtime.Connectivity.SwitchPrimaryNodeAsync(row.Name);
                ShowToast(res.Ok ? "线路已切换（不断开进行中会话）" : "切换失败", res.Message, res.Ok ? "ok" : "danger");
            }, OnUiError);

            QuickAddStaticCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                var res = await _runtime.StaticTunnel.QuickAddFromPasteAsync(QuickPasteStaticText);
                if (res.Ok) QuickPasteStaticText = "";
                ShowToast(res.Ok ? "固定 IP 已保存" : "无法识别固定 IP", res.Message, res.Ok ? "ok" : "warn");
            }, OnUiError);

            SaveAdvancedStaticCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                int port;
                if (!int.TryParse(EditStaticPort, out port) || port <= 0 || port > 65535)
                {
                    ShowToast("端口无效", "请输入 1-65535 之间的端口号", "warn");
                    return;
                }
                var prof = new StaticChannelProfile
                {
                    Id = string.IsNullOrWhiteSpace(EditStaticId) ? StaticChannelProfile.DefaultChannelId : EditStaticId,
                    Name = string.IsNullOrWhiteSpace(EditStaticName) ? "独立固定IP" : EditStaticName.Trim(),
                    Enabled = EditStaticEnabled,
                    Protocol = EditStaticProtocolIndex == 1 ? "http" : "socks5",
                    Host = (EditStaticHost ?? "").Trim(),
                    Port = port,
                    Username = EditStaticUser ?? "",
                    Password = EditStaticPass ?? "",
                    HopMode = (StaticHopMode)Math.Max(0, Math.Min(3, EditStaticHopIndex))
                };
                var res = await _runtime.StaticTunnel.SaveChannelAsync(prof);
                ShowToast(res.Ok ? "固定 IP 已保存" : "保存失败", res.Message, res.Ok ? "ok" : "danger");
            }, OnUiError);

            DeleteEditingStaticCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                var affected = _runtime.StaticTunnel.FindAppsBoundToChannel(EditStaticId);
                string confirmMsg = affected.Count > 0
                    ? ("确定删除固定出口通道「" + EditStaticName + "」？\r\n\r\n受影响软件：" + string.Join("、", affected) +
                       "\r\n后果：删除后这些应用仍保留原固定出口绑定，新连接将被自动阻止（阻断直连或普通代理泄露），直至你手动改绑有效固定出口或更改联网方式。")
                    : ("确定删除固定出口通道「" + EditStaticName + "」？");
                if (ConfirmDestructiveAction != null && !ConfirmDestructiveAction("确认删除固定出口通道", confirmMsg))
                    return;
                var res = await _runtime.StaticTunnel.DeleteChannelAsync(EditStaticId);
                ShowToast(res.Ok ? "已删除固定出口通道" : "删除失败", res.Message, res.Ok ? (affected.Count > 0 ? "warn" : "ok") : "danger");
            }, OnUiError);

            MeasureStaticCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                var snap = _runtime.State.GetSnapshot();
                if (snap.Settings.RepairSuspended || (!string.IsNullOrEmpty(snap.Kernel.Mode) && !snap.Kernel.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase)))
                {
                    ShowToast("固定出口尚未推入内核", "当前处于暂停态或非规则模式，请先恢复按软件分流后再测试", "warn");
                    return;
                }
                ShowToast("正在测试固定出口连通性…", "按当前业务预设「" + CurrentProbePresetLabel + "」检测通道可达性（公网出口需独立核实）", "info");
                await _runtime.StaticTunnel.MeasureAllActiveStaticAsync(default, isAutomatic: false);
                var after = _runtime.State.GetSnapshot();
                foreach (var ch in after.StaticVault.GetActiveChannels())
                {
                    var rtStat = after.StaticRuntimes.FirstOrDefault(x => string.Equals(x.ChannelId, ch.Id, StringComparison.OrdinalIgnoreCase));
                    if (ch.HopMode == StaticHopMode.Auto && rtStat != null && rtStat.InKernel && rtStat.TimedOut)
                    {
                        bool switched = await _runtime.StaticTunnel.OptimizeAutoHopAsync(ch.Id, default, isAutomatic: false);
                        if (switched) await _runtime.StaticTunnel.MeasureAllActiveStaticAsync(default, isAutomatic: false);
                    }
                }
            }, OnUiError);

            PauseOrResumeRoutingCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                bool wasPaused = IsPaused;
                var res = wasPaused
                    ? await _runtime.Routing.ResumeSavedRoutingAsync()
                    : await _runtime.Routing.RestoreCleanKernelAsync(markSuspended: true);
                if (res.Ok)
                    ShowToast(wasPaused ? "已恢复按应用规则分流" : "已暂停分流并核实交还客户端", res.Message, "ok");
                else
                    ShowToast(wasPaused ? "恢复分流未完成" : "暂停已保存，但恢复未确认", res.Message, "danger");
            }, OnUiError);

            ClearRulesCommand = new AsyncRelayCommand(async () =>
            {
                if (_runtime == null) return;
                bool isCompat = SplitModeIndex == 1;
                string msg = IsPaused
                    ? "确定清空应用分流规则？\r\n当前处于暂停态：清空后仅保存为空草稿，保持暂停状态，不会写入代理客户端。"
                    : (isCompat
                        ? "确定清空应用分流规则？\r\n当前为兼容模式：清空后，未设置的应用将跟随订阅（代理客户端原订阅规则）；如需交还全部控制权请使用「暂停分流」。"
                        : "确定清空应用分流规则？\r\n当前为白名单模式：清空后，分流保持启用且未设置的应用默认直连（DIRECT）；如需交还代理客户端原订阅请使用「暂停分流」。");
                if (ConfirmDestructiveAction != null && !ConfirmDestructiveAction("确认清空应用规则", msg))
                    return;
                var res = await _runtime.Routing.ClearSavedListAsync();
                string okTitle = IsPaused
                    ? "已清空草稿（当前仍暂停）"
                    : (isCompat ? "已清空：未设置的应用跟随订阅" : "已清空：未设置的应用默认直连");
                ShowToast(res.Ok ? okTitle : "清空失败", res.Message, res.Ok ? "ok" : "danger");
            }, OnUiError);

            CloseConnectionCommand = new AsyncRelayCommand(async param =>
            {
                if (_runtime == null || !(param is LiveConnectionItem conn)) return;
                var res = await _runtime.Routing.CloseVerifiedSingleConnectionAsync(conn);
                ShowToast(res.Ok ? "已关闭选中连接" : "已拒绝关闭（防误关）", res.Message, res.Ok ? "info" : "warn");
            }, OnUiError);

            ReconnectSingleAppCommand = new AsyncRelayCommand(async param =>
            {
                if (_runtime == null || !(param is AppRowVm row)) return;
                var pathSet = string.IsNullOrWhiteSpace(row.FullPath)
                    ? null
                    : new HashSet<string>(StringComparer.OrdinalIgnoreCase) { row.FullPath };
                int n = await _runtime.Routing.ExplicitReconnectAppsAsync(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { row.Exe }, pathSet);
                ShowToast("仅重连 " + row.DisplayName, n > 0 ? ("已刷新 " + n + " 条确证连接，其他任务未受影响") : "当前没有可确证的专属连接（或存在同名歧义已保护）", "info");
            }, OnUiError);

            if (_runtime != null)
            {
                _runtime.State.Changed += snap => _dispatcher.BeginInvoke(new Action(() => ApplySnapshotToUi(snap)));
                _runtime.State.ToastEmitted += (t, b, tone) => _dispatcher.BeginInvoke(new Action(() => ShowToast(t, b, tone)));
                _runtime.TrafficPointSampled += (p, s, d) => _dispatcher.BeginInvoke(new Action(() => TrafficSampleReceived?.Invoke(p, s, d)));
            }
        }

        public void OnWindowRestoredFromTray()
        {
            if (_runtime != null) _ = _runtime.RefreshAllAsync(false);
        }

        public void ApplySnapshotToUi(AppStateSnapshot snap)
        {
            if (snap == null) return;
            _applyingSnapshot = true;
            try
            {
                var k = snap.Kernel;
                ClientName = k.ClientName;
                KernelConnected = k.Connected;
                string confirmedAt = k.LastConfirmedAtLocal.HasValue ? (" · 最近确认 " + k.LastConfirmedAtLocal.Value.ToString("HH:mm:ss")) : "";
                StatusMessage = (snap.StatusMessage ?? "") + (k.RulesApplied && !snap.Settings.RepairSuspended ? confirmedAt : "");
                StatusTone = snap.StatusTone;

                // 多态透明同步徽章（绝不提前报绿：区分等待 Clash / 已保存 / 内核已确认 / 已观察到连接 / 已暂停）
                switch (k.SyncState)
                {
                    case RoutingSyncState.ObservedConnected: SyncBadgeText = "已观察到实际连接"; SyncBadgeTone = "ok"; break;
                    case RoutingSyncState.KernelConfirmed: SyncBadgeText = "内核已确认"; SyncBadgeTone = "ok"; break;
                    case RoutingSyncState.SavedPendingKernel: SyncBadgeText = "已保存·待确认"; SyncBadgeTone = "info"; break;
                    case RoutingSyncState.AwaitingRecovery: SyncBadgeText = "等待恢复"; SyncBadgeTone = "warn"; break;
                    case RoutingSyncState.Suspended: SyncBadgeText = "已暂停·由 Clash 管理"; SyncBadgeTone = "muted"; break;
                    case RoutingSyncState.Error: SyncBadgeText = "同步失败"; SyncBadgeTone = "danger"; break;
                    case RoutingSyncState.WaitingForClash: SyncBadgeText = "等待 Clash"; SyncBadgeTone = "warn"; break;
                    default: SyncBadgeText = k.Connected ? "等待确认" : "等待 Clash"; SyncBadgeTone = k.Connected ? "info" : "warn"; break;
                }

                PrimaryNodeName = string.IsNullOrEmpty(k.PrimaryOutboundNode) ? "--" : k.PrimaryOutboundNode;
                PrimarySubtitle = !k.Connected
                    ? "请先打开 Clash"
                    : (k.Mode.Equals("global", StringComparison.OrdinalIgnoreCase)
                        ? "全局模式中 · " + k.ClientName
                        : ("直控策略组 · " + (string.IsNullOrEmpty(k.PrimaryPolicyGroup) ? "主代理" : k.PrimaryPolicyGroup)));
                PrimaryDelayText = k.PrimaryDelayMs > 0 ? (k.PrimaryDelayMs + " ms") : (k.PrimaryTimedOut ? "连不上" : "--");
                PrimaryDelayTone = k.PrimaryDelayMs > 0 ? (k.PrimaryDelayMs < 180 ? "ok" : "warn") : (k.PrimaryTimedOut ? "danger" : "muted");

                var activeStatic = snap.StaticVault.GetActiveChannels();
                if (activeStatic.Count > 0)
                {
                    var first = activeStatic[0];
                    var rt = snap.StaticRuntimes.FirstOrDefault(x => string.Equals(x.ChannelId, first.Id, StringComparison.OrdinalIgnoreCase));
                    StaticSummaryName = first.Name + (activeStatic.Count > 1 ? (" 等 " + activeStatic.Count + " 条") : "");
                    StaticSubtitle = rt != null && !rt.InKernel
                        ? (snap.Settings.RepairSuspended ? "已暂停（恢复分流后启用）" : "未进入内核（等待规则模式接管）")
                        : ("中转：" + (string.IsNullOrEmpty(rt?.CurrentHopNode) ? "自动优选" : rt.CurrentHopNode));
                    StaticDelayText = rt != null && !rt.InKernel ? "未启用" : (rt != null && rt.DelayMs > 0 ? (rt.DelayMs + " ms") : (rt != null && rt.TimedOut ? "超时" : "--"));
                    StaticDelayTone = rt != null && !rt.InKernel ? "warn" : (rt != null && rt.DelayMs > 0 ? "ok" : (rt != null && rt.TimedOut ? "danger" : "muted"));
                }
                else
                {
                    StaticSummaryName = "未配置固定 IP";
                    StaticSubtitle = "在「线路与固定IP」一步粘贴即可启用";
                    StaticDelayText = "--";
                    StaticDelayTone = "muted";
                }

                PrimarySpeedText = FormatSpeed(snap.PrimaryBytesPerSec);
                StaticSpeedText = FormatSpeed(snap.StaticBytesPerSec);
                DirectSpeedText = FormatSpeed(snap.DirectBytesPerSec);

                // 顶部防呆/诚实告警横幅（优先级：未连接 > 固定 IP 阻断防串 IP > 非 rule 模式 > 共用运行时提示）
                UpdateAlertBanner(snap);

                // 原地增量更新软件列表（0 闪烁、0 跳顶）
                SyncAppsInPlace(snap.Apps);
                SyncNodesInPlace(snap.Nodes);
                SyncStaticCardsAndOptions(snap.StaticVault, snap.StaticRuntimes);

                // 防重置重建：多客户端清单 + 主策略组下拉 + 自动切换地区限制下拉
                SyncAvailableClientOptions(k.AvailableClients, snap.Settings.PreferredClientKey, k);
                SyncSelectorGroupOptions(k.AvailableSelectorGroups, k.PrimaryPolicyGroup);
                string savedRegion = RegionAndConnectivityPolicy.NormalizeFailoverRegion(snap.Settings.AutoFailoverRegion);
                RebuildRegionOptionsSafe(Nodes.Where(n => !n.IsGroup).Select(n => n.Name), savedRegion, snap.Settings.LearnedNodeRegions);

                AutoFailoverOn = snap.Settings.AutoFailoverEnabled;
                FollowClashOn = snap.Settings.Companion.FollowEnabled;
                MainAutostartOn = _autostart?.IsMainAutostartEnabled() ?? false;
                IsPaused = snap.Settings.RepairSuspended;
                HasPendingRestore = snap.Settings.PendingRestoreOnReconnect;
                ExpertMode = snap.Settings.ExpertMode;
                ThemeIndex = snap.Settings.Theme == ThemePreference.Dark ? 1 : (snap.Settings.Theme == ThemePreference.Light ? 2 : 0);
                SplitModeIndex = snap.Settings.Mode == SplitMode.Compat ? 1 : 0;
                SelectedProbePresetIndex = (int)snap.Settings.ProbePreset;
                if (snap.Settings.CustomProbeTargets != null && string.IsNullOrEmpty(_customProbeTargetsText) && snap.Settings.CustomProbeTargets.Count > 0)
                    CustomProbeTargetsText = string.Join(Environment.NewLine, snap.Settings.CustomProbeTargets);

                RaisePropertyChanged(nameof(ShowSearchEmptyState));
                RaisePropertyChanged(nameof(ShowNoRulesHint));
                RaisePropertyChanged(nameof(DefaultChannelPillText));
                RaisePropertyChanged(nameof(SplitModeShortSummary));

                // 刷新所选服务连通测试表与实时连接表
                SyncHealthMatrixAndConnections(snap);
            }
            finally
            {
                _applyingSnapshot = false;
            }
        }

        void UpdateAlertBanner(AppStateSnapshot snap)
        {
            var k = snap.Kernel;
            _alertActionPayload = "";
            if (!k.Connected)
            {
                HasAlertBanner = true;
                AlertTone = "warn";
                AlertTitle = "等待 Clash 连接";
                AlertBody = "请先打开 Clash Verge，ProxyPicker 确认内核就绪后才会亮绿并按名单生效。";
                AlertActionLabel = "打开 Clash";
                _alertActionKind = "open_clash";
                return;
            }
            if (snap.IntentState == IntentLoadState.ReadError)
            {
                HasAlertBanner = true;
                AlertTone = "danger";
                AlertTitle = "本地软件名单损坏（已停止自动覆写内核以保护固定 IP）";
                AlertBody = string.IsNullOrEmpty(snap.RulesError) ? "pp-whitelist.yaml 包含无法识别或截断的内容，原文件已保留，未自动推送全直连。" : snap.RulesError;
                AlertActionLabel = "";
                _alertActionKind = "";
                return;
            }
            if (snap.SettingsState == SettingsLoadState.ReadError)
            {
                HasAlertBanner = true;
                AlertTone = "danger";
                AlertTitle = "本地设置文件损坏（已保留原件并禁止自动恢复接管）";
                AlertBody = string.IsNullOrEmpty(snap.SettingsError) ? "settings.json 损坏或截断，未擅自恢复接管内核；可点击右侧安全重建为暂停态。" : snap.SettingsError;
                AlertActionLabel = "重置为安全暂停态";
                _alertActionKind = "reset_corrupted_settings";
                return;
            }
            if (snap.VaultCorrupted)
            {
                HasAlertBanner = true;
                AlertTone = "danger";
                AlertTitle = "固定 IP 保险箱解密失败（已停用通道且保留原件）";
                AlertBody = string.IsNullOrEmpty(snap.VaultError) ? "本机保险箱文件损坏或来自其他账户，未回退旧凭据；请导入加密迁移包或重新配置固定 IP。" : snap.VaultError;
                AlertActionLabel = "去配置固定 IP";
                _alertActionKind = "goto_static";
                return;
            }
            if (snap.Settings.RepairSuspended && snap.Settings.PendingRestoreOnReconnect)
            {
                HasAlertBanner = true;
                AlertTone = "danger";
                AlertTitle = "暂停意图已保存，但恢复未确认（原托管规则可能仍在生效）";
                AlertBody = "暂停或退出时未能确认代理客户端已撤除托管规则。请点击右侧「重新检查恢复结果」，或在代理客户端中重载一次订阅。";
                AlertActionLabel = "重新检查恢复结果";
                _alertActionKind = "recheck_restore";
                return;
            }
            if (snap.BlockedStaticApps != null && snap.BlockedStaticApps.Count > 0)
            {
                HasAlertBanner = true;
                AlertTone = "danger";
                AlertTitle = "固定出口不可用，已阻止受保护应用的新连接";
                AlertBody = "应用 " + string.Join("、", snap.BlockedStaticApps) + " 已绑定固定出口，通道不可用期间已阻止其新连接（未降级为直连或普通代理）。请检查或重新配置固定出口。";
                AlertActionLabel = "检查固定出口";
                _alertActionKind = "goto_static";
                return;
            }
            var newMismatchApp = snap.Apps?.FirstOrDefault(a => a.HasNewMismatch);
            if (newMismatchApp != null)
            {
                HasAlertBanner = true;
                AlertTone = "danger";
                AlertTitle = "发现新连接未按设置走目标出口：" + newMismatchApp.DisplayName;
                AlertBody = newMismatchApp.ObservedRouteText + "。请查看该应用的实时连接详情，或确认代理客户端处于规则模式且 TUN/系统代理已接管。";
                AlertActionLabel = "查看连接详情";
                _alertActionKind = "inspect_app_connections";
                _alertActionPayload = newMismatchApp.Exe;
                return;
            }
            var unknownConflictApp = snap.Apps?.FirstOrDefault(a => a.HasUnknownAgeConflict);
            if (unknownConflictApp != null)
            {
                HasAlertBanner = true;
                AlertTone = "danger";
                AlertTitle = unknownConflictApp.DisplayName + " 观察到非预期连接，但建立时间未知";
                AlertBody = unknownConflictApp.ObservedRouteText + "。当前缺少足够证据确认规则是否已对新连接生效，请查看连接详情或仅重连该应用后观察新连接。";
                AlertActionLabel = "查看连接详情";
                _alertActionKind = "inspect_app_connections";
                _alertActionPayload = unknownConflictApp.Exe;
                return;
            }
            var legacyOnlyApp = snap.Apps?.FirstOrDefault(a => a.ObservationVerdict == AppObservationVerdict.LegacyOnly);
            if (legacyOnlyApp != null)
            {
                HasAlertBanner = true;
                AlertTone = "warn";
                AlertTitle = legacyOnlyApp.DisplayName + " 仍有切换前的旧连接未结束，尚未观察到新连接";
                AlertBody = "为避免打断进行中的任务，程序未自动断开旧连接。当前尚无走目标出口的新连接样本；如需立即刷新，可点击右侧仅重连该应用。";
                AlertActionLabel = "仅重连此软件";
                _alertActionKind = "reconnect_app";
                _alertActionPayload = legacyOnlyApp.Exe;
                return;
            }
            var mixedLegacyApp = snap.Apps?.FirstOrDefault(a => a.ObservationVerdict == AppObservationVerdict.MixedLegacyAndMatched);
            if (mixedLegacyApp != null)
            {
                HasAlertBanner = true;
                AlertTone = "info";
                AlertTitle = mixedLegacyApp.DisplayName + " 已有新连接走目标出口，另有切换前旧连接未结束";
                AlertBody = "如需让旧连接也立即切换到新出口，可点击右侧仅重连该应用（不影响其他软件）。";
                AlertActionLabel = "仅重连此软件";
                _alertActionKind = "reconnect_app";
                _alertActionPayload = mixedLegacyApp.Exe;
                return;
            }
            if (k.SyncState == RoutingSyncState.Error || k.SyncState == RoutingSyncState.AwaitingRecovery)
            {
                HasAlertBanner = true;
                AlertTone = k.SyncState == RoutingSyncState.Error ? "danger" : "warn";
                AlertTitle = k.SyncState == RoutingSyncState.Error ? "规则同步或恢复失败" : "内核尚未确认当前规则";
                AlertBody = snap.StatusMessage;
                AlertActionLabel = "重新应用规则";
                _alertActionKind = "reapply_rules";
                return;
            }
            bool nonRuleMode = !string.IsNullOrEmpty(k.Mode) && !k.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase);
            if (snap.Settings.RepairSuspended && nonRuleMode)
            {
                HasAlertBanner = true;
                AlertTone = "warn";
                AlertTitle = "分流已暂停，且 Clash 当前停在「" + (k.Mode.Equals("global", StringComparison.OrdinalIgnoreCase) ? "全局模式" : "直连模式") + "」";
                AlertBody = "此时修改下方软件仅存草稿、固定 IP 也不会进入内核。点右侧一键切回规则模式并恢复按软件分流。";
                AlertActionLabel = "切回规则并恢复分流";
                _alertActionKind = "switch_rule_and_resume";
                return;
            }
            if (snap.Settings.RepairSuspended)
            {
                HasAlertBanner = true;
                AlertTone = "warn";
                AlertTitle = "按软件分流已暂停（当前由 Clash 订阅管理）";
                AlertBody = "你在下方修改软件通道会保存为草稿但不会写入 Clash，固定 IP 通道也暂未进入内核。点右侧立即恢复分流。";
                AlertActionLabel = "立即恢复分流";
                _alertActionKind = "resume_routing";
                return;
            }
            if (nonRuleMode)
            {
                HasAlertBanner = true;
                AlertTone = "warn";
                AlertTitle = "Clash 当前停在「" + (k.Mode.Equals("global", StringComparison.OrdinalIgnoreCase) ? "全局模式" : "直连模式") + "」";
                AlertBody = "当前所有软件都在走统一出口，按软件分流暂未接管。点右侧一键切回规则模式立即恢复。";
                AlertActionLabel = "切回按软件分流";
                _alertActionKind = "switch_rule";
                return;
            }
            if (snap.IntentState == IntentLoadState.NoLedger)
            {
                bool isCompatMode = snap.Settings.Mode == SplitMode.Compat;
                HasAlertBanner = true;
                AlertTone = "info";
                AlertTitle = "首次使用：尚未启用按软件分流（当前保持原订阅不变）";
                AlertBody = isCompatMode
                    ? "在下方选择需要单独管理的应用即可开始分流，或点击右侧直接启用（未设置的应用跟随订阅）。"
                    : "在下方选择需要走代理或固定出口的应用即可开始分流，或点击右侧直接启用（未设置的应用默认直连）。";
                AlertActionLabel = isCompatMode ? "启用分流（未设跟随订阅）" : "启用分流（未设默认直连）";
                _alertActionKind = "enable_routing";
                return;
            }
            var multiAppConflict = snap.SharedRuntimeWarnings?.FirstOrDefault(w => w != null && w.RequiresBannerAlert);
            if (multiAppConflict != null)
            {
                var w = multiAppConflict;
                HasAlertBanner = true;
                AlertTone = "warn";
                AlertTitle = "多个应用共用同一运行时进程，当前无法分别控制";
                AlertBody = w.Message;
                if (!string.IsNullOrWhiteSpace(w.StandaloneLaunchHint))
                {
                    AlertActionLabel = "复制独立启动命令";
                    _alertActionKind = "copy_launch_hint";
                    _alertActionPayload = w.StandaloneLaunchHint;
                }
                else
                {
                    AlertActionLabel = "查看连接详情";
                    _alertActionKind = "goto_health";
                }
                return;
            }
            if (!string.IsNullOrWhiteSpace(snap.RecentlyUncheckedExe))
            {
                string label = string.IsNullOrWhiteSpace(snap.RecentlyUncheckedName) ? snap.RecentlyUncheckedExe : snap.RecentlyUncheckedName;
                string newOutcome = snap.Settings.Mode == SplitMode.Compat ? "将跟随原订阅" : "默认直连";
                HasAlertBanner = true;
                AlertTone = "warn";
                AlertTitle = "已取消 " + label + " 的代理规则（新连接" + newOutcome + "）";
                AlertBody = "为避免打断其他工作，既有连接可能仍沿用原路径。如需立即刷新该应用连接，点击右侧仅重连此软件。";
                AlertActionLabel = "仅重连此软件";
                _alertActionKind = "reconnect_app";
                _alertActionPayload = snap.RecentlyUncheckedExe;
                return;
            }
            HasAlertBanner = false;
            AlertActionLabel = "";
            _alertActionKind = "";
        }

        void SyncAppsInPlace(List<AppViewItem> incoming)
        {
            var list = incoming ?? new List<AppViewItem>();
            bool sameShape = _allAppRows.Count == list.Count &&
                !_allAppRows.Where((r, i) => !string.Equals(r.IdentityKey, list[i].IdentityKey, StringComparison.OrdinalIgnoreCase)).Any();
            if (sameShape)
            {
                for (int i = 0; i < list.Count; i++)
                {
                    bool hasPending = _pendingUserEdits.ContainsKey(_allAppRows[i].IdentityKey);
                    _allAppRows[i].SyncSilent(list[i], preserveUserChannel: hasPending);
                }
                // 即使列表顺序未变，某软件的 Running/Channel/SearchAliases 可能刚更新（例如在「正在运行」标签下新打开了软件），
                // ApplyAppFilter 内部有精确引用差分检查，结果不变时 0 闪烁 0 跳顶。
                ApplyAppFilter();
            }
            else
            {
                _allAppRows = list.Select(x =>
                {
                    var itemCopy = x.Clone();
                    Tuple<RouteChannel, string> pending;
                    if (_pendingUserEdits.TryGetValue(itemCopy.IdentityKey, out pending))
                    {
                        itemCopy.Channel = pending.Item1;
                        itemCopy.StaticChannelId = pending.Item2;
                    }
                    return new AppRowVm(itemCopy, OnAppRowChannelChanged);
                }).ToList();
                ApplyAppFilter();
            }
        }

        void ApplyAppFilter()
        {
            string q = (_appSearchText ?? "").Trim();
            var filtered = _allAppRows.Where(r =>
            {
                if (_appFilterIndex == 1 && !r.Running) return false;
                if (_appFilterIndex == 2 && r.Channel != RouteChannel.PrimaryProxy) return false;
                if (_appFilterIndex == 3 && r.Channel != RouteChannel.StaticChannel) return false;
                if (q.Length > 0)
                {
                    bool hit = r.DisplayName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                               r.Exe.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                               (!string.IsNullOrEmpty(r.FullPath) && r.FullPath.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                               (r.SearchAliases != null && r.SearchAliases.Any(a => !string.IsNullOrEmpty(a) && a.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0));
                    if (!hit) return false;
                }
                return true;
            }).ToList();

            bool same = FilteredApps.Count == filtered.Count &&
                !FilteredApps.Where((r, i) => !ReferenceEquals(r, filtered[i])).Any();
            if (!same)
            {
                FilteredApps.Clear();
                foreach (var r in filtered) FilteredApps.Add(r);
            }
            RaisePropertyChanged(nameof(ShowSearchEmptyState));
            RaisePropertyChanged(nameof(ShowNoRulesHint));
        }

        void SyncAvailableClientOptions(List<ClientEnvironment> available, string preferredKey, KernelSnapshot activeKernel)
        {
            var next = (available ?? new List<ClientEnvironment>())
                .Where(c => c != null && c.IsAvailable)
                .Select(c => new ClientOption { Key = c.ClientKey, Label = c.DisplayLabel })
                .ToList();
            bool same = AvailableClientOptions.Count == next.Count &&
                !AvailableClientOptions.Where((o, i) => !string.Equals(o.Key, next[i].Key, StringComparison.OrdinalIgnoreCase) || o.Label != next[i].Label).Any();
            if (!same)
            {
                _rebuildingClients = true;
                try
                {
                    AvailableClientOptions.Clear();
                    foreach (var o in next) AvailableClientOptions.Add(o);
                }
                finally { _rebuildingClients = false; }
                RaisePropertyChanged(nameof(HasMultipleClients));
            }
            string activeKey = !string.IsNullOrWhiteSpace(preferredKey) && next.Any(o => string.Equals(o.Key, preferredKey, StringComparison.OrdinalIgnoreCase))
                ? preferredKey
                : (next.FirstOrDefault(o => activeKernel != null && string.Equals(o.Label, activeKernel.ClientName, StringComparison.OrdinalIgnoreCase))?.Key ?? next.FirstOrDefault()?.Key ?? "");
            if (!string.IsNullOrEmpty(activeKey))
            {
                _selectedClientKey = activeKey;
                RaisePropertyChanged(nameof(SelectedClientKey));
            }
        }

        void ApplyConnectionFilter()
        {
            string q = (_connectionFilterText ?? "").Trim();
            var filtered = string.IsNullOrEmpty(q)
                ? _allLiveConnections
                : _allLiveConnections.Where(c =>
                    (c.Process ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    (c.ProcessPath ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    (c.Host ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    (c.ChainDisplay ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0).ToList();

            LiveConnections.Clear();
            foreach (var c in filtered.Take(100))
                LiveConnections.Add(c);
        }

        static List<string> ParseCustomTargetLines(string rawText) =>
            (rawText ?? "").Replace("\r\n", "\n").Replace("\r", "\n")
                .Split('\n')
                .Select(s => s.Trim())
                .Where(s => s.Length > 0)
                .ToList();

        void SyncNodesInPlace(List<ProxyNodeInfo> incoming)
        {
            var list = incoming ?? new List<ProxyNodeInfo>();
            bool sameShape = Nodes.Count == list.Count &&
                !Nodes.Where((r, i) => !string.Equals(r.Name, list[i].Name, StringComparison.OrdinalIgnoreCase)).Any();
            if (sameShape)
            {
                for (int i = 0; i < list.Count; i++) Nodes[i].UpdateFrom(list[i]);
            }
            else
            {
                Nodes.Clear();
                foreach (var n in list)
                {
                    var row = new NodeRowVm { Name = n.Name };
                    row.UpdateFrom(n);
                    Nodes.Add(row);
                }
            }
        }

        void SyncStaticCardsAndOptions(StaticChannelVault vault, List<StaticRuntimeStatus> runtimes)
        {
            var configured = (vault?.Channels ?? new List<StaticChannelProfile>()).Where(c => c != null && !string.IsNullOrWhiteSpace(c.Host)).ToList();
            StaticCards.Clear();
            foreach (var ch in configured)
            {
                var rt = runtimes?.FirstOrDefault(x => string.Equals(x.ChannelId, ch.Id, StringComparison.OrdinalIgnoreCase));
                StaticCards.Add(new StaticCardVm
                {
                    ChannelId = ch.Id,
                    Name = ch.Name,
                    EndpointSummary = ch.Protocol.ToUpperInvariant() + " · " + ch.MaskedEndpoint,
                    Enabled = ch.Enabled,
                    InKernel = rt != null && rt.InKernel,
                    HealthStage = rt != null ? rt.HealthStage : (ch.Enabled ? StaticHealthStage.ConfiguredOnly : StaticHealthStage.NotConfigured),
                    DelaySummary = rt != null && rt.DelayMs > 0
                        ? (rt.StageLabel + " · 速度 " + rt.DelayMs + " ms")
                        : (rt != null ? rt.StageLabel : "未测速")
                });
            }

            var active = vault?.GetActiveChannels() ?? new List<StaticChannelProfile>();
            bool sameOpts = ActiveStaticOptions.Count == active.Count &&
                !ActiveStaticOptions.Where((o, i) => !string.Equals(o.Id, active[i].Id, StringComparison.OrdinalIgnoreCase) || o.Name != active[i].Name).Any();
            if (!sameOpts)
            {
                ActiveStaticOptions.Clear();
                foreach (var c in active) ActiveStaticOptions.Add(new StaticOption { Id = c.Id, Name = c.Name });
                RaisePropertyChanged(nameof(HasMultipleStaticChannels));
            }
        }

        void SyncSelectorGroupOptions(List<string> groups, string activeGroup)
        {
            var list = groups ?? new List<string>();
            bool same = SelectorGroupOptions.Count == list.Count &&
                !SelectorGroupOptions.Where((g, i) => !string.Equals(g, list[i], StringComparison.OrdinalIgnoreCase)).Any();
            if (!same)
            {
                _rebuildingSelectors = true;
                try
                {
                    SelectorGroupOptions.Clear();
                    foreach (var g in list) SelectorGroupOptions.Add(g);
                }
                finally { _rebuildingSelectors = false; }
                RaisePropertyChanged(nameof(HasMultipleSelectorGroups));
            }
            if (!string.IsNullOrEmpty(activeGroup))
            {
                _selectedPrimaryGroup = activeGroup;
                RaisePropertyChanged(nameof(SelectedPrimaryGroup));
            }
        }

        void RebuildRegionOptionsSafe(IEnumerable<string> nodeNames, string ensureCode, IDictionary<string, string> learned)
        {
            var next = new List<RegionOption> { new RegionOption { Code = "SAME", Label = "仅限当前所在地区（默认）" } };
            foreach (var r in RegionAndConnectivityPolicy.ExtractAvailableRegions(nodeNames, learned))
                next.Add(new RegionOption { Code = r.Item1, Label = "仅限 " + r.Item2 + " 线路（" + r.Item3 + " 条）" });

            string norm = RegionAndConnectivityPolicy.NormalizeFailoverRegion(ensureCode);
            if (norm != "SAME" && norm != "ANY" && !next.Any(o => string.Equals(o.Code, norm, StringComparison.OrdinalIgnoreCase)))
                next.Add(new RegionOption { Code = norm, Label = "仅限 " + RegionAndConnectivityPolicy.RegionDisplayName(norm) + " 线路" });
            next.Add(new RegionOption { Code = "ANY", Label = "不限地区" });

            bool same = FailoverRegionOptions.Count == next.Count &&
                !FailoverRegionOptions.Where((o, i) => !string.Equals(o.Code, next[i].Code, StringComparison.OrdinalIgnoreCase) || o.Label != next[i].Label).Any();
            if (!same)
            {
                _rebuildingRegions = true;
                try
                {
                    FailoverRegionOptions.Clear();
                    foreach (var o in next) FailoverRegionOptions.Add(o);
                }
                finally { _rebuildingRegions = false; }
            }
            _selectedFailoverRegion = norm;
            RaisePropertyChanged(nameof(SelectedFailoverRegion));
        }

        void SyncHealthMatrixAndConnections(AppStateSnapshot snap)
        {
            if (snap.LastHealthReport != null)
            {
                HealthSummaryText = snap.LastHealthReport.Summary +
                    (snap.Kernel.LastRecoveryWindowMs > 0 ? (" · 最近一次重载自愈耗时 " + snap.Kernel.LastRecoveryWindowMs + "ms") : "");
                ConnectivityMatrix.Clear();
                if (snap.LastHealthReport.PrimaryConnectivity != null)
                {
                    string checkTime = snap.LastHealthReport.PrimaryConnectivity.CheckedAtUtc.ToLocalTime().ToString("HH:mm:ss");
                    foreach (var s in snap.LastHealthReport.PrimaryConnectivity.Services)
                        ConnectivityMatrix.Add(new ServiceCheckRowVm
                        {
                            ChannelName = "普通代理 (" + snap.LastHealthReport.PrimaryConnectivity.OutboundNode + ")",
                            ServiceName = s.DisplayName,
                            CheckedAtText = checkTime,
                            Reachable = s.Reachable,
                            ProbeStatus = s.Status,
                            StatusText = s.StatusLabel
                        });
                }
                foreach (var sc in snap.LastHealthReport.StaticConnectivities ?? new List<ChannelConnectivityReport>())
                {
                    string checkTime = sc.CheckedAtUtc.ToLocalTime().ToString("HH:mm:ss");
                    foreach (var s in sc.Services)
                        ConnectivityMatrix.Add(new ServiceCheckRowVm
                        {
                            ChannelName = "固定出口 (" + sc.ChannelName + ")",
                            ServiceName = s.DisplayName,
                            CheckedAtText = checkTime,
                            Reachable = s.Reachable,
                            ProbeStatus = s.Status,
                            StatusText = s.StatusLabel
                        });
                }
            }

            _allLiveConnections = (snap.Connections ?? new List<LiveConnectionItem>()).ToList();
            ApplyConnectionFilter();
        }

        void OnAppRowChannelChanged(AppRowVm row)
        {
            if (_applyingSnapshot || row == null) return;
            // 若用户选了固定 IP，但行默认 ID（如 "default"）不在当前可用通道中，自动对齐到第一个活跃固定 IP 通道 ID，避免单通道自定义 ID 下误绑空通道
            if (row.Channel == RouteChannel.StaticChannel && ActiveStaticOptions.Count > 0 &&
                !ActiveStaticOptions.Any(o => string.Equals(o.Id, row.StaticChannelId, StringComparison.OrdinalIgnoreCase)))
            {
                _applyingSnapshot = true;
                try { row.StaticChannelId = ActiveStaticOptions[0].Id; }
                finally { _applyingSnapshot = false; }
            }
            _pendingUserEdits[row.IdentityKey] = Tuple.Create(row.Channel, row.StaticChannelId);
            if (row.Channel == RouteChannel.StaticChannel && ActiveStaticOptions.Count == 0)
            {
                ShowToast("你还没有配置固定 IP", "已保留阻断防泄漏提醒，去「线路与固定IP」粘贴固定 IP 后即刻生效", "warn");
            }
            _saveDebounceTimer.Stop();
            _saveDebounceTimer.Start();
        }

        /// <summary>切页、隐藏到托盘或退出前立即冲洗尚未落盘的用户勾选，绝不因 450ms 防抖丢失最后一次点击。</summary>
        public void FlushPendingEditsIfAny()
        {
            if (_pendingUserEdits.Count == 0 && !_saveDebounceTimer.IsEnabled) return;
            _saveDebounceTimer.Stop();
            _ = SaveCurrentAppsAsync(null);
        }

        public async Task SaveCurrentAppsAsync(SplitMode? overrideMode)
        {
            if (_runtime == null) return;
            var snapshotPendingKeys = new HashSet<string>(_pendingUserEdits.Keys, StringComparer.OrdinalIgnoreCase);
            var snapshotPendingValues = new Dictionary<string, Tuple<RouteChannel, string>>(_pendingUserEdits, StringComparer.OrdinalIgnoreCase);

            var snap = _runtime.State.GetSnapshot();
            var mode = overrideMode ?? snap.Settings.Mode;
            var rules = new List<AppRouteRule>();
            var handledPathRegex = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var r in _allAppRows)
            {
                if (r.Channel == RouteChannel.Direct) continue;
                if (!string.IsNullOrWhiteSpace(r.RulePathRegex))
                {
                    handledPathRegex.Add(r.RulePathRegex);
                    rules.Add(new AppRouteRule
                    {
                        PathRegex = r.RulePathRegex,
                        Channel = r.Channel,
                        StaticChannelId = r.StaticChannelId
                    });
                }
                else
                {
                    rules.Add(new AppRouteRule
                    {
                        Exe = r.Exe,
                        Channel = r.Channel,
                        StaticChannelId = r.StaticChannelId
                    });
                }
            }

            // 保留未被 UI 行覆盖的手动 Path 规则
            foreach (var pr in snap.SavedRules.Where(x => x != null && x.IsPathRule && !handledPathRegex.Contains(x.PathRegex)))
                rules.Add(pr.Clone());

            var res = await _runtime.Routing.SaveAndApplyAsync(rules, mode, closeChangedAppConnections: false);

            // 仅清除未被更新点击覆盖的待提交键
            foreach (var k in snapshotPendingKeys)
            {
                Tuple<RouteChannel, string> curVal;
                if (_pendingUserEdits.TryGetValue(k, out curVal) &&
                    snapshotPendingValues.TryGetValue(k, out var sentVal) &&
                    curVal.Item1 == sentVal.Item1 && string.Equals(curVal.Item2, sentVal.Item2, StringComparison.OrdinalIgnoreCase))
                {
                    _pendingUserEdits.Remove(k);
                }
            }

            // 按真实结果精确反馈（绝不按单一 Ok 值误导用户！）
            if (!res.Ok)
            {
                if (res.FailedStep == "等待 Clash 就绪" || res.FailedStep == "非规则模式")
                    ShowToast("名单已保存（待生效）", res.Message, "warn");
                else if (res.FailedStep == "写入本地名单文件" || res.FailedStep == "写入本地设置文件")
                    ShowToast("本地保存失败（未修改内核）", res.Message + (res.RollbackFailed ? (" | " + res.RollbackDetail) : ""), "danger");
                else
                {
                    string title = res.RollbackFailed ? "推送失败且磁盘回滚失败" : "推送未生效（磁盘已回滚旧名单）";
                    ShowToast(title, res.Message + (string.IsNullOrEmpty(res.RollbackDetail) ? "" : (" | " + res.RollbackDetail)), "danger");
                }
            }
            else if ((res.Message ?? "").IndexOf("暂停态", StringComparison.Ordinal) >= 0)
            {
                ShowToast("已保存草稿（仍处于暂停态）", res.Message, "info");
            }
            else if ((res.Message ?? "").IndexOf("取代", StringComparison.Ordinal) >= 0 || (res.Message ?? "").IndexOf("忽略旧次", StringComparison.Ordinal) >= 0)
            {
                // 已被更新点击取代，保持静默等待最新结果
            }
            else
            {
                ShowToast("已生效（内核已完整核验）", res.Message, "ok");
            }
        }

        void ExportPortableVaultFromDialog()
        {
            if (_runtime == null) return;
            string pass = (PromptPassphrase ?? DefaultPromptPassphrase)("导出加密固定 IP 迁移包", "请设置至少 6 位迁移口令（换电脑导入时需要，忘记无法找回）：");
            if (string.IsNullOrEmpty(pass)) return;
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "保存加密固定 IP 迁移包",
                Filter = "ProxyPicker 加密迁移包 (*.ppvault)|*.ppvault",
                FileName = "ProxyPicker-StaticVault-" + DateTime.Now.ToString("yyyyMMdd") + ".ppvault"
            };
            if (dlg.ShowDialog() != true) return;
            var res = _runtime.ExportPortableVaultToFile(dlg.FileName, pass);
            ShowToast(res.Ok ? "加密迁移包已导出" : "导出失败", res.Message, res.Ok ? "ok" : "danger");
        }

        async Task ImportPortableVaultFromDialogAsync()
        {
            if (_runtime == null) return;
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "选择加密固定 IP 迁移包 (.ppvault)",
                Filter = "ProxyPicker 加密迁移包 (*.ppvault)|*.ppvault|所有文件 (*.*)|*.*"
            };
            if (dlg.ShowDialog() != true) return;
            string pass = (PromptPassphrase ?? DefaultPromptPassphrase)("导入加密固定 IP 迁移包", "请输入导出时设置的迁移口令（口令错误或文件被篡改将拒绝导入并保留原保险箱）：");
            if (string.IsNullOrEmpty(pass)) return;
            var res = await _runtime.ImportPortableVaultFromFileAsync(dlg.FileName, pass);
            if (res.Ok)
                ShowToast("固定 IP 迁移包已导入并生效", res.Message, "ok");
            else if (res.PartialSuccess)
                ShowToast("迁移包已存入保险箱（待应用到内核）", res.Message, "warn");
            else
                ShowToast("导入失败（原件未改）", res.Message, "danger");
        }

        static string DefaultPromptPassphrase(string title, string prompt)
        {
            var win = new System.Windows.Window
            {
                Title = title,
                Width = 420,
                Height = 195,
                WindowStartupLocation = System.Windows.WindowStartupLocation.CenterScreen,
                ResizeMode = System.Windows.ResizeMode.NoResize
            };
            var root = new System.Windows.Controls.StackPanel { Margin = new System.Windows.Thickness(18) };
            root.Children.Add(new System.Windows.Controls.TextBlock { Text = prompt, TextWrapping = System.Windows.TextWrapping.Wrap, Margin = new System.Windows.Thickness(0, 0, 0, 10) });
            var pb = new System.Windows.Controls.PasswordBox { Height = 30, Margin = new System.Windows.Thickness(0, 0, 0, 14) };
            root.Children.Add(pb);
            var btns = new System.Windows.Controls.StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right };
            var okBtn = new System.Windows.Controls.Button { Content = "确定", Width = 84, Height = 30, IsDefault = true, Margin = new System.Windows.Thickness(0, 0, 8, 0) };
            var cancelBtn = new System.Windows.Controls.Button { Content = "取消", Width = 84, Height = 30, IsCancel = true };
            okBtn.Click += (_, __) => { win.DialogResult = true; win.Close(); };
            btns.Children.Add(okBtn);
            btns.Children.Add(cancelBtn);
            root.Children.Add(btns);
            win.Content = root;
            return win.ShowDialog() == true ? pb.Password : null;
        }

        void AddManualAppFromDialog()
        {
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "选择要分流的软件主程序 (.exe)",
                Filter = "可执行文件 (*.exe)|*.exe"
            };
            if (dlg.ShowDialog() != true) return;
            string exe = ProcessTreeRouter.NormalizeExe(dlg.FileName);
            if (string.IsNullOrEmpty(exe) || AppCatalog.IsProxyClientExe(exe))
            {
                ShowToast("不能添加代理软件自身", "避免造成回环断网", "warn");
                return;
            }
            _runtime?.UpdateSettings(s =>
            {
                // 保存完整路径以区分同 exe 名位于两个不同目录的软件（T59 §3.1-#5）
                if (!s.CustomApps.Contains(dlg.FileName, StringComparer.OrdinalIgnoreCase)) s.CustomApps.Add(dlg.FileName);
                s.KnownAppPaths[exe] = dlg.FileName;
            });
            _ = _runtime?.RefreshAllAsync(false);
            ShowToast("已添加软件：" + AppCatalog.DisplayNameFor(exe), "点击对应通道即可保存并生效", "ok");
        }

        void LoadStaticIntoEditor(object param)
        {
            if (!(param is StaticCardVm card) || _runtime == null) return;
            var ch = _runtime.State.GetSnapshot().StaticVault.FindById(card.ChannelId);
            if (ch == null) return;
            EditStaticId = ch.Id;
            EditStaticName = ch.Name;
            EditStaticHost = ch.Host;
            EditStaticPort = ch.Port > 0 ? ch.Port.ToString() : "1080";
            EditStaticUser = ch.Username;
            EditStaticPass = ch.Password;
            EditStaticProtocolIndex = string.Equals(ch.Protocol, "http", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            EditStaticHopIndex = (int)ch.HopMode;
            EditStaticEnabled = ch.Enabled;
            ShowStaticAdvancedForm = true;
        }

        void CaptureIncidentNow()
        {
            IncidentReport rep = null;
            if (_runtime != null)
            {
                rep = _runtime.CaptureIncidentReport();
            }
            else
            {
                rep = new IncidentReport
                {
                    HeadlineSummary = "演示模式：当前未连接真实内核，实际运行时将自动冻结最近 15 分钟脱敏事件与五问诊断。",
                    Findings = new List<IncidentAppFinding>
                    {
                        new IncidentAppFinding { AppName = "VS Code (code.exe)", ExpectedRoute = "固定出口", ObservedRoute = "已观察固定出口（演示）", RecentChange = "刚刚确认规则已应用", ProgramAction = "未主动断开任何连接" }
                    },
                    FullRedactedMarkdown = "# 演示报告"
                };
            }
            IncidentHeadline = rep.HeadlineSummary;
            IncidentSavedPath = string.IsNullOrEmpty(rep.SavedFilePath) ? "仅内存快照" : ("已脱敏保存：" + rep.SavedFilePath);
            _incidentRawMarkdown = rep.FullRedactedMarkdown ?? "";
            IncidentFindings.Clear();
            foreach (var f in rep.Findings ?? new List<IncidentAppFinding>())
                IncidentFindings.Add(f);
            IncidentPanelVisible = true;
            ShowToast("已记录刚才的问题", "已冻结最近 15 分钟脱敏快照，不含密码与聊天内容", "ok");
        }

        public void ShowToast(string title, string body, string tone = "info")
        {
            ToastTitle = title ?? "";
            ToastBody = body ?? "";
            ToastTone = tone ?? "info";
            ToastVisible = true;
            ToastRequested?.Invoke(ToastTitle, ToastBody, ToastTone);
        }

        void OnUiError(Exception ex) => ShowToast("操作遇到异常", ex.Message, "danger");

        static string FormatSpeed(long bps)
        {
            if (bps < 1024) return bps + " B/s";
            if (bps < 1024 * 1024) return (bps / 1024.0).ToString("F1") + " KB/s";
            return (bps / (1024.0 * 1024.0)).ToString("F2") + " MB/s";
        }

        /// <summary>供离屏视觉验收生成真实高保真预览数据（零隐私、零真实 IP）。</summary>
        public void LoadVisualPreviewData()
        {
            var demoSnap = new AppStateSnapshot
            {
                Kernel = new KernelSnapshot
                {
                    Connected = true,
                    ClientName = "Clash Verge Rev",
                    Mode = "rule",
                    TunEnabled = true,
                    PrimaryPolicyGroup = "🚀 节点选择",
                    AvailableSelectorGroups = new List<string> { "🚀 节点选择", "🎬 流媒体" },
                    PrimarySelectedTarget = "🇯🇵日本-东京-01",
                    PrimaryOutboundNode = "🇯🇵日本-东京-01",
                    PrimaryDelayMs = 82,
                    RulesApplied = true,
                    SyncState = RoutingSyncState.KernelConfirmed,
                    RuleCount = 48
                },
                Settings = new AppSettingsData { AutoFailoverEnabled = false, AutoFailoverRegion = "JP", StaticFailClosedBlock = true },
                StaticVault = new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = true, Protocol = "socks5", Host = "198.51.100.10", Port = 443, AutoBestHopNode = "🇯🇵日本-东京-01" }
                    }
                },
                StaticRuntimes = new List<StaticRuntimeStatus>
                {
                    new StaticRuntimeStatus { ChannelId = "default", ChannelName = "独立固定IP", Enabled = true, InKernel = true, HealthStage = StaticHealthStage.ExitVerified, CurrentHopNode = "🇯🇵日本-东京-01", DelayMs = 186 }
                },
                Apps = new List<AppViewItem>
                {
                    new AppViewItem { Exe = "code.exe", DisplayName = "VS Code", Running = true, HasObservedConnection = true, ObservationVerdict = AppObservationVerdict.MatchedExpected, ObservedRouteText = "已观察: 固定 IP", Channel = RouteChannel.StaticChannel, ActiveConnections = 2, ChildExes = new List<string> { "language_server.exe" } },
                    new AppViewItem { Exe = "slack.exe", DisplayName = "Slack", Running = true, HasObservedConnection = true, ObservationVerdict = AppObservationVerdict.MatchedExpected, ObservedRouteText = "已观察: 普通代理", Channel = RouteChannel.PrimaryProxy, ActiveConnections = 3 },
                    new AppViewItem { Exe = "chrome.exe", DisplayName = "Google Chrome", Running = true, HasObservedConnection = true, HasLegacyRouteConnection = true, ObservationVerdict = AppObservationVerdict.LegacyOnly, ObservedRouteText = "旧连接沿用原线路，暂无新连接", Channel = RouteChannel.StaticChannel, ActiveConnections = 1 },
                    new AppViewItem { Exe = "obsidian.exe", DisplayName = "Obsidian", Running = true, HasObservedConnection = false, ObservationVerdict = AppObservationVerdict.NoSample, ObservedRouteText = "待观察新连接", Channel = RouteChannel.PrimaryProxy },
                    new AppViewItem { Exe = "wechat.exe", DisplayName = "微信", Running = true, HasObservedConnection = true, ObservationVerdict = AppObservationVerdict.MatchedExpected, ObservedRouteText = "已观察: 直连", Channel = RouteChannel.Direct, ActiveConnections = 4 }
                },
                Nodes = new List<ProxyNodeInfo>
                {
                    new ProxyNodeInfo { Name = "🇯🇵日本-东京-01", Type = "Vless", DelayMs = 82, ServicesPassed = 3, ServicesTotal = 3, IsCurrent = true, RegionCode = "JP", RegionLabel = "日本" },
                    new ProxyNodeInfo { Name = "🇯🇵日本-大阪-02", Type = "Vless", DelayMs = 114, ServicesPassed = 3, ServicesTotal = 3, RegionCode = "JP", RegionLabel = "日本" },
                    new ProxyNodeInfo { Name = "🇯🇵日本-备用-03", Type = "Vless", DelayMs = 95, ServicesPassed = 1, ServicesTotal = 3, RegionCode = "JP", RegionLabel = "日本" },
                    new ProxyNodeInfo { Name = "🇺🇸美国-洛杉矶-01", Type = "Vless", DelayMs = 178, ServicesPassed = 3, ServicesTotal = 3, RegionCode = "US", RegionLabel = "美国" },
                    new ProxyNodeInfo { Name = "♻️ 自动选择", Type = "URLTest", IsGroup = true, GroupCurrentNode = "🇯🇵日本-东京-01", DelayMs = 82, RegionLabel = "自动" }
                },
                LastHealthReport = new AppHealthReport
                {
                    AllHealthy = true,
                    Summary = "规则核验与所选目标（通用办公（默认），3 项）均网络可达（不含账号权限与限额判断）",
                    PrimaryConnectivity = new ChannelConnectivityReport
                    {
                        ChannelName = "普通代理",
                        OutboundNode = "🇯🇵日本-东京-01",
                        CheckedAtUtc = DateTime.UtcNow,
                        Services = new List<ServiceProbeResult>
                        {
                            new ServiceProbeResult { TargetId = "google", DisplayName = "Google 连通性", Reachable = true, Status = ServiceProbeStatus.Reachable, DelayMs = 82 },
                            new ServiceProbeResult { TargetId = "cloudflare", DisplayName = "Cloudflare 连通性", Reachable = true, Status = ServiceProbeStatus.Reachable, DelayMs = 64 },
                            new ServiceProbeResult { TargetId = "microsoft", DisplayName = "Microsoft 连通性", Reachable = true, Status = ServiceProbeStatus.Reachable, DelayMs = 118 }
                        }
                    }
                },
                Connections = new List<LiveConnectionItem>
                {
                    new LiveConnectionItem { Id = "c1", Process = "code.exe", Host = "api.github.com", Chains = new List<string> { "PP-STATIC-OUT", "🇯🇵日本-东京-01" }, AgeRelation = ConnectionAgeRelation.AfterPolicyEffective },
                    new LiveConnectionItem { Id = "c2", Process = "chrome.exe", Host = "example.com", Chains = new List<string> { "DIRECT" }, AgeRelation = ConnectionAgeRelation.BeforePolicyEffective },
                    new LiveConnectionItem { Id = "c3", Process = "wechat.exe", Host = "wx.qq.com", Chains = new List<string> { "DIRECT" }, AgeRelation = ConnectionAgeRelation.AfterPolicyEffective }
                },
                PrimaryBytesPerSec = 42 * 1024,
                StaticBytesPerSec = 98 * 1024,
                DirectBytesPerSec = 6 * 1024,
                StatusMessage = "规则已应用 · 已管理 4 个应用（其余默认直连）",
                StatusTone = "ok"
            };
            ApplySnapshotToUi(demoSnap);
        }
    }
}
