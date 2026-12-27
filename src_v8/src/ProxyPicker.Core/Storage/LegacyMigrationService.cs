using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;

namespace ProxyPicker.Core.Storage;

/// <summary>
/// 6.1 / 6.0 / v5 旧版配置预览、无损迁移到 7.0 三层模型与失败回退服务（满足 T77-62 / T67-D05 / T67-D06）。
/// 绝不破坏或删除原有 6.1 的 settings.json / profiles.json / fixed_ips.json / app_rules.json，随时可回退旧版！
/// </summary>
public static class LegacyMigrationService
{
    public static MigrationPreviewResult PreviewLegacy61(ConfigStore store)
    {
        var preview = new MigrationPreviewResult();
        bool hasOldSettings = File.Exists(store.SettingsPath);
        bool hasOldProfiles = File.Exists(store.ProfilesIndexPath);
        bool hasOldRules = File.Exists(store.AppRulesPath);
        bool hasOldFixed = File.Exists(store.FixedIpsPath);

        if (!hasOldSettings && !hasOldProfiles && !hasOldRules && !hasOldFixed)
        {
            preview.FoundLegacyData = false;
            return preview;
        }

        preview.FoundLegacyData = true;
        preview.LegacyVersionLabel = "ProxyPicker Next 6.0 / 6.1";

        var oldProfiles = store.LoadProfiles();
        var oldFixed = store.LoadFixedIps();
        var oldRules = store.LoadAppRules();
        var oldSettings = store.LoadSettings();

        preview.SourceCount = oldProfiles.Count;
        preview.FixedChannelCount = oldFixed.Count;
        preview.AppRuleCount = oldRules.Count;

        preview.Notices.Add($"将迁移 {oldProfiles.Count} 个订阅来源，所有订阅将保留独立命名空间，不再相互覆盖。");
        if (oldFixed.Count > 0)
            preview.Notices.Add($"将迁移 {oldFixed.Count} 条固定 IP 通道为独立「工作家宽」固定线路，保留原 DPAPI 凭据、预期出口与断链阻断。");
        if (oldRules.Count > 0)
            preview.Notices.Add($"将迁移 {oldRules.Count} 条应用分流记录，保留收藏、精确路径成员与专属线路绑定。");
        preview.Notices.Add("原有 6.1 配置文件原样保留在数据目录，随时可退回旧版本运行。");

        if (oldSettings.RoutingMode == RoutingMode.Global && !oldSettings.ProtectFixedIpInGlobalMode)
            preview.UnsupportedFields.Add("旧版关闭了全局模式固定 IP 保护：7.0 默认保护受约束固定出口，需在迁移后手动确认。");

        return preview;
    }

    /// <summary>将 6.1 数据无损转换为 7.0 V7PersistedState（不覆盖任何 6.1 原文件）。</summary>
    public static V7PersistedState ConvertFromLegacy61(ConfigStore store)
    {
        var oldSettings = store.LoadSettings();
        var oldProfiles = store.LoadProfiles();
        var oldFixed = store.LoadFixedIps();
        var oldRules = store.LoadAppRules();

        var v7 = new V7PersistedState();
        v7.Preferences.Theme = oldSettings.Theme;
        v7.Preferences.PrivacyMaskIp = oldSettings.PrivacyMaskIp;
        v7.Preferences.CloseToTray = oldSettings.CloseToTray;
        v7.Preferences.LaunchAtStartup = oldSettings.LaunchAtStartup;
        v7.Preferences.AllowLan = oldSettings.AllowLan;
        v7.Preferences.Ipv6 = oldSettings.Ipv6;
        v7.Preferences.MixedPort = oldSettings.MixedPort;
        v7.Preferences.ControllerPort = oldSettings.ControllerPort;
        v7.Preferences.ProbePort = oldSettings.ProbePort;
        v7.Preferences.TunStack = oldSettings.TunStack;
        v7.Preferences.TunStrictRoute = oldSettings.TunStrictRoute;
        v7.Preferences.SystemProxyBypass = oldSettings.SystemProxyBypass;
        v7.Preferences.DelayTestUrl = oldSettings.DelayTestUrl;
        v7.Preferences.CustomRules = oldSettings.CustomRules.Select(c => new CustomRuleOverride
        {
            Id = c.Id, RuleExpression = c.RuleExpression, Note = c.Note, Enabled = c.Enabled
        }).ToList();

        v7.Preferences.ScopeMode = oldSettings.RoutingMode switch
        {
            RoutingMode.Global => ScopeMode.ProxyAllRemaining,
            RoutingMode.Direct => ScopeMode.DirectAllRemaining,
            _ => oldSettings.WhitelistMode ? ScopeMode.SelectedAppsOnly : ScopeMode.SubscriptionRules
        };
        v7.Preferences.PreferredTakeover = oldSettings.TunEnabledDesired
            ? TakeoverMode.EnhancedService
            : TakeoverMode.CompatibleProxy;

        // 1. 迁移所有旧订阅为并行 SourceRecord
        foreach (var p in oldProfiles)
        {
            var rawYaml = store.LoadProfileYaml(p.Id);
            var nodes = MultiSourceCompiler.ExtractNodesFromYaml(p.Id, rawYaml);
            v7.Sources.Add(new SourceRecord
            {
                Id = p.Id,
                Name = p.Name,
                Kind = p.SourceKind == ProfileSourceKind.Url ? SourceKind.SubscriptionUrl
                     : p.SourceKind == ProfileSourceKind.ShareLinks ? SourceKind.ShareLinks
                     : SourceKind.LocalYamlFile,
                SourceUrl = p.SourceUrl,
                DownloadMode = p.DownloadMode,
                UserAgent = p.UserAgent,
                AutoUpdateHours = p.AutoUpdateHours,
                Enabled = true,
                IsBaseRuleSource = string.Equals(p.Id, oldSettings.ActiveProfileId, StringComparison.OrdinalIgnoreCase),
                DetectedFormat = p.DetectedFormat,
                NodeCount = nodes.Count > 0 ? nodes.Count : p.ProxyCount,
                GroupCount = p.GroupCount,
                RuleCount = p.RuleCount,
                HasQuota = p.HasQuota,
                UploadBytes = p.UploadBytes,
                DownloadBytes = p.DownloadBytes,
                TotalBytes = p.TotalBytes,
                ExpireAtUtc = p.ExpireAtUtc,
                CreatedAtUtc = p.CreatedAtUtc,
                LastUpdatedAtUtc = p.LastUpdatedAtUtc,
                Nodes = nodes
            });
        }

        // 若存在订阅来源，创建默认「日常浏览」线路
        string defaultDailyRouteId = "";
        var firstSub = v7.Sources.FirstOrDefault(s => s.IsBaseRuleSource) ?? v7.Sources.FirstOrDefault();
        if (firstSub != null)
        {
            defaultDailyRouteId = "rt_daily_migrated";
            v7.Routes.Add(new RouteProfile
            {
                Id = defaultDailyRouteId,
                Name = "日常浏览",
                Purpose = RoutePurpose.DailyBrowse,
                AccentColor = "blue",
                Enabled = true,
                AllowedSourceIds = new List<string> { firstSub.Id },
                RegionMode = RegionConstraintMode.Any,
                PoolMode = oldSettings.FavoriteNodes.Count > 0 ? CandidatePoolMode.PreferPool : CandidatePoolMode.AllAllowed,
                CandidateNodeIds = firstSub.Nodes
                    .Where(n => oldSettings.FavoriteNodes.Contains(n.DisplayName, StringComparer.OrdinalIgnoreCase))
                    .Select(n => n.NodeId)
                    .ToList(),
                CurrentNodeId = firstSub.Nodes.FirstOrDefault()?.NodeId ?? "",
                SwitchMode = AutoSwitchMode.FaultOnly,
                OnFailure = FailureAction.SwitchWithinBoundary,
                AllowUdp = true
            });
            v7.Preferences.DefaultRemainingRouteId = defaultDailyRouteId;
        }

        // 2. 迁移每条固定 IP 通道为独立 StaticChannel 来源 + WorkFixed 固定线路
        var fixedRouteMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var ch in oldFixed)
        {
            string srcId = "src_fx_" + ch.Id;
            string routeId = "rt_fx_" + ch.Id;
            fixedRouteMap[ch.Id] = routeId;

            var staticNode = new SourceNodeRecord
            {
                NodeId = $"static_{srcId}",
                SourceId = srcId,
                DisplayName = ch.Name,
                Protocol = ch.Protocol,
                Server = ch.Server,
                Port = ch.Port,
                SupportsUdp = ch.AllowUdp && !string.Equals(ch.Protocol, "http", StringComparison.OrdinalIgnoreCase),
                InferredRegionCode = RegionClassifier.InferFromNodeName(ch.Name),
                VerifiedRegionCode = RegionClassifier.NormalizeCode(ch.LastCountry),
                Alive = ch.Enabled
            };

            v7.Sources.Add(new SourceRecord
            {
                Id = srcId,
                Name = $"固定通道 · {ch.Name}",
                Kind = SourceKind.StaticChannel,
                Enabled = ch.Enabled,
                NodeCount = 1,
                StaticLanding = new StaticLandingSpec
                {
                    Protocol = ch.Protocol,
                    Server = ch.Server,
                    Port = ch.Port,
                    Username = ch.Username,
                    ProtectedPassword = ch.ProtectedPassword,
                    AllowUdp = ch.AllowUdp,
                    ExpectedExitIp = ch.ExpectedExitIp,
                    SupplierLabel = ch.Name
                },
                Nodes = new List<SourceNodeRecord> { staticNode }
            });

            string frontNodeId = "";
            if (ch.FrontHopMode == FrontHopMode.PinnedNode && !string.IsNullOrWhiteSpace(ch.FrontHopNode))
            {
                frontNodeId = v7.Sources.SelectMany(s => s.Nodes)
                    .FirstOrDefault(n => string.Equals(n.DisplayName, ch.FrontHopNode, StringComparison.OrdinalIgnoreCase))?.NodeId ?? "";
            }

            v7.Routes.Add(new RouteProfile
            {
                Id = routeId,
                Name = ch.Name,
                Purpose = RoutePurpose.WorkFixed,
                AccentColor = "teal",
                Enabled = ch.Enabled,
                AllowedSourceIds = new List<string> { srcId },
                RegionMode = string.IsNullOrEmpty(staticNode.EffectiveRegionCode)
                    ? RegionConstraintMode.Any
                    : RegionConstraintMode.SpecificRegions,
                AllowedRegions = string.IsNullOrEmpty(staticNode.EffectiveRegionCode)
                    ? new List<string>()
                    : new List<string> { staticNode.EffectiveRegionCode },
                PoolMode = CandidatePoolMode.ManualLock,
                CurrentNodeId = staticNode.NodeId,
                ManualLockNodeId = staticNode.NodeId,
                SwitchMode = AutoSwitchMode.Locked,
                OnFailure = ch.FailClosed ? FailureAction.PauseNewConnections : FailureAction.NotifyOnly,
                IsFixedExit = true,
                FrontHopMode = ch.FrontHopMode,
                FixedFrontHopSourceId = firstSub?.Id ?? "",
                FixedFrontHopNodeId = frontNodeId,
                RequireExpectedExitMatch = !string.IsNullOrWhiteSpace(ch.ExpectedExitIp),
                ExpectedExitIp = ch.ExpectedExitIp,
                AllowUdp = ch.AllowUdp,
                LastVerifiedExitIp = ch.LastExitIp,
                LastVerifiedRegion = ch.LastCountry,
                LastVerifiedOrg = ch.LastOrg,
                LastDelayMs = ch.LastDelayMs,
                LastVerifiedAtUtc = ch.LastVerifiedAtUtc
            });
        }

        // 3. 迁移旧应用分流规则为 AppBindingRecord
        int sortIdx = 0;
        foreach (var r in oldRules)
        {
            if (r.Policy == AppRoutingPolicy.FollowDefault && !r.Favorite) continue;
            string routeId = "";
            bool directOverride = false;
            if (r.Policy == AppRoutingPolicy.FixedIp && fixedRouteMap.TryGetValue(r.FixedIpId, out var mappedFixed))
                routeId = mappedFixed;
            else if (r.Policy == AppRoutingPolicy.Direct)
                directOverride = true;
            else if (r.Policy == AppRoutingPolicy.Proxy)
                routeId = defaultDailyRouteId;

            var members = new List<AppMemberRecord>();
            if (!string.IsNullOrWhiteSpace(r.FullPath))
            {
                members.Add(new AppMemberRecord
                {
                    FullPath = r.FullPath,
                    ExeName = r.ExeName,
                    Confidence = MemberConfidence.ConfirmedPrimary,
                    Reason = "从 6.1 配置迁移的主程序路径"
                });
            }
            foreach (var assoc in r.AssociatedProcesses.Where(x => x.Contains('\\') || x.Contains('/')))
            {
                members.Add(new AppMemberRecord
                {
                    FullPath = assoc,
                    ExeName = Path.GetFileName(assoc),
                    Confidence = MemberConfidence.UserConfirmed,
                    Reason = "从 6.1 配置迁移的已确认关联组件"
                });
            }

            v7.AppBindings.Add(new AppBindingRecord
            {
                Id = string.IsNullOrWhiteSpace(r.Id) ? "app_" + Guid.NewGuid().ToString("N")[..8] : r.Id,
                DisplayName = r.AppName,
                InstallId = string.IsNullOrWhiteSpace(r.FullPath) ? r.ExeName.ToLowerInvariant() : r.FullPath.ToLowerInvariant(),
                PrimaryExePath = r.FullPath,
                PrimaryExeName = r.ExeName,
                InstallRoot = string.IsNullOrWhiteSpace(r.FullPath) ? "" : (Path.GetDirectoryName(r.FullPath) ?? ""),
                CatalogSource = "Migrated61",
                RouteId = routeId,
                DirectOverride = directOverride,
                Members = members,
                Enabled = r.Enabled,
                Favorite = r.Favorite,
                ManualSortOrder = sortIdx++,
                UpdatedAtUtc = r.UpdatedAtUtc
            });
        }

        v7.Activities.Add(new ActivityEventRecord
        {
            Level = "info",
            Category = "migration",
            Title = "已从 ProxyPicker 6.1 迁移配置",
            Detail = $"迁移来源 {v7.Sources.Count} 个、线路 {v7.Routes.Count} 条、软件分配 {v7.AppBindings.Count} 项（原 6.1 文件已保留可随时回退）。"
        });

        return v7;
    }
}
