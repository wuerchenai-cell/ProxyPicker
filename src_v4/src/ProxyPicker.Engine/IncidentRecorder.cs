using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using ProxyPicker.Core;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Security;

namespace ProxyPicker.Engine
{
    /// <summary>
    /// v4.0「记录刚才的问题」本地脱敏事件引擎：
    /// 1) 内存环形保留最近 15 分钟关键变更与程序动作（绝不记录聊天内容、完整访问 URL、密码、订阅正文）；
    /// 2) 一键冻结时直接给出人话结论，并对每个相关软件如实回答五问：
    ///    哪个软件 / 期望走哪 / 观察到走哪（无观测写「未知」） / 最近发生过什么变化 / 程序主动做过什么。
    /// </summary>
    public sealed class IncidentRecorder
    {
        const int MaxEvents = 300;
        static readonly TimeSpan RetentionWindow = TimeSpan.FromMinutes(15);

        readonly object _gate = new object();
        readonly LinkedList<IncidentEventRecord> _events = new LinkedList<IncidentEventRecord>();
        readonly LogRedactor _redactor;

        public IncidentRecorder(LogRedactor redactor)
        {
            _redactor = redactor;
        }

        public void RecordEvent(string category, string summary, string appExe = "", string programAction = "")
        {
            if (string.IsNullOrWhiteSpace(summary)) return;
            var now = DateTime.Now;
            var rec = new IncidentEventRecord
            {
                TimestampLocal = now,
                Category = (category ?? "INFO").Trim().ToUpperInvariant(),
                AppExe = ProcessTreeRouter.NormalizeExe(appExe),
                Summary = Redact(summary.Trim()),
                ProgramAction = Redact((programAction ?? "").Trim())
            };

            lock (_gate)
            {
                _events.AddLast(rec);
                TrimUnlocked(now);
            }
        }

        public List<IncidentEventRecord> GetRecentEvents(int maxCount = 60)
        {
            lock (_gate)
            {
                TrimUnlocked(DateTime.Now);
                return _events.Reverse().Take(Math.Max(1, maxCount)).Reverse().Select(e => e.Clone()).ToList();
            }
        }

        public IncidentReport CaptureIncident(AppStateSnapshot snap, string incidentsDir, string userNote = "")
        {
            var now = DateTime.Now;
            var recent = GetRecentEvents(80);
            var report = new IncidentReport
            {
                CapturedAtLocal = now,
                RecentEvents = recent
            };

            var k = snap?.Kernel ?? new KernelSnapshot();
            var settings = snap?.Settings ?? new AppSettingsData();
            var savedRules = snap?.SavedRules ?? new List<AppRouteRule>();
            var conns = snap?.Connections ?? new List<LiveConnectionItem>();
            var blockedStatic = snap?.BlockedStaticApps ?? new List<string>();
            var sharedWarns = snap?.SharedRuntimeWarnings ?? new List<SharedRuntimeWarning>();

            // 1. 生成一句话人话结论（直接说清楚最近发生了什么、普通代理/固定 IP 现状、谁受影响、是否主动断过连接）
            report.HeadlineSummary = BuildHeadlineSummary(snap, recent);

            // 2. 收集需要回答五问的相关软件集合（已选软件 + 固定 IP 被阻断 + 错路连接 + 刚取消勾选 + 共享运行时告警）
            var targetExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in savedRules.Where(x => x != null && !x.IsPathRule && !string.IsNullOrWhiteSpace(x.Exe)))
                targetExes.Add(ProcessTreeRouter.NormalizeExe(r.Exe));
            foreach (var b in blockedStatic)
                if (!string.IsNullOrWhiteSpace(b)) targetExes.Add(ProcessTreeRouter.NormalizeExe(b));
            foreach (var c in conns.Where(x => x != null && x.IsMismatched && !string.IsNullOrWhiteSpace(x.Process)))
                targetExes.Add(ProcessTreeRouter.NormalizeExe(c.Process));
            foreach (var w in sharedWarns)
            {
                if (!string.IsNullOrWhiteSpace(w.OwnerExe)) targetExes.Add(ProcessTreeRouter.NormalizeExe(w.OwnerExe));
                foreach (var ca in w.ConflictingApps ?? new List<string>())
                    if (!string.IsNullOrWhiteSpace(ca)) targetExes.Add(ProcessTreeRouter.NormalizeExe(ca));
            }
            if (!string.IsNullOrWhiteSpace(snap?.RecentlyUncheckedExe))
                targetExes.Add(ProcessTreeRouter.NormalizeExe(snap.RecentlyUncheckedExe));

            var ruleByExe = new Dictionary<string, AppRouteRule>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in savedRules)
                if (r != null && !r.IsPathRule && !string.IsNullOrWhiteSpace(r.Exe))
                    ruleByExe[ProcessTreeRouter.NormalizeExe(r.Exe)] = r;

            var lastGlobalChange = recent.LastOrDefault(e =>
                e.Category == "RECOVER" || e.Category == "POWER" || e.Category == "APPLY" ||
                e.Category == "NODE" || e.Category == "STATIC" || e.Category == "RESTORE" || e.Category == "MODE");

            foreach (var exe in targetExes.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                AppRouteRule rule;
                ruleByExe.TryGetValue(exe, out rule);
                string displayName = AppCatalog.DisplayNameFor(exe) + " (" + exe + ")";
                string expectedText = DescribeExpected(rule, settings, snap?.StaticVault);
                string observedText = DescribeObserved(exe, snap?.Apps, conns, sharedWarns);

                var appEvent = recent.LastOrDefault(e => string.Equals(e.AppExe, exe, StringComparison.OrdinalIgnoreCase));
                var changeEvt = appEvent ?? lastGlobalChange;
                string changeDesc = changeEvt != null
                    ? (changeEvt.TimestampLocal.ToString("HH:mm:ss") + " " + changeEvt.Summary)
                    : "最近 15 分钟内无配置或内核变动";

                var appActionEvt = recent.LastOrDefault(e =>
                    !string.IsNullOrEmpty(e.ProgramAction) &&
                    (string.Equals(e.AppExe, exe, StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(e.AppExe)));
                string actionDesc = appActionEvt != null
                    ? (appActionEvt.TimestampLocal.ToString("HH:mm:ss") + " " + appActionEvt.ProgramAction)
                    : "未主动断开该软件的任何连接";

                if (blockedStatic.Contains(exe, StringComparer.OrdinalIgnoreCase))
                    actionDesc = "因固定 IP 通道未就绪，已按防串 IP 策略阻断 (REJECT) 新连接";
                else if (sharedWarns.Any(w => string.Equals(w.OwnerExe, exe, StringComparison.OrdinalIgnoreCase)))
                    actionDesc = "检测到共用运行时，未强行改写公共运行时规则，也未断开其他任务连接";

                report.Findings.Add(new IncidentAppFinding
                {
                    AppName = displayName,
                    ExpectedRoute = expectedText,
                    ObservedRoute = observedText,
                    RecentChange = changeDesc,
                    ProgramAction = actionDesc
                });
            }

            if (report.Findings.Count == 0)
            {
                string defaultPolicyDesc;
                if (settings.RepairSuspended)
                    defaultPolicyDesc = settings.PendingRestoreOnReconnect
                        ? "已保存暂停意图，但恢复未确认（原托管规则可能仍在生效）"
                        : "已暂停分流，由代理客户端当前订阅管理";
                else
                    defaultPolicyDesc = settings.Mode == SplitMode.Compat
                        ? "未设置的应用跟随订阅（兼容模式）"
                        : "未设置的应用默认直连 (DIRECT)";

                report.Findings.Add(new IncidentAppFinding
                {
                    AppName = "默认规则（当前未单独设置应用）",
                    ExpectedRoute = defaultPolicyDesc,
                    ObservedRoute = conns.Count > 0 ? ("当前共观察到 " + conns.Count + " 条活跃连接") : "未知（暂无活跃连接，待观察）",
                    RecentChange = lastGlobalChange != null ? (lastGlobalChange.TimestampLocal.ToString("HH:mm:ss") + " " + lastGlobalChange.Summary) : "最近无变动",
                    ProgramAction = "未主动断开任何连接"
                });
            }

            // 3. 拼装脱敏 Markdown 报告并安全持久化到本地 incidents 目录
            string md = BuildMarkdown(report, snap, userNote);
            report.FullRedactedMarkdown = Redact(md);

            if (!string.IsNullOrWhiteSpace(incidentsDir))
            {
                try
                {
                    Directory.CreateDirectory(incidentsDir);
                    string file = Path.Combine(incidentsDir, "incident_" + now.ToString("yyyyMMdd_HHmmss") + ".md");
                    File.WriteAllText(file, report.FullRedactedMarkdown, new UTF8Encoding(false));
                    report.SavedFilePath = file;
                }
                catch (IOException ex)
                {
                    report.HeadlineSummary += "（故障报告写入磁盘失败：" + ex.Message + "）";
                }
                catch (UnauthorizedAccessException ex)
                {
                    report.HeadlineSummary += "（故障报告目录无写权限：" + ex.Message + "）";
                }
            }

            return report;
        }

        string BuildHeadlineSummary(AppStateSnapshot snap, List<IncidentEventRecord> recent)
        {
            var sb = new StringBuilder();
            var k = snap?.Kernel ?? new KernelSnapshot();
            var settings = snap?.Settings ?? new AppSettingsData();
            var blockedStatic = snap?.BlockedStaticApps ?? new List<string>();
            var sharedWarns = snap?.SharedRuntimeWarnings ?? new List<SharedRuntimeWarning>();

            var notable = recent.LastOrDefault(e => e.Category == "RECOVER" || e.Category == "POWER" || e.Category == "MODE" || e.Category == "ERROR");
            if (notable != null)
                sb.Append(notable.TimestampLocal.ToString("HH:mm")).Append(' ').Append(notable.Summary).Append('。');
            else
                sb.Append(DateTime.Now.ToString("HH:mm")).Append(" 当前状态快照。");

            if (!k.Connected)
                sb.Append("代理客户端未连接。");
            else if (settings.RepairSuspended)
                sb.Append(settings.PendingRestoreOnReconnect
                    ? "暂停意图已保存，但尚未确认交还代理客户端（原规则可能仍在生效）。"
                    : "分流处于暂停状态，流量由代理客户端当前订阅管理。");
            else if (!k.Mode.Equals("rule", StringComparison.OrdinalIgnoreCase))
                sb.Append("代理客户端处于「").Append(k.Mode).Append("」模式，按软件分流未接管。");
            else if (k.SyncState == RoutingSyncState.KernelConfirmed || k.SyncState == RoutingSyncState.ObservedConnected)
                sb.Append("规则已应用并经内核回读确认（")
                  .Append(settings.Mode == SplitMode.Compat ? "未设置应用跟随订阅" : "未设置应用默认直连")
                  .Append("）。");
            else
                sb.Append("规则尚未获内核确认（当前：").Append(k.SyncState).Append("）。");

            var newMismatchApps = (snap?.Apps ?? new List<AppViewItem>()).Where(a => a != null && a.HasNewMismatch).Select(a => a.DisplayName).Take(3).ToList();
            var unknownConflictApps = (snap?.Apps ?? new List<AppViewItem>()).Where(a => a != null && a.HasUnknownAgeConflict && !a.HasNewMismatch).Select(a => a.DisplayName).Take(3).ToList();
            if (newMismatchApps.Count > 0)
                sb.Append("观察到新连接未按设置走目标出口：").Append(string.Join("、", newMismatchApps)).Append("。");
            else if (unknownConflictApps.Count > 0)
                sb.Append("观察到非预期连接但建立时间未知，暂不能确认生效：").Append(string.Join("、", unknownConflictApps)).Append("。");

            if (blockedStatic.Count > 0)
                sb.Append("固定出口不可用，已阻止 ").Append(string.Join("、", blockedStatic)).Append(" 的新连接。");
            else
            {
                var unverifiedStatic = (snap?.StaticRuntimes ?? new List<StaticRuntimeStatus>())
                    .Where(rt => rt.Enabled && rt.HealthStage != StaticHealthStage.ExitVerified)
                    .ToList();
                if (unverifiedStatic.Count > 0)
                    sb.Append("固定出口「").Append(unverifiedStatic[0].ChannelName).Append("」").Append(unverifiedStatic[0].StageLabel).Append("。");
            }

            if (sharedWarns.Count > 0)
                sb.Append("存在共用运行时冲突：").Append(sharedWarns[0].OwnerExe).Append("。");

            bool anyClosed = recent.Any(e => !string.IsNullOrEmpty(e.ProgramAction) && e.ProgramAction.IndexOf("断开", StringComparison.Ordinal) >= 0);
            sb.Append(anyClosed ? "近期仅按明确请求执行过定向重连，未批量断开无关任务。" : "其他未选软件与既有长连接均未被程序主动关闭。");
            return Redact(sb.ToString());
        }

        static string DescribeExpected(AppRouteRule rule, AppSettingsData settings, StaticChannelVault vault)
        {
            if (settings != null && settings.RepairSuspended)
                return settings.PendingRestoreOnReconnect
                    ? "已保存暂停意图（恢复未确认）"
                    : "已暂停分流（交由代理客户端订阅决定）";
            if (rule == null || rule.Channel == RouteChannel.Direct)
                return settings != null && settings.Mode == SplitMode.Compat
                    ? "未设置（跟随订阅）"
                    : "未设置（默认直连 DIRECT）";
            if (rule.Channel == RouteChannel.StaticChannel)
            {
                var ch = vault?.FindById(rule.StaticChannelId);
                string chName = ch != null ? ch.Name : "固定出口（已删除/缺失）";
                return "固定出口（" + chName + "；不可用时阻止新连接）";
            }
            return "普通代理（当前主策略组）";
        }

        static string DescribeObserved(string exe, List<AppViewItem> apps, List<LiveConnectionItem> conns, List<SharedRuntimeWarning> sharedWarns)
        {
            var app = apps?.FirstOrDefault(a => string.Equals(a.Exe, exe, StringComparison.OrdinalIgnoreCase));
            var matchedExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { exe };
            if (app?.ChildExes != null)
            {
                foreach (var c in app.ChildExes) matchedExes.Add(ProcessTreeRouter.NormalizeExe(c));
            }
            string appFullPath = (app?.FullPath ?? "").Trim();
            bool hasMultipleSameExe = apps != null && apps.Count(a => string.Equals(a.Exe, exe, StringComparison.OrdinalIgnoreCase)) > 1;
            bool inSharedConflict = sharedWarns != null && sharedWarns.Any(w =>
                string.Equals(w.OwnerExe, exe, StringComparison.OrdinalIgnoreCase) ||
                (w.ConflictingApps != null && w.ConflictingApps.Any(ca => string.Equals(ca, exe, StringComparison.OrdinalIgnoreCase))));

            var appConns = (conns ?? new List<LiveConnectionItem>())
                .Where(c =>
                {
                    if (c == null) return false;
                    string cExe = ProcessTreeRouter.NormalizeExe(c.Process);
                    if (!matchedExes.Contains(cExe)) return false;
                    // 若存在同名不同路径软件或共享运行时标记，要求 processPath 精确匹配，避免将 B 的观测错贴到 A 名下
                    if (!string.IsNullOrEmpty(appFullPath) && string.Equals(cExe, exe, StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.IsNullOrWhiteSpace(c.ProcessPath))
                            return string.Equals(c.ProcessPath.Trim(), appFullPath, StringComparison.OrdinalIgnoreCase);
                        if (hasMultipleSameExe || inSharedConflict)
                            return false;
                    }
                    return true;
                })
                .ToList();

            if (appConns.Count == 0)
                return app != null && !string.IsNullOrWhiteSpace(app.ObservedRouteText) && app.ObservationVerdict != AppObservationVerdict.NoSample
                    ? app.ObservedRouteText
                    : "未知（当前未观察到活跃连接，待观察）";

            var routeTags = new HashSet<string>(StringComparer.Ordinal);
            var ageTags = new HashSet<string>(StringComparer.Ordinal);
            foreach (var c in appConns)
            {
                if (c.Chains == null || c.Chains.Count == 0) continue;
                if (c.Chains.Any(x => x.StartsWith("PP-STATIC-", StringComparison.OrdinalIgnoreCase))) routeTags.Add("固定出口");
                else if (c.Chains.Any(x => x.StartsWith("REJECT", StringComparison.OrdinalIgnoreCase))) routeTags.Add("已阻止(REJECT)");
                else if (c.Chains.Any(x => x.Equals("DIRECT", StringComparison.OrdinalIgnoreCase)))
                    routeTags.Add(ProcessTreeRouter.IsLoopbackOrLanConnection(c) ? "本机/局域网直连" : "公网直连(DIRECT)");
                else routeTags.Add("普通代理(" + c.Chains[0] + ")");
                ageTags.Add(c.AgeRelationLabel);
            }

            string verdictPrefix = app != null && !string.IsNullOrWhiteSpace(app.ObservedRouteText)
                ? (app.ObservedRouteText + " | ")
                : "";
            string routesPart = routeTags.Count > 0 ? string.Join(" / ", routeTags) : "未知";
            string agesPart = ageTags.Count > 0 ? ("；时序：" + string.Join("/", ageTags)) : "";
            return verdictPrefix + routesPart + "（共 " + appConns.Count + " 条" + agesPart + "）";
        }

        static string BuildMarkdown(IncidentReport r, AppStateSnapshot snap, string userNote)
        {
            var k = snap?.Kernel ?? new KernelSnapshot();
            var sb = new StringBuilder();
            sb.AppendLine("# ProxyPicker v" + ProductInfo.Version + " (" + ProductInfo.BuildId + ") 故障问题记录（仅保存本机，已脱敏）");
            sb.AppendLine();
            sb.AppendLine("- 记录时间：" + r.CapturedAtLocal.ToString("yyyy-MM-dd HH:mm:ss"));
            sb.AppendLine("- 构建标识：" + ProductInfo.BuildId);
            sb.AppendLine("- 内核状态：" + k.ClientName + (k.Connected ? (" · mode=" + k.Mode + " · sync=" + k.SyncState + " · TUN=" + k.TunEnabled) : " · 未连接"));
            sb.AppendLine("- 当前主节点：" + (string.IsNullOrEmpty(k.PrimaryOutboundNode) ? "未知" : k.PrimaryOutboundNode) + "（策略组：" + (string.IsNullOrEmpty(k.PrimaryPolicyGroup) ? "未知" : k.PrimaryPolicyGroup) + "）");
            sb.AppendLine("- 变更序号：#" + (snap?.IntentRevision ?? 0) + " | 隐私说明：仅保存在本机，不含聊天内容、完整 URL、密码与订阅正文");
            if (!string.IsNullOrWhiteSpace(userNote))
                sb.AppendLine("- 用户备注：" + userNote.Trim());
            sb.AppendLine();
            sb.AppendLine("## 一句话判断");
            sb.AppendLine();
            sb.AppendLine("> " + r.HeadlineSummary);
            sb.AppendLine();
            sb.AppendLine("## 五问诊断明细");
            sb.AppendLine();
            sb.AppendLine("| 哪个软件 | 期望走哪 | 观察到走哪 | 最近发生过什么变化 | 程序主动做过什么 |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var f in r.Findings)
            {
                sb.Append("| ").Append(EscapeCell(f.AppName))
                  .Append(" | ").Append(EscapeCell(f.ExpectedRoute))
                  .Append(" | ").Append(EscapeCell(f.ObservedRoute))
                  .Append(" | ").Append(EscapeCell(f.RecentChange))
                  .Append(" | ").Append(EscapeCell(f.ProgramAction)).AppendLine(" |");
            }
            sb.AppendLine();
            sb.AppendLine("## 最近 15 分钟关键事件时间线");
            sb.AppendLine();
            if (r.RecentEvents.Count == 0)
            {
                sb.AppendLine("- 暂无记录事件");
            }
            else
            {
                foreach (var e in r.RecentEvents.Skip(Math.Max(0, r.RecentEvents.Count - 30)))
                {
                    sb.Append("- [").Append(e.TimestampLocal.ToString("HH:mm:ss")).Append("] [").Append(e.Category).Append("] ").Append(e.Summary);
                    if (!string.IsNullOrEmpty(e.ProgramAction))
                        sb.Append("（动作：").Append(e.ProgramAction).Append('）');
                    sb.AppendLine();
                }
            }
            return sb.ToString();
        }

        static string EscapeCell(string s) => (s ?? "").Replace("|", "｜").Replace("\r", " ").Replace("\n", " ");

        string Redact(string s) => _redactor != null ? _redactor.Apply(s) : (s ?? "");

        void TrimUnlocked(DateTime now)
        {
            while (_events.Count > MaxEvents) _events.RemoveFirst();
            while (_events.Count > 0 && (now - _events.First.Value.TimestampLocal) > RetentionWindow)
                _events.RemoveFirst();
        }
    }
}
