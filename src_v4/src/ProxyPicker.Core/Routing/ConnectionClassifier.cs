using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Routing
{
    /// <summary>
    /// 活跃连接按路径与按进程名聚合后的只读观测索引（Single Source of Truth）。
    /// AppCatalog（全量刷新）、TrafficAndCompanionService（1.5 秒实时轮询）与 IncidentRecorder 共同消费本索引，杜绝状态分裂。
    /// </summary>
    public sealed class ConnectionObservationIndex
    {
        public Dictionary<string, int> ConnCountByExe { get; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, int> ConnCountByPath { get; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<LiveConnectionItem>> ConnectionsByExe { get; } = new Dictionary<string, List<LiveConnectionItem>>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<LiveConnectionItem>> ConnectionsByPath { get; } = new Dictionary<string, List<LiveConnectionItem>>(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> ActiveStaticProxyNames { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public DateTime? PolicyEffectiveAtUtc { get; set; }
    }

    public sealed class AppConnectionObservation
    {
        public int ActiveConnections { get; set; }
        public bool IsMismatched { get; set; }
        public bool HasLegacyRouteConnection { get; set; }
        public bool HasUnknownAgeConflict { get; set; }
        public bool HasNewMismatch { get; set; }
        public bool HasNewMatchedConnection { get; set; }
        public int ObservedLegacyCount { get; set; }
        public int ObservedUnknownConflictCount { get; set; }
        public int ObservedNewMismatchCount { get; set; }
        public int ObservedNewMatchedCount { get; set; }
        public AppObservationVerdict Verdict { get; set; } = AppObservationVerdict.NoSample;
        public bool HasObservedConnection { get; set; }
        public string ObservedRouteText { get; set; } = "待观察";
    }

    /// <summary>
    /// 全系统唯一连接分类与时序观测汇总引擎（T60 四维模型之“实际连接走向”唯一事实来源）：
    /// 1) 严格区分连接建立时间关系（切换前旧连接 / 生效后新连接 / 建立时间未知），禁止将未知时间归类为旧连接或“新连接已生效”；
    /// 2) 合法本机回环（127.0.0.0/8、::1、localhost）与局域网直连单独豁免，不误报错路或旧连接；
    /// 3) 任何旧连接都绝不可遮蔽生效后的新错路；
    /// 4) 同名多路径按完整路径隔离归属，绝不跨目录混归。
    /// </summary>
    public static class ConnectionClassifier
    {
        public const string LegacyObservedText = "旧连接沿用原线路，暂无新连接";
        static readonly TimeSpan AgeTolerance = TimeSpan.FromSeconds(1);

        /// <summary>安全解析 mihomo /connections 返回的 RFC3339/ISO-8601 连接建立时间；缺失或异常返回 false。</summary>
        public static bool TryParseConnectionStartUtc(string rawStart, out DateTime utc)
        {
            utc = DateTime.MinValue;
            if (string.IsNullOrWhiteSpace(rawStart)) return false;
            DateTimeOffset dto;
            if (DateTimeOffset.TryParse(
                rawStart.Trim(),
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out dto))
            {
                if (dto.Year >= 2020 && dto.Year <= 2100)
                {
                    utc = dto.UtcDateTime;
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// 判定单条连接相对于最近一次规则生效时间的建立时序关系：
        /// - 优先以同实例切换前连接 ID 基线确证 BeforePolicyEffective；
        /// - 其次以 mihomo 原生 StartTimeUtc 与 PolicyEffectiveAtUtc 比对（保留 ±1 秒容差，临界点判 Unknown）；
        /// - 缺少任一时间证据时一律返回 Unknown，严禁臆断为旧连接或新连接。
        /// </summary>
        public static ConnectionAgeRelation ClassifyConnectionAge(
            LiveConnectionItem conn,
            DateTime? policyEffectiveAtUtc,
            ISet<string> preSwitchConnectionIds)
        {
            if (conn == null) return ConnectionAgeRelation.Unknown;
            if (preSwitchConnectionIds != null && !string.IsNullOrWhiteSpace(conn.Id) && preSwitchConnectionIds.Contains(conn.Id))
                return ConnectionAgeRelation.BeforePolicyEffective;

            if (conn.StartTimeUtc.HasValue && policyEffectiveAtUtc.HasValue)
            {
                var diff = conn.StartTimeUtc.Value - policyEffectiveAtUtc.Value;
                if (diff < -AgeTolerance) return ConnectionAgeRelation.BeforePolicyEffective;
                if (diff > AgeTolerance) return ConnectionAgeRelation.AfterPolicyEffective;
                return ConnectionAgeRelation.Unknown;
            }

            return ConnectionAgeRelation.Unknown;
        }

        /// <summary>返回单条连接的实际路由归类标签与是否属于合法本机/局域网直连。</summary>
        public static void ClassifyConnectionActualRoute(
            LiveConnectionItem conn,
            out string category,
            out string actualStaticProxy,
            out bool isLocalOrLanDirect,
            out bool isReject,
            out bool isDirect,
            out bool isStatic,
            out bool isPrimary)
        {
            category = "未知";
            actualStaticProxy = "";
            isLocalOrLanDirect = false;
            isReject = false;
            isDirect = false;
            isStatic = false;
            isPrimary = false;

            var list = conn?.Chains;
            if (list == null || list.Count == 0) return;

            actualStaticProxy = list.FirstOrDefault(c => c != null && c.StartsWith("PP-STATIC-", StringComparison.OrdinalIgnoreCase)) ?? "";
            if (!string.IsNullOrEmpty(actualStaticProxy))
            {
                isStatic = true;
                category = "固定出口";
                return;
            }
            if (list.Any(c => c != null && c.StartsWith("REJECT", StringComparison.OrdinalIgnoreCase)))
            {
                isReject = true;
                category = "已阻止";
                return;
            }
            if (list.Any(c => c != null && c.Equals("DIRECT", StringComparison.OrdinalIgnoreCase)))
            {
                isDirect = true;
                if (ProcessTreeRouter.IsLoopbackOrLanConnection(conn))
                {
                    isLocalOrLanDirect = true;
                    category = "本机/局域网";
                }
                else
                {
                    category = "直连";
                }
                return;
            }

            isPrimary = true;
            category = "普通代理";
        }

        /// <summary>单条连接的期望出口错路判定（R10 唯一口径，结合 T60 兼容模式不误判未设置应用）。</summary>
        public static bool EvaluateConnectionMismatch(
            IList<string> chains,
            string host,
            string rulePayload,
            RouteChannel expectedChannel,
            string expectedStaticProxyName,
            bool attributionUncertain,
            bool routingActiveInRuleMode)
        {
            if (!routingActiveInRuleMode || attributionUncertain) return false;
            var list = chains ?? new List<string>();
            bool isReject = list.Any(c => c != null && c.StartsWith("REJECT", StringComparison.OrdinalIgnoreCase));
            if (isReject) return false;

            string actualStaticProxy = list.FirstOrDefault(c => c != null && c.StartsWith("PP-STATIC-", StringComparison.OrdinalIgnoreCase)) ?? "";
            bool isStatic = !string.IsNullOrEmpty(actualStaticProxy);
            bool isDirect = list.Any(c => c != null && c.Equals("DIRECT", StringComparison.OrdinalIgnoreCase));

            // 合法的本机回环与局域网直连（如 IDE 连接本机 language_server / MCP）绝不判为错路
            if (isDirect && ProcessTreeRouter.IsLoopbackOrLanConnection(host, rulePayload))
                return false;

            if (expectedChannel == RouteChannel.StaticChannel)
            {
                if (!isStatic) return true;
                if (!string.IsNullOrEmpty(expectedStaticProxyName) &&
                    !string.Equals(actualStaticProxy, expectedStaticProxyName, StringComparison.OrdinalIgnoreCase))
                    return true;
                return false;
            }
            if (expectedChannel == RouteChannel.PrimaryProxy)
            {
                return isDirect || isStatic;
            }
            return false;
        }

        /// <summary>兼容性重载：未提供规则生效时间时，无法证实建连时间的连接一律按 Unknown 处理。</summary>
        public static ConnectionObservationIndex BuildObservationIndex(IEnumerable<LiveConnectionItem> connections)
        {
            return BuildObservationIndex(connections, policyEffectiveAtUtc: null, preSwitchConnectionIds: null);
        }

        /// <summary>一次遍历所有活跃连接，构建全系统唯一观测索引并写入每条连接的时序分类与实际路由标签。</summary>
        public static ConnectionObservationIndex BuildObservationIndex(
            IEnumerable<LiveConnectionItem> connections,
            DateTime? policyEffectiveAtUtc,
            ISet<string> preSwitchConnectionIds)
        {
            var index = new ConnectionObservationIndex { PolicyEffectiveAtUtc = policyEffectiveAtUtc };
            foreach (var c in connections ?? Enumerable.Empty<LiveConnectionItem>())
            {
                if (c == null) continue;
                string cExe = ProcessTreeRouter.NormalizeExe(c.Process);
                string cPath = (c.ProcessPath ?? "").Trim();
                if (string.IsNullOrEmpty(cExe) && string.IsNullOrEmpty(cPath)) continue;

                string actualCat, actualStaticProxy;
                bool isLocalDirect, isReject, isDirect, isStatic, isPrimary;
                ClassifyConnectionActualRoute(c, out actualCat, out actualStaticProxy, out isLocalDirect, out isReject, out isDirect, out isStatic, out isPrimary);

                c.IsLocalOrLanDirect = isLocalDirect;
                c.ActualRouteCategory = actualCat;
                // 若调用方尚未显式赋值，则基于规则生效时间与切换前连接 ID 基线严格判定时序
                if (c.AgeRelation == ConnectionAgeRelation.Unknown && (policyEffectiveAtUtc.HasValue || (preSwitchConnectionIds != null && preSwitchConnectionIds.Count > 0)))
                    c.AgeRelation = ClassifyConnectionAge(c, policyEffectiveAtUtc, preSwitchConnectionIds);

                if (isStatic && (c.UploadBytes + c.DownloadBytes > 0))
                    index.ActiveStaticProxyNames.Add(actualStaticProxy);

                if (!string.IsNullOrEmpty(cPath))
                {
                    int pn;
                    index.ConnCountByPath.TryGetValue(cPath, out pn);
                    index.ConnCountByPath[cPath] = pn + 1;
                    AddConn(index.ConnectionsByPath, cPath, c);
                }

                if (!string.IsNullOrEmpty(cExe))
                {
                    int en;
                    index.ConnCountByExe.TryGetValue(cExe, out en);
                    index.ConnCountByExe[cExe] = en + 1;
                    AddConn(index.ConnectionsByExe, cExe, c);
                }
            }
            return index;
        }

        /// <summary>兼容性 6 参重载：默认按白名单模式与有效路由状态评估。</summary>
        public static AppConnectionObservation EvaluateForApp(
            ConnectionObservationIndex index,
            RouteChannel channel,
            string exe,
            string fullPath,
            string rulePathRegex,
            IList<string> exclusiveChildExes)
        {
            return EvaluateForApp(index, channel, exe, fullPath, rulePathRegex, exclusiveChildExes,
                expectedStaticProxyName: "", splitMode: SplitMode.Whitelist, routingActive: true);
        }

        /// <summary>
        /// 按唯一口径计算单个应用的连接数、四维观测结论、错路标记、已证旧连接标记与人话展示文案。
        /// 保证首页应用行、顶部提醒、连接详情页与故障报告完全一致。
        /// </summary>
        public static AppConnectionObservation EvaluateForApp(
            ConnectionObservationIndex index,
            RouteChannel channel,
            string exe,
            string fullPath,
            string rulePathRegex,
            IList<string> exclusiveChildExes,
            string expectedStaticProxyName,
            SplitMode splitMode,
            bool routingActive)
        {
            var obs = new AppConnectionObservation();
            if (index == null) return obs;

            var appConns = CollectOwnedConnections(index, exe, fullPath, rulePathRegex, exclusiveChildExes);
            obs.ActiveConnections = appConns.Count;
            if (appConns.Count == 0)
            {
                obs.Verdict = AppObservationVerdict.NoSample;
                obs.ObservedRouteText = channel == RouteChannel.Direct ? "待观察" : "待观察新连接";
                return obs;
            }

            int localDirectCount = 0;
            int blockedCount = 0;
            int matchedCount = 0;
            int legacyCount = 0;
            int unknownConflictCount = 0;
            int newMismatchCount = 0;
            var observedPublicKinds = new HashSet<string>(StringComparer.Ordinal);
            var conflictActualKinds = new HashSet<string>(StringComparer.Ordinal);
            var newMismatchActualKinds = new HashSet<string>(StringComparer.Ordinal);

            foreach (var c in appConns)
            {
                string actualCat, actualStaticProxy;
                bool isLocalDirect, isReject, isDirect, isStatic, isPrimary;
                ClassifyConnectionActualRoute(c, out actualCat, out actualStaticProxy, out isLocalDirect, out isReject, out isDirect, out isStatic, out isPrimary);

                if (isLocalDirect)
                {
                    localDirectCount++;
                    continue;
                }
                if (isReject)
                {
                    blockedCount++;
                    observedPublicKinds.Add("已阻止");
                    continue;
                }
                if (!isDirect && !isPrimary && !isStatic) continue;

                observedPublicKinds.Add(actualCat);

                // 未启分流、暂停态、或兼容模式下的未设置应用：如实展示观察到的实际出口，不判错路
                if (!routingActive || (channel == RouteChannel.Direct && splitMode == SplitMode.Compat))
                {
                    matchedCount++;
                    continue;
                }

                bool matchesExpected;
                if (channel == RouteChannel.StaticChannel)
                {
                    matchesExpected = isStatic && (string.IsNullOrEmpty(expectedStaticProxyName) ||
                        string.Equals(actualStaticProxy, expectedStaticProxyName, StringComparison.OrdinalIgnoreCase));
                }
                else if (channel == RouteChannel.PrimaryProxy)
                {
                    matchesExpected = isPrimary;
                }
                else
                {
                    // 白名单模式未设置应用期望默认直连
                    matchesExpected = isDirect;
                }

                if (matchesExpected)
                {
                    matchedCount++;
                }
                else
                {
                    // 与设置不符的公网连接：严格按建立时间关系分类，绝不混为一谈
                    if (c.AgeRelation == ConnectionAgeRelation.AfterPolicyEffective)
                    {
                        newMismatchCount++;
                        newMismatchActualKinds.Add(actualCat);
                    }
                    else if (c.AgeRelation == ConnectionAgeRelation.BeforePolicyEffective)
                    {
                        legacyCount++;
                        conflictActualKinds.Add(actualCat);
                    }
                    else
                    {
                        unknownConflictCount++;
                        conflictActualKinds.Add(actualCat);
                    }
                }
            }

            obs.ObservedLegacyCount = legacyCount;
            obs.ObservedUnknownConflictCount = unknownConflictCount;
            obs.ObservedNewMismatchCount = newMismatchCount;
            obs.ObservedNewMatchedCount = matchedCount;
            obs.HasNewMatchedConnection = matchedCount > 0;
            obs.HasObservedConnection = observedPublicKinds.Count > 0 || (channel == RouteChannel.Direct && localDirectCount > 0);

            string targetLabel = channel == RouteChannel.StaticChannel
                ? "固定出口"
                : (channel == RouteChannel.PrimaryProxy ? "普通代理" : "直连");

            // 1. 最高优先级：生效后出现新错路——任何旧连接都绝不可遮住它！
            if (newMismatchCount > 0)
            {
                string actualDesc = newMismatchActualKinds.Count > 0 ? string.Join("/", newMismatchActualKinds) : "非预期出口";
                obs.Verdict = AppObservationVerdict.NewMismatch;
                obs.IsMismatched = true;
                obs.HasNewMismatch = true;
                obs.HasLegacyRouteConnection = legacyCount > 0;
                obs.HasUnknownAgeConflict = unknownConflictCount > 0;
                obs.ObservedRouteText = "新连接未按设置走" + targetLabel + "（观察到" + actualDesc + "）";
                return obs;
            }

            // 2. 次高优先级：存在与设置不符但建立时间未知的公网连接——禁止归类为“旧连接”或“新连接已生效”！
            if (unknownConflictCount > 0)
            {
                string actualDesc = conflictActualKinds.Count > 0 ? string.Join("/", conflictActualKinds) : "非预期出口";
                obs.Verdict = AppObservationVerdict.UnknownAgeConflict;
                obs.IsMismatched = true;
                obs.HasUnknownAgeConflict = true;
                obs.HasLegacyRouteConnection = legacyCount > 0; // 仅当确实另有已证旧连接时才为 true
                obs.ObservedRouteText = matchedCount > 0
                    ? ("观察到" + targetLabel + "与" + actualDesc + "，部分建立时间未知")
                    : ("观察到" + actualDesc + "，建立时间未知");
                return obs;
            }

            // 3. 仅有已证实早于规则生效时间的旧连接，尚无新连接样本——绝不可说“新连接已生效”！
            if (legacyCount > 0 && matchedCount == 0)
            {
                obs.Verdict = AppObservationVerdict.LegacyOnly;
                obs.HasLegacyRouteConnection = true;
                obs.IsMismatched = false; // 温和提示旧连接待结束，单连接层 IsMismatched 仍保持 true 供排障
                obs.ObservedRouteText = LegacyObservedText;
                return obs;
            }

            // 4. 既已观察到走目标出口的新连接，同时仍有已证实早于切换的旧连接未结束——如实并列汇总
            if (legacyCount > 0 && matchedCount > 0)
            {
                obs.Verdict = AppObservationVerdict.MixedLegacyAndMatched;
                obs.HasLegacyRouteConnection = true;
                obs.IsMismatched = false;
                obs.ObservedRouteText = "已观察" + targetLabel + "，另有旧连接未结束";
                return obs;
            }

            // 5. 全部公网连接均已被阻止（固定出口不可用时 Fail-Closed）
            if (blockedCount > 0 && matchedCount == 0)
            {
                obs.Verdict = AppObservationVerdict.Blocked;
                obs.IsMismatched = false;
                obs.ObservedRouteText = "已阻止新连接 (REJECT)";
                return obs;
            }

            // 6. 仅观察到本机回环/局域网直连，尚无公网样本
            if (matchedCount == 0 && localDirectCount > 0)
            {
                obs.Verdict = AppObservationVerdict.LocalOnly;
                obs.IsMismatched = false;
                obs.ObservedRouteText = channel == RouteChannel.Direct
                    ? "已观察: 直连"
                    : "仅见本机/局域网直连，待观察外网连接";
                return obs;
            }

            // 7. 全部公网连接均符合设置（或兼容/暂停态如实展示实际观测出口）
            if (matchedCount > 0)
            {
                obs.Verdict = AppObservationVerdict.MatchedExpected;
                obs.IsMismatched = false;
                if (!routingActive || (channel == RouteChannel.Direct && splitMode == SplitMode.Compat))
                {
                    obs.ObservedRouteText = observedPublicKinds.Count > 0
                        ? ("已观察: " + string.Join("/", observedPublicKinds))
                        : "已观察: 直连";
                }
                else if (channel == RouteChannel.StaticChannel)
                {
                    obs.ObservedRouteText = "已观察: 固定 IP";
                }
                else if (channel == RouteChannel.PrimaryProxy)
                {
                    obs.ObservedRouteText = "已观察: 普通代理";
                }
                else
                {
                    obs.ObservedRouteText = "已观察: 直连";
                }
                return obs;
            }

            obs.Verdict = AppObservationVerdict.NoSample;
            obs.ObservedRouteText = "待观察";
            return obs;
        }

        static List<LiveConnectionItem> CollectOwnedConnections(
            ConnectionObservationIndex index,
            string exe,
            string fullPath,
            string rulePathRegex,
            IList<string> exclusiveChildExes)
        {
            var result = new List<LiveConnectionItem>();
            var seenIds = new HashSet<string>(StringComparer.Ordinal);
            Action<List<LiveConnectionItem>> appendUnique = src =>
            {
                if (src == null) return;
                foreach (var c in src)
                {
                    if (c == null) continue;
                    string key = !string.IsNullOrEmpty(c.Id) ? c.Id : (c.Process + "|" + c.ProcessPath + "|" + c.Host + "|" + c.ChainDisplay);
                    if (seenIds.Add(key)) result.Add(c);
                }
            };

            bool isMultiPathEntry = !string.IsNullOrWhiteSpace(rulePathRegex) && !string.IsNullOrWhiteSpace(fullPath);
            if (isMultiPathEntry)
            {
                string fp = fullPath.Trim();
                List<LiveConnectionItem> byPath;
                if (index.ConnectionsByPath.TryGetValue(fp, out byPath))
                    appendUnique(byPath);
                return result;
            }

            string normExe = ProcessTreeRouter.NormalizeExe(exe);
            if (!string.IsNullOrEmpty(normExe))
            {
                List<LiveConnectionItem> byExe;
                if (index.ConnectionsByExe.TryGetValue(normExe, out byExe))
                    appendUnique(byExe);
            }

            foreach (var kid in exclusiveChildExes ?? Enumerable.Empty<string>())
            {
                string nk = ProcessTreeRouter.NormalizeExe(kid);
                if (string.IsNullOrEmpty(nk)) continue;
                List<LiveConnectionItem> byKid;
                if (index.ConnectionsByExe.TryGetValue(nk, out byKid))
                    appendUnique(byKid);
            }
            return result;
        }

        static void AddConn(Dictionary<string, List<LiveConnectionItem>> dict, string key, LiveConnectionItem item)
        {
            List<LiveConnectionItem> list;
            if (!dict.TryGetValue(key, out list))
            {
                list = new List<LiveConnectionItem>();
                dict[key] = list;
            }
            list.Add(item);
        }
    }
}
