using System;
using System.Collections.Generic;
using System.Linq;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Yaml;

namespace ProxyPicker.Core.Security
{
    /// <summary>
    /// T59 唯一统一内核健康与假绿核验器（基于单源 RuleIr 规范化中间表示）：
    /// 保存写后、后台定时刷新、唤醒恢复、一键体检共用本核验器；
    /// 全部规则统一通过 RuleIr.NormalizeLiveRule 解析，与补丁器共享同一载体/回环白名单与双格式语义。
    /// </summary>
    public static class KernelHealthAuditor
    {
        public sealed class LiveRuleRecord
        {
            public string Type { get; set; } = "";
            public string Payload { get; set; } = "";
            public string Proxy { get; set; } = "";
        }

        public static AppHealthReport Audit(
            IList<AppRouteRule> savedRules,
            IList<AppRouteRule> expandedRules,
            SplitMode mode,
            StaticChannelVault vault,
            string primaryGroup,
            ISet<string> liveKernelProxyNames,
            IList<LiveRuleRecord> liveRules,
            bool requireSentinel = false,
            bool requireUdpGuard = false)
        {
            return Audit(savedRules, expandedRules, mode, vault, primaryGroup, liveKernelProxyNames, liveRules, requireSentinel, requireUdpGuard, extraProtectedCarrierExes: null);
        }

        public static AppHealthReport Audit(
            IList<AppRouteRule> savedRules,
            IList<AppRouteRule> expandedRules,
            SplitMode mode,
            StaticChannelVault vault,
            string primaryGroup,
            ISet<string> liveKernelProxyNames,
            IList<LiveRuleRecord> liveRules,
            bool requireSentinel,
            bool requireUdpGuard,
            IEnumerable<string> extraProtectedCarrierExes)
        {
            var report = new AppHealthReport();
            var normalized = (liveRules ?? new List<LiveRuleRecord>())
                .Select(lr => lr != null ? RuleIr.NormalizeLiveRule(lr.Type, lr.Payload, lr.Proxy) : null)
                .ToList();
            var proxySet = liveKernelProxyNames ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var dynamicCarriers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (extraProtectedCarrierExes != null)
            {
                foreach (var c in extraProtectedCarrierExes)
                {
                    string n = ProcessTreeRouter.NormalizeExe(c);
                    if (!string.IsNullOrEmpty(n)) dynamicCarriers.Add(n);
                }
            }

            // 0. 哨兵检查（仅作为快速重载标记，绝不单独宣称成功）
            if (requireSentinel)
            {
                bool sawSentinel = normalized.Take(20).Any(r => r != null &&
                    r.Kind == NormalizedRuleKind.Domain &&
                    string.Equals(r.Payload, MihomoConfigPatcher.MemorySentinelDomain, StringComparison.OrdinalIgnoreCase));
                if (!sawSentinel)
                    report.Issues.Add("内核规则顶部缺少内存托管哨兵（可能已被 Clash 重载）");
            }

            // 1. 核验每个启用的固定 IP 通道真正在内核里存活
            var activeChannels = vault != null ? vault.GetActiveChannels() : new List<StaticChannelProfile>();
            var liveActiveStaticNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ch in activeChannels)
            {
                if (!proxySet.Contains(ch.ClashProxyName))
                {
                    report.MissingStaticProxies.Add(ch.Name + " (" + ch.ClashProxyName + ")");
                    report.Issues.Add("固定 IP 通道「" + ch.Name + "」未存在于 Clash 内核中");
                }
                else
                {
                    liveActiveStaticNames.Add(ch.ClashProxyName);
                }
            }

            // 2. 收集全部待核验规则（与补丁器共享同一 RuleIr.IsProtectedCarrierRule 排除受保护代理载体）
            var rulesToCheck = new List<AppRouteRule>();
            var seenCheckKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var explicitDirectKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<AppRouteRule> addCheck = r =>
            {
                if (r == null || RuleIr.IsProtectedCarrierRule(r, dynamicCarriers)) return;

                string k = r.IsPathRule ? ("P:" + r.PathRegex.Trim()) : ("N:" + ProcessTreeRouter.NormalizeExe(r.Exe));
                if (r.Channel == RouteChannel.Direct && string.IsNullOrWhiteSpace(r.CustomPolicy))
                {
                    if (k.Length > 2) explicitDirectKeys.Add(k);
                    return;
                }
                if (seenCheckKeys.Add(k)) rulesToCheck.Add(r);
            };
            foreach (var r in savedRules ?? new List<AppRouteRule>()) addCheck(r);
            foreach (var r in expandedRules ?? new List<AppRouteRule>()) addCheck(r);

            var expectedTargets = new HashSet<string>(seenCheckKeys, StringComparer.OrdinalIgnoreCase);

            int firstMatchIndex = normalized.Count;
            for (int i = 0; i < normalized.Count; i++)
            {
                if (normalized[i] != null && normalized[i].Kind == NormalizedRuleKind.Match)
                {
                    firstMatchIndex = i;
                    break;
                }
            }

            int maxManagedMainRuleIndex = -1;

            foreach (var r in rulesToCheck)
            {
                string expectedPolicy = ExpectedPolicyFor(r, primaryGroup, vault, liveActiveStaticNames);
                string target = r.IsPathRule ? r.PathRegex.Trim() : ProcessTreeRouter.NormalizeExe(r.Exe);
                var expectedKind = r.IsPathRule ? NormalizedRuleKind.ProcessPathRegex : NormalizedRuleKind.ProcessName;

                NormalizedLiveRule firstHit = null;
                int mainRuleIndex = -1;
                for (int i = 0; i < firstMatchIndex; i++)
                {
                    var nr = normalized[i];
                    if (nr == null || nr.Kind != expectedKind) continue;
                    string nrTarget = expectedKind == NormalizedRuleKind.ProcessName
                        ? ProcessTreeRouter.NormalizeExe(nr.Payload)
                        : nr.Payload;
                    if (string.Equals(nrTarget, target, StringComparison.OrdinalIgnoreCase))
                    {
                        firstHit = nr;
                        mainRuleIndex = i;
                        break;
                    }
                }

                if (firstHit == null)
                {
                    report.MissingRules.Add(target);
                    report.Issues.Add("规则未在内核中生效：" + target);
                }
                else
                {
                    if (mainRuleIndex > maxManagedMainRuleIndex) maxManagedMainRuleIndex = mainRuleIndex;
                    if (!string.Equals(firstHit.Proxy, expectedPolicy, StringComparison.OrdinalIgnoreCase))
                    {
                        report.WrongPolicyRules.Add(target + "（期望 " + expectedPolicy + "，实际 " + firstHit.Proxy + "）");
                        report.Issues.Add("规则策略错配：" + target + "（期望 " + expectedPolicy + "，实际 " + firstHit.Proxy + "）");
                    }
                }

                // 2b. R05 严格顺序核验：基于结构化 NormalizedLiveRule.Kind == AndUdpReject 校验 UDP 守卫在位且早于主规则
                if (requireUdpGuard && r.Channel == RouteChannel.StaticChannel)
                {
                    var ch = vault?.FindById(r.StaticChannelId);
                    if (ch != null && ch.IsUsable && !ch.AllowUdp && liveActiveStaticNames.Contains(ch.ClashProxyName))
                    {
                        int udpGuardIndex = -1;
                        for (int i = 0; i < firstMatchIndex; i++)
                        {
                            var nr = normalized[i];
                            if (nr == null || nr.Kind != NormalizedRuleKind.AndUdpReject || nr.UdpGuardTargetKind != expectedKind)
                                continue;
                            string guardVal = expectedKind == NormalizedRuleKind.ProcessName
                                ? ProcessTreeRouter.NormalizeExe(nr.UdpGuardTargetValue)
                                : nr.UdpGuardTargetValue;
                            if (string.Equals(guardVal, target, StringComparison.OrdinalIgnoreCase))
                            {
                                udpGuardIndex = i;
                                break;
                            }
                        }

                        if (udpGuardIndex < 0)
                            report.Issues.Add("固定 IP 规则缺少 UDP 防穿透保护：" + target);
                        else if (mainRuleIndex >= 0 && udpGuardIndex > mainRuleIndex)
                            report.Issues.Add("固定 IP 的 UDP 防穿透规则排在进程规则之后（顺序错误，UDP 将先命中主规则导致守卫失效）：" + target);
                    }
                }
            }

            // 3. R05 严格首条命中前序劫持核验
            int scanLimit = mode == SplitMode.Whitelist ? firstMatchIndex : Math.Max(0, maxManagedMainRuleIndex);
            for (int i = 0; i < scanLimit; i++)
            {
                var nr = normalized[i];
                if (nr == null) continue;
                if (nr.Kind == NormalizedRuleKind.AndUdpReject || nr.RawType.Equals("AND", StringComparison.OrdinalIgnoreCase))
                    continue;
                if (IsAllowedPriorityDirectException(nr, explicitDirectKeys, dynamicCarriers))
                    continue;

                string k = nr.Kind == NormalizedRuleKind.ProcessPathRegex
                    ? ("P:" + nr.Payload)
                    : (nr.Kind == NormalizedRuleKind.ProcessName ? ("N:" + ProcessTreeRouter.NormalizeExe(nr.Payload)) : "");

                if (string.IsNullOrEmpty(k) || !expectedTargets.Contains(k))
                {
                    string desc = nr.RawType + "," + nr.Payload + "," + nr.Proxy;
                    report.UnexpectedPreMatchRules.Add(desc);
                    report.Issues.Add(nr.Proxy.Equals("DIRECT", StringComparison.OrdinalIgnoreCase)
                        ? ("存在未授权的优先直连规则（可能提前截胡受保护软件流量）：" + desc)
                        : ("兜底或受保护规则前存在未勾选的优先规则：" + desc));
                }
            }

            if (mode == SplitMode.Whitelist)
            {
                bool sawMatchDirect = firstMatchIndex < normalized.Count &&
                    normalized[firstMatchIndex] != null &&
                    string.Equals(normalized[firstMatchIndex].Proxy, "DIRECT", StringComparison.OrdinalIgnoreCase);
                if (!sawMatchDirect && (normalized.Count > 0 || rulesToCheck.Count > 0 || requireSentinel))
                    report.Issues.Add("白名单模式缺少首个有效兜底规则 MATCH,DIRECT");
            }

            report.AllHealthy = report.Issues.Count == 0;
            report.Summary = report.AllHealthy
                ? "所有分流规则、辅助组件与通道在 Clash 内核中均准确生效"
                : ("发现 " + report.Issues.Count + " 项失步：" + report.Issues[0]);
            return report;
        }

        /// <summary>R05：仅放行明确允许的优先直连例外（单源引用 RuleIr.AllowedLoopbackAndLanCidrs）。</summary>
        static bool IsAllowedPriorityDirectException(
            NormalizedLiveRule nr,
            HashSet<string> explicitDirectKeys,
            HashSet<string> dynamicCarriers)
        {
            if (!nr.Proxy.Equals("DIRECT", StringComparison.OrdinalIgnoreCase)) return false;

            switch (nr.Kind)
            {
                case NormalizedRuleKind.Domain:
                    return nr.Payload.Equals(MihomoConfigPatcher.MemorySentinelDomain, StringComparison.OrdinalIgnoreCase) ||
                           nr.Payload.Equals("localhost", StringComparison.OrdinalIgnoreCase);
                case NormalizedRuleKind.DomainSuffix:
                    return nr.Payload.Equals("local", StringComparison.OrdinalIgnoreCase) ||
                           nr.Payload.Equals("lan", StringComparison.OrdinalIgnoreCase);
                case NormalizedRuleKind.IpCidr:
                case NormalizedRuleKind.IpCidr6:
                    string cidr = nr.Payload.Split(',')[0].Trim();
                    return RuleIr.AllowedLoopbackAndLanCidrs.Contains(cidr);
                case NormalizedRuleKind.ProcessName:
                    string norm = ProcessTreeRouter.NormalizeExe(nr.Payload);
                    if (AppCatalog.IsProtectedCarrierExe(norm) || dynamicCarriers.Contains(norm))
                        return true;
                    return explicitDirectKeys.Contains("N:" + norm);
                case NormalizedRuleKind.ProcessPathRegex:
                    return explicitDirectKeys.Contains("P:" + nr.Payload);
                default:
                    return false;
            }
        }

        static string ExpectedPolicyFor(AppRouteRule r, string primaryGroup, StaticChannelVault vault, HashSet<string> liveActiveStaticNames)
        {
            if (!string.IsNullOrWhiteSpace(r.CustomPolicy)) return r.CustomPolicy.Trim();
            if (r.Channel == RouteChannel.Direct) return "DIRECT";
            if (r.Channel == RouteChannel.StaticChannel)
            {
                var ch = vault?.FindById(r.StaticChannelId);
                if (ch != null && ch.IsUsable && liveActiveStaticNames.Contains(ch.ClashProxyName))
                    return ch.ClashProxyName;
                return "REJECT";
            }
            return string.IsNullOrWhiteSpace(primaryGroup) ? "Proxy" : primaryGroup;
        }
    }
}
