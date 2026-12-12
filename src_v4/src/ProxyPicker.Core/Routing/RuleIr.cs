using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Routing
{
    public enum NormalizedRuleKind
    {
        Other = 0,
        Domain = 1,
        DomainSuffix = 2,
        IpCidr = 3,
        IpCidr6 = 4,
        ProcessName = 5,
        ProcessPathRegex = 6,
        AndUdpReject = 7,
        Match = 8
    }

    /// <summary>
    /// 结构化规则中间表示（Rule IR）：
    /// 补丁编译器（MihomoConfigPatcher）与健康核验器（KernelHealthAuditor）共享同一套规范定义、
    /// 回环/LAN 白名单、受保护载体过滤规则与真实 mihomo 驼峰/YAML 连字符双格式归一化解析器。
    /// </summary>
    public sealed class NormalizedLiveRule
    {
        public NormalizedRuleKind Kind { get; set; } = NormalizedRuleKind.Other;
        public string RawType { get; set; } = "";
        public string Payload { get; set; } = "";
        public string Proxy { get; set; } = "";
        /// <summary>对于 AndUdpReject 规则，提取出的目标子条件类型（ProcessName 或 ProcessPathRegex）。</summary>
        public NormalizedRuleKind UdpGuardTargetKind { get; set; } = NormalizedRuleKind.Other;
        /// <summary>对于 AndUdpReject 规则，提取出的进程名或路径正则目标值。</summary>
        public string UdpGuardTargetValue { get; set; } = "";
    }

    public sealed class ManagedRuleSpec
    {
        public NormalizedRuleKind Kind { get; set; }
        public string Target { get; set; } = "";
        public string Policy { get; set; } = "";
        public bool IsPathRule => Kind == NormalizedRuleKind.ProcessPathRegex;

        public string ToMihomoRuleExpression()
        {
            switch (Kind)
            {
                case NormalizedRuleKind.Domain: return "DOMAIN," + Target + "," + Policy;
                case NormalizedRuleKind.DomainSuffix: return "DOMAIN-SUFFIX," + Target + "," + Policy;
                case NormalizedRuleKind.IpCidr: return "IP-CIDR," + Target + "," + Policy + ",no-resolve";
                case NormalizedRuleKind.IpCidr6: return "IP-CIDR6," + Target + "," + Policy + ",no-resolve";
                case NormalizedRuleKind.ProcessName: return "PROCESS-NAME," + Target + "," + Policy;
                case NormalizedRuleKind.ProcessPathRegex: return "PROCESS-PATH-REGEX," + Target + "," + Policy;
                case NormalizedRuleKind.AndUdpReject:
                    string innerKind = Target.StartsWith("P:", StringComparison.Ordinal) ? "PROCESS-PATH-REGEX" : "PROCESS-NAME";
                    string innerVal = Target.Length > 2 ? Target.Substring(2) : Target;
                    return "AND,((NETWORK,UDP),(" + innerKind + "," + innerVal + ")),REJECT";
                case NormalizedRuleKind.Match: return "MATCH," + Policy;
                default: return Target + "," + Policy;
            }
        }
    }

    public static class RuleIr
    {
        /// <summary>唯一本机回环与局域网直连 CIDR 白名单（编译与核验共享）。</summary>
        public static readonly HashSet<string> AllowedLoopbackAndLanCidrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"
        };

        /// <summary>防自环与本机/局域网优先直连基础规则清单（编译端唯一源）。</summary>
        public static readonly string[] LoopbackAndLanProtectionRules =
        {
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,local,DIRECT",
            "DOMAIN-SUFFIX,lan,DIRECT",
            "DOMAIN,localhost,DIRECT",
            "PROCESS-NAME,clash-verge.exe,DIRECT",
            "PROCESS-NAME,clash-verge-rev.exe,DIRECT",
            "PROCESS-NAME,verge-mihomo.exe,DIRECT",
            "PROCESS-NAME,verge-mihomo-alpha.exe,DIRECT",
            "PROCESS-NAME,clash-verge-service.exe,DIRECT",
            "PROCESS-NAME,clash-verge-service-ipc.exe,DIRECT",
            "PROCESS-NAME,mihomo.exe,DIRECT",
            "PROCESS-NAME,mihomo-alpha.exe,DIRECT",
            "PROCESS-NAME,flclash.exe,DIRECT",
            "PROCESS-NAME,flclashcore.exe,DIRECT",
            "PROCESS-NAME,clash-nyanpasu.exe,DIRECT",
            "PROCESS-NAME,v2rayn.exe,DIRECT",
            "PROCESS-NAME,sing-box.exe,DIRECT",
            "PROCESS-NAME,kuaijiasucore.exe,DIRECT",
            "PROCESS-NAME,kuaijiasu.exe,DIRECT",
            "PROCESS-NAME,proxypicker.exe,DIRECT"
        };

        // 结构化提取真实 mihomo（驼峰）与 YAML（连字符）AND 规则中的 (ProcessName|PROCESS-NAME|ProcessPathRegex|PROCESS-PATH-REGEX, <target>)，
        // 使用括号深度计数解析（严禁用 [^)]+ 正则），确保含 (?i) 等内嵌括号的正则表达式 100% 完整提取！
        static readonly Regex RxAndProcAtomHead = new Regex(
            @"\(\s*(ProcessName|PROCESS-NAME|ProcessPathRegex|PROCESS-PATH-REGEX)\s*,\s*",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        static readonly Regex RxAndNetworkUdp = new Regex(
            @"\(\s*Network\s*,\s*udp\s*\)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        static bool TryExtractBalancedAndProcessAtom(string payload, out NormalizedRuleKind targetKind, out string targetValue)
        {
            targetKind = NormalizedRuleKind.Other;
            targetValue = "";
            if (string.IsNullOrEmpty(payload)) return false;

            var m = RxAndProcAtomHead.Match(payload);
            if (!m.Success) return false;

            string kindTok = m.Groups[1].Value;
            int valStart = m.Index + m.Length;
            int depth = 1; // 匹配头部的 '(' 已入栈
            int valEnd = -1;
            for (int i = valStart; i < payload.Length; i++)
            {
                char c = payload[i];
                if (c == '\\' && i + 1 < payload.Length) { i++; continue; }
                if (c == '(') depth++;
                else if (c == ')')
                {
                    depth--;
                    if (depth == 0) { valEnd = i; break; }
                }
            }
            if (valEnd <= valStart) return false;

            targetKind = kindTok.IndexOf("Path", StringComparison.OrdinalIgnoreCase) >= 0
                ? NormalizedRuleKind.ProcessPathRegex
                : NormalizedRuleKind.ProcessName;
            targetValue = payload.Substring(valStart, valEnd - valStart).Trim();
            return !string.IsNullOrEmpty(targetValue);
        }

        /// <summary>统一判定规则条目是否属于受保护代理载体（补丁编译与核验共享同一口径，杜绝自相矛盾）。</summary>
        public static bool IsProtectedCarrierRule(AppRouteRule rule, ISet<string> dynamicCarriers = null)
        {
            if (rule == null) return false;
            if (rule.IsPathRule)
                return AppCatalog.IsProtectedCarrierPathRule(rule.PathRegex);
            string norm = ProcessTreeRouter.NormalizeExe(rule.Exe);
            if (string.IsNullOrEmpty(norm)) return false;
            if (AppCatalog.IsProtectedCarrierExe(norm)) return true;
            return dynamicCarriers != null && dynamicCarriers.Contains(norm);
        }

        /// <summary>统一将 Clash /rules API 返回的任意单条规则反序列化为规范化的 NormalizedLiveRule IR。</summary>
        public static NormalizedLiveRule NormalizeLiveRule(string rawType, string payload, string proxy)
        {
            string t = (rawType ?? "").Trim();
            string p = (payload ?? "").Trim();
            string px = (proxy ?? "").Trim();
            var nr = new NormalizedLiveRule { RawType = t, Payload = p, Proxy = px };

            if (t.Equals("Domain", StringComparison.OrdinalIgnoreCase)) nr.Kind = NormalizedRuleKind.Domain;
            else if (t.Equals("DomainSuffix", StringComparison.OrdinalIgnoreCase) || t.Equals("DOMAIN-SUFFIX", StringComparison.OrdinalIgnoreCase)) nr.Kind = NormalizedRuleKind.DomainSuffix;
            else if (t.Equals("IPCIDR", StringComparison.OrdinalIgnoreCase) || t.Equals("IP-CIDR", StringComparison.OrdinalIgnoreCase)) nr.Kind = NormalizedRuleKind.IpCidr;
            else if (t.Equals("IPCIDR6", StringComparison.OrdinalIgnoreCase) || t.Equals("IP-CIDR6", StringComparison.OrdinalIgnoreCase)) nr.Kind = NormalizedRuleKind.IpCidr6;
            else if (t.Equals("ProcessName", StringComparison.OrdinalIgnoreCase) || t.Equals("PROCESS-NAME", StringComparison.OrdinalIgnoreCase)) nr.Kind = NormalizedRuleKind.ProcessName;
            else if (t.Equals("ProcessPathRegex", StringComparison.OrdinalIgnoreCase) || t.Equals("PROCESS-PATH-REGEX", StringComparison.OrdinalIgnoreCase)) nr.Kind = NormalizedRuleKind.ProcessPathRegex;
            else if (t.Equals("Match", StringComparison.OrdinalIgnoreCase)) nr.Kind = NormalizedRuleKind.Match;
            else if (t.Equals("AND", StringComparison.OrdinalIgnoreCase) &&
                     px.Equals("REJECT", StringComparison.OrdinalIgnoreCase) &&
                     RxAndNetworkUdp.IsMatch(p))
            {
                NormalizedRuleKind targetKind;
                string targetValue;
                if (TryExtractBalancedAndProcessAtom(p, out targetKind, out targetValue))
                {
                    nr.Kind = NormalizedRuleKind.AndUdpReject;
                    nr.UdpGuardTargetKind = targetKind;
                    nr.UdpGuardTargetValue = targetValue;
                }
            }
            return nr;
        }
    }
}
