using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Connectivity
{
    /// <summary>
    /// v4.0 地区识别、锁定国家过滤、全外网多目标连通性矩阵与智能选线策略。
    /// 彻底杜绝只 ping 通 Google 就把打不开 ChatGPT / Gemini / GitHub 的节点切给用户。
    /// </summary>
    public static class RegionAndConnectivityPolicy
    {
        static readonly Dictionary<string, string> RegionDisplayNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["JP"] = "日本", ["US"] = "美国", ["SG"] = "新加坡", ["HK"] = "香港", ["TW"] = "台湾",
            ["KR"] = "韩国", ["GB"] = "英国", ["DE"] = "德国", ["FR"] = "法国", ["NL"] = "荷兰",
            ["CA"] = "加拿大", ["AU"] = "澳大利亚", ["IN"] = "印度", ["MY"] = "马来西亚", ["TH"] = "泰国",
            ["VN"] = "越南", ["PH"] = "菲律宾", ["ID"] = "印尼", ["TR"] = "土耳其", ["RU"] = "俄罗斯",
            ["IT"] = "意大利", ["ES"] = "西班牙", ["CH"] = "瑞士", ["SE"] = "瑞典", ["PL"] = "波兰",
            ["BR"] = "巴西", ["AR"] = "阿根廷", ["MX"] = "墨西哥", ["AE"] = "阿联酋", ["IL"] = "以色列"
        };

        static readonly Tuple<string, string[]>[] KeywordTable =
        {
            Tuple.Create("JP", new[] { "日本", "东京", "大阪", "名古屋", "福冈", "北海道", "tokyo", "osaka", "japan", "jp" }),
            Tuple.Create("US", new[] { "美国", "美西", "西美", "美东", "东美", "洛杉矶", "硅谷", "圣何塞", "西雅图", "波特兰", "纽约", "芝加哥", "达拉斯", "凤凰城", "usa", "united states", "los angeles", "san jose", "seattle", "new york", "us" }),
            Tuple.Create("SG", new[] { "新加坡", "狮城", "singapore", "sg" }),
            Tuple.Create("HK", new[] { "香港", "hong kong", "hongkong", "hk" }),
            Tuple.Create("TW", new[] { "台湾", "台北", "高雄", "taiwan", "taipei", "tw" }),
            Tuple.Create("KR", new[] { "韩国", "首尔", "春川", "korea", "seoul", "kr" }),
            Tuple.Create("GB", new[] { "英国", "伦敦", "uk", "britain", "london", "england", "gb" }),
            Tuple.Create("DE", new[] { "德国", "法兰克福", "germany", "frankfurt", "de" }),
            Tuple.Create("FR", new[] { "法国", "巴黎", "france", "paris", "fr" }),
            Tuple.Create("NL", new[] { "荷兰", "阿姆斯特丹", "netherlands", "amsterdam", "nl" }),
            Tuple.Create("CA", new[] { "加拿大", "多伦多", "温哥华", "canada", "toronto", "vancouver", "ca" }),
            Tuple.Create("AU", new[] { "澳大利亚", "澳洲", "悉尼", "墨尔本", "australia", "sydney", "au" }),
            Tuple.Create("MY", new[] { "马来西亚", "马来", "吉隆坡", "malaysia", "my" }),
            Tuple.Create("IN", new[] { "印度", "孟买", "india", "mumbai", "in" }),
            Tuple.Create("TR", new[] { "土耳其", "伊斯坦布尔", "turkey", "tr" })
        };

        /// <summary>严格词边界匹配的 3 字母 IATA 机场码（仅当独立词出现时生效，避免 Fiber/Business/Infra 子串误判）。</summary>
        static readonly Dictionary<string, string> IataCodeMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["NRT"] = "JP", ["HND"] = "JP", ["TYO"] = "JP", ["KIX"] = "JP",
            ["LAX"] = "US", ["SJC"] = "US", ["SFO"] = "US", ["SEA"] = "US", ["ORD"] = "US", ["DFW"] = "US", ["JFK"] = "US", ["IAD"] = "US", ["MIA"] = "US",
            ["SGP"] = "SG", ["SIN"] = "SG",
            ["HKG"] = "HK",
            ["TPE"] = "TW", ["KHH"] = "TW",
            ["ICN"] = "KR", ["SEL"] = "KR",
            ["LHR"] = "GB", ["LON"] = "GB",
            ["FRA"] = "DE", ["BER"] = "DE",
            ["CDG"] = "FR",
            ["AMS"] = "NL",
            ["YYZ"] = "CA", ["YVR"] = "CA",
            ["SYD"] = "AU", ["MEL"] = "AU",
            ["KUL"] = "MY",
            ["BOM"] = "IN",
            ["IST"] = "TR"
        };

        static readonly Regex RxShortCodeToken = new Regex(@"(?<![A-Za-z0-9])([A-Za-z]{2,3})(?![A-Za-z0-9])", RegexOptions.Compiled);
        static readonly Regex RxTrafficUnit = new Regex(@"(?i)\b\d+\s*(gb|mb|tb|kb)\b", RegexOptions.Compiled);

        /// <summary>返回连通性测试预设的中文展示名称。</summary>
        public static string PresetDisplayName(ProbePresetKind preset)
        {
            switch (preset)
            {
                case ProbePresetKind.Developer: return "开发协作";
                case ProbePresetKind.AiServices: return "AI 服务预设";
                case ProbePresetKind.Custom: return "自定义目标";
                default: return "通用办公（默认）";
            }
        }

        /// <summary>解析自定义测试目标字符串列表（每行支持 "显示名|https://..." 或纯 URL，仅允许 http/https）。</summary>
        public static List<ConnectivityProbeTarget> ParseCustomProbeTargets(IEnumerable<string> rawLines)
        {
            var list = new List<ConnectivityProbeTarget>();
            int idx = 1;
            foreach (var raw in rawLines ?? Enumerable.Empty<string>())
            {
                string line = (raw ?? "").Trim();
                if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
                string name = "";
                string url = line;
                int bar = line.IndexOf('|');
                if (bar > 0)
                {
                    name = line.Substring(0, bar).Trim();
                    url = line.Substring(bar + 1).Trim();
                }
                Uri uri;
                if (!Uri.TryCreate(url, UriKind.Absolute, out uri)) continue;
                if (!uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
                    !uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)) continue;
                if (string.IsNullOrWhiteSpace(name)) name = uri.Host;
                list.Add(new ConnectivityProbeTarget
                {
                    Id = "custom_" + idx++,
                    DisplayName = name,
                    Url = uri.AbsoluteUri,
                    Required = true
                });
                if (list.Count >= 12) break;
            }
            return list;
        }

        /// <summary>按用户选定的业务测试预设生成目标集合（默认通用办公，不再绑定特定 AI 业务或应用进程名）。</summary>
        public static List<ConnectivityProbeTarget> BuildProbeTargets(ProbePresetKind preset, IEnumerable<string> customTargets = null)
        {
            switch (preset)
            {
                case ProbePresetKind.Developer:
                    return new List<ConnectivityProbeTarget>
                    {
                        new ConnectivityProbeTarget { Id = "github", DisplayName = "GitHub API", Url = "https://api.github.com/", Required = true },
                        new ConnectivityProbeTarget { Id = "npm", DisplayName = "npm Registry", Url = "https://registry.npmjs.org/", Required = true },
                        new ConnectivityProbeTarget { Id = "google", DisplayName = "Google 连通性", Url = "https://www.gstatic.com/generate_204", Required = true }
                    };
                case ProbePresetKind.AiServices:
                    return new List<ConnectivityProbeTarget>
                    {
                        new ConnectivityProbeTarget { Id = "google", DisplayName = "Google", Url = "https://www.gstatic.com/generate_204", Required = true },
                        new ConnectivityProbeTarget { Id = "chatgpt", DisplayName = "ChatGPT", Url = "https://chatgpt.com/", Required = true },
                        new ConnectivityProbeTarget { Id = "openai_api", DisplayName = "OpenAI API", Url = "https://api.openai.com/", Required = true },
                        new ConnectivityProbeTarget { Id = "gemini", DisplayName = "Gemini", Url = "https://gemini.google.com/", Required = true },
                        new ConnectivityProbeTarget { Id = "claude", DisplayName = "Claude API", Url = "https://api.anthropic.com/", Required = true },
                        new ConnectivityProbeTarget { Id = "github", DisplayName = "GitHub", Url = "https://api.github.com/", Required = true }
                    };
                case ProbePresetKind.Custom:
                    var custom = ParseCustomProbeTargets(customTargets);
                    if (custom.Count > 0) return custom;
                    goto default;
                default:
                    return new List<ConnectivityProbeTarget>
                    {
                        new ConnectivityProbeTarget { Id = "google", DisplayName = "Google 连通性", Url = "https://www.gstatic.com/generate_204", Required = true },
                        new ConnectivityProbeTarget { Id = "cloudflare", DisplayName = "Cloudflare 连通性", Url = "https://cp.cloudflare.com/generate_204", Required = true },
                        new ConnectivityProbeTarget { Id = "microsoft", DisplayName = "Microsoft 连通性", Url = "https://www.msftconnecttest.com/connecttest.txt", Required = true }
                    };
            }
        }

        /// <summary>后台或快速测速目标集：严格依据用户选择的业务预设取前 2 项代表目标，绝不按浏览器或软件进程名猜测业务。</summary>
        public static List<ConnectivityProbeTarget> BuildFastFailoverTargets(ProbePresetKind preset, IEnumerable<string> customTargets = null)
        {
            var all = BuildProbeTargets(preset, customTargets);
            return all.Take(2).ToList();
        }

        /// <summary>向后兼容重载：不再按 savedRules 中的应用名/浏览器名绑定特定业务探测，统一返回默认通用办公预设。</summary>
        public static List<ConnectivityProbeTarget> BuildProbeTargets(IEnumerable<AppRouteRule> savedRules = null)
        {
            return BuildProbeTargets(ProbePresetKind.GeneralOffice, null);
        }

        /// <summary>向后兼容重载：不再按 chrome.exe 等浏览器进程名推断 ChatGPT 业务，统一返回默认通用办公轻量探测集。</summary>
        public static List<ConnectivityProbeTarget> BuildFastFailoverTargets(IEnumerable<AppRouteRule> savedRules = null)
        {
            return BuildFastFailoverTargets(ProbePresetKind.GeneralOffice, null);
        }

        public static string NormalizeFailoverRegion(string pref)
        {
            string s = (pref ?? "").Trim().ToUpperInvariant();
            if (s.Length == 0 || s == "SAME") return "SAME";
            if (s == "ANY") return "ANY";
            if (s == "UK") return "GB";
            if (s.Length == 2 && char.IsLetter(s[0]) && char.IsLetter(s[1])) return s;
            return "SAME";
        }

        public static string RegionDisplayName(string code)
        {
            string c = (code ?? "").Trim().ToUpperInvariant();
            if (c == "SAME") return "当前国家";
            if (c == "ANY") return "不限国家";
            string zh;
            if (RegionDisplayNames.TryGetValue(c, out zh)) return zh;
            if (c.Length == 2)
            {
                try { return new RegionInfo(c).DisplayName; }
                catch (ArgumentException) { return c; }
            }
            return string.IsNullOrEmpty(c) ? "未知" : c;
        }

        /// <summary>识别节点归属两位 ISO 国码：优先已实测学习表 → 全球国旗 Emoji 解码 → 中文/英文地名关键词。</summary>
        public static string ParseRegionCode(string nodeName, IDictionary<string, string> learnedRegions = null)
        {
            if (string.IsNullOrWhiteSpace(nodeName)) return "";
            string learned;
            if (learnedRegions != null && learnedRegions.TryGetValue(nodeName, out learned) && !string.IsNullOrWhiteSpace(learned))
                return NormalizeRegionCode(learned);

            // 1. 全球国旗 Emoji 数学解码（Regional Indicator U+1F1E6..U+1F1FF）
            string flag = TryDecodeFlagEmoji(nodeName);
            if (!string.IsNullOrEmpty(flag)) return flag;

            // 2. 去掉 100GB / 500MB 等流量单位避免把 GB 误判为英国
            string clean = RxTrafficUnit.Replace(nodeName, " ");

            // 3. 中文与多字母长关键词优先匹配（仅跳过两位纯 ASCII 码留给下面的词边界匹配，避免把中文「西美」「日本」跳过）
            foreach (var row in KeywordTable)
            {
                foreach (var kw in row.Item2)
                {
                    if (kw.Length <= 2 && kw.All(c => c < 128)) continue;
                    if (clean.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0)
                        return row.Item1;
                }
            }

            // 4. 独立两位国别码（JP/US/SG）或三位 IATA 机场码（NRT/LAX/HKG/SIN）
            foreach (Match m in RxShortCodeToken.Matches(clean))
            {
                string tok = m.Groups[1].Value.ToUpperInvariant();
                if (tok.Length == 3)
                {
                    string iataCode;
                    if (IataCodeMap.TryGetValue(tok, out iataCode)) return iataCode;
                    continue;
                }
                if (tok == "UK") return "GB";
                if (RegionDisplayNames.ContainsKey(tok)) return tok;
            }
            return "";
        }

        /// <summary>按「锁定国家（防跨国封号）」筛选允许切换的候选节点。</summary>
        public static List<string> FilterNodesByRegionLock(
            IEnumerable<string> allPhysicalNodes,
            string regionPref,
            string currentOutboundNode,
            bool excludeCurrent,
            out string effectiveCode,
            out string effectiveLabel,
            IDictionary<string, string> learnedRegions = null)
        {
            var list = (allPhysicalNodes ?? Enumerable.Empty<string>()).Where(n => !string.IsNullOrWhiteSpace(n)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            string norm = NormalizeFailoverRegion(regionPref);
            if (norm == "ANY")
            {
                effectiveCode = "ANY";
                effectiveLabel = "不限国家";
                return excludeCurrent
                    ? list.Where(n => !string.Equals(n, currentOutboundNode, StringComparison.OrdinalIgnoreCase)).ToList()
                    : list;
            }

            string targetCode = norm == "SAME" ? ParseRegionCode(currentOutboundNode, learnedRegions) : norm;
            if (string.IsNullOrEmpty(targetCode))
            {
                effectiveCode = "";
                effectiveLabel = "当前国家（未识别）";
                return new List<string>();
            }

            effectiveCode = targetCode;
            effectiveLabel = RegionDisplayName(targetCode);
            return list.Where(n =>
            {
                if (excludeCurrent && string.Equals(n, currentOutboundNode, StringComparison.OrdinalIgnoreCase))
                    return false;
                return string.Equals(ParseRegionCode(n, learnedRegions), targetCode, StringComparison.OrdinalIgnoreCase);
            }).ToList();
        }

        /// <summary>统计所有物理节点的可用国家列表（供界面锁定国家下拉框展示）。</summary>
        public static List<Tuple<string, string, int>> ExtractAvailableRegions(
            IEnumerable<string> nodeNames,
            IDictionary<string, string> learnedRegions = null)
        {
            var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var n in nodeNames ?? Enumerable.Empty<string>())
            {
                string code = ParseRegionCode(n, learnedRegions);
                if (string.IsNullOrEmpty(code)) continue;
                int c;
                counts.TryGetValue(code, out c);
                counts[code] = c + 1;
            }
            return counts
                .OrderByDescending(kv => kv.Value)
                .ThenBy(kv => RegionDisplayName(kv.Key), StringComparer.Ordinal)
                .Select(kv => Tuple.Create(kv.Key, RegionDisplayName(kv.Key), kv.Value))
                .ToList();
        }

        /// <summary>
        /// 从已测试候选结果中选出可用节点（通用客观排序，不偏袒特定厂商服务）：
        /// 第一优先级：所选测试目标全部通过；
        /// 第二优先级：通过的目标数量最多；
        /// 第三优先级：平均延迟最低。
        /// </summary>
        public static ChannelConnectivityReport PickBestCandidate(IEnumerable<ChannelConnectivityReport> reports)
        {
            if (reports == null) return null;
            return reports
                .Where(r => r != null && r.PassedCount > 0)
                .OrderByDescending(r => r.AllPassed)
                .ThenByDescending(r => r.PassedCount)
                .ThenBy(r => r.AverageDelayMs > 0 ? r.AverageDelayMs : int.MaxValue)
                .FirstOrDefault();
        }

        /// <summary>一步粘贴解析卖家发来的固定 IP 字符串（支持 socks5://user:pass@ip:port、http://...、ip:port:user:pass、ip:port）。</summary>
        public static bool TryParseQuickStaticEndpoint(string rawInput, out StaticChannelProfile parsed, out string error)
        {
            parsed = null;
            error = "";
            string s = (rawInput ?? "").Trim();
            if (string.IsNullOrEmpty(s)) { error = "请先粘贴固定 IP 链接或地址"; return false; }

            string proto = "socks5";
            string host = "";
            int port = 0;
            string user = "";
            string pass = "";

            if (s.Contains("://"))
            {
                Uri uri;
                if (!Uri.TryCreate(s, UriKind.Absolute, out uri) || string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0)
                {
                    error = "链接格式无法识别，请检查端口与格式";
                    return false;
                }
                proto = uri.Scheme.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? "http" : "socks5";
                host = uri.Host;
                port = uri.Port;
                if (!string.IsNullOrEmpty(uri.UserInfo))
                {
                    int sep = uri.UserInfo.IndexOf(':');
                    if (sep >= 0)
                    {
                        user = Uri.UnescapeDataString(uri.UserInfo.Substring(0, sep));
                        pass = Uri.UnescapeDataString(uri.UserInfo.Substring(sep + 1));
                    }
                    else user = Uri.UnescapeDataString(uri.UserInfo);
                }
            }
            else
            {
                // 支持 ip:port:user:pass 或 ip:port@user:pass 或 ip:port
                string[] parts = s.Split(':');
                if (parts.Length == 2 && int.TryParse(parts[1].Trim(), out port))
                {
                    host = parts[0].Trim();
                }
                else if (parts.Length >= 4 && int.TryParse(parts[1].Trim(), out port))
                {
                    host = parts[0].Trim();
                    user = parts[2].Trim();
                    pass = string.Join(":", parts.Skip(3)).Trim();
                }
                else
                {
                    error = "支持格式：socks5://账号:密码@IP:端口 或 IP:端口:账号:密码";
                    return false;
                }
            }

            if (string.IsNullOrWhiteSpace(host) || port <= 0 || port > 65535)
            {
                error = "IP 地址或端口无效（端口应在 1-65535 之间）";
                return false;
            }

            parsed = new StaticChannelProfile
            {
                Enabled = true,
                Protocol = proto,
                Host = host,
                Port = port,
                Username = user,
                Password = pass,
                HopMode = StaticHopMode.Auto,
                AllowUdp = false
            };
            return true;
        }

        static string NormalizeRegionCode(string code)
        {
            string c = (code ?? "").Trim().ToUpperInvariant();
            if (c == "UK") return "GB";
            return c.Length == 2 && char.IsLetter(c[0]) && char.IsLetter(c[1]) ? c : "";
        }

        static string TryDecodeFlagEmoji(string text)
        {
            for (int i = 0; i < text.Length - 3; i++)
            {
                if (!char.IsHighSurrogate(text[i]) || !char.IsLowSurrogate(text[i + 1])) continue;
                int cp1 = char.ConvertToUtf32(text[i], text[i + 1]);
                if (cp1 < 0x1F1E6 || cp1 > 0x1F1FF) continue;
                if (i + 3 >= text.Length || !char.IsHighSurrogate(text[i + 2]) || !char.IsLowSurrogate(text[i + 3])) continue;
                int cp2 = char.ConvertToUtf32(text[i + 2], text[i + 3]);
                if (cp2 < 0x1F1E6 || cp2 > 0x1F1FF) continue;
                char c1 = (char)('A' + (cp1 - 0x1F1E6));
                char c2 = (char)('A' + (cp2 - 0x1F1E6));
                return new string(new[] { c1, c2 });
            }
            return "";
        }
    }
}
