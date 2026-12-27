using System.Globalization;
using System.Text.RegularExpressions;

namespace ProxyPicker.Core.Routing;

/// <summary>
/// 7.0 全球国家/地区识别器（融合历史 v5 经验证的国旗 Emoji 解码 + IATA 机场码 + 中英文词表 + 实测学习表）。
/// 明确区分“名称推断”与“实测归属”，冲突时由上层严格池显式提示而不盲猜。
/// </summary>
public static class RegionClassifier
{
    private static readonly Dictionary<string, string> DisplayNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["JP"] = "日本", ["US"] = "美国", ["SG"] = "新加坡", ["HK"] = "香港", ["TW"] = "台湾",
        ["KR"] = "韩国", ["GB"] = "英国", ["DE"] = "德国", ["FR"] = "法国", ["NL"] = "荷兰",
        ["CA"] = "加拿大", ["AU"] = "澳大利亚", ["IN"] = "印度", ["MY"] = "马来西亚", ["TH"] = "泰国",
        ["VN"] = "越南", ["PH"] = "菲律宾", ["ID"] = "印尼", ["TR"] = "土耳其", ["RU"] = "俄罗斯",
        ["IT"] = "意大利", ["ES"] = "西班牙", ["CH"] = "瑞士", ["SE"] = "瑞典", ["PL"] = "波兰",
        ["BR"] = "巴西", ["AR"] = "阿根廷", ["MX"] = "墨西哥", ["AE"] = "阿联酋", ["IL"] = "以色列"
    };

    private static readonly (string Code, string[] Keywords)[] KeywordTable =
    {
        ("JP", ["日本", "东京", "大阪", "名古屋", "福冈", "北海道", "tokyo", "osaka", "japan"]),
        ("US", ["美国", "美西", "西美", "美东", "东美", "洛杉矶", "硅谷", "圣何塞", "西雅图", "波特兰", "纽约", "芝加哥", "达拉斯", "凤凰城", "usa", "united states", "los angeles", "san jose", "seattle", "new york"]),
        ("SG", ["新加坡", "狮城", "singapore"]),
        ("HK", ["香港", "hong kong", "hongkong"]),
        ("TW", ["台湾", "台北", "高雄", "taiwan", "taipei"]),
        ("KR", ["韩国", "首尔", "春川", "korea", "seoul"]),
        ("GB", ["英国", "伦敦", "britain", "london", "england"]),
        ("DE", ["德国", "法兰克福", "germany", "frankfurt"]),
        ("FR", ["法国", "巴黎", "france", "paris"]),
        ("NL", ["荷兰", "阿姆斯特丹", "netherlands", "amsterdam"]),
        ("CA", ["加拿大", "多伦多", "温哥华", "canada", "toronto", "vancouver"]),
        ("AU", ["澳大利亚", "澳洲", "悉尼", "墨尔本", "australia", "sydney"]),
        ("MY", ["马来西亚", "马来", "吉隆坡", "malaysia"]),
        ("IN", ["印度", "孟买", "india", "mumbai"]),
        ("TR", ["土耳其", "伊斯坦布尔", "turkey"])
    };

    private static readonly Dictionary<string, string> IataCodeMap = new(StringComparer.OrdinalIgnoreCase)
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

    private static readonly Regex RxShortCodeToken = new(@"(?<![A-Za-z0-9])([A-Za-z]{2,3})(?![A-Za-z0-9])", RegexOptions.Compiled);
    private static readonly Regex RxTrafficUnit = new(@"(?i)\b\d+\s*(gb|mb|tb|kb)\b", RegexOptions.Compiled);
    private static readonly Regex RxInfoBannerNode = new(
        @"(剩余流量|距离下次重置|套餐到期|到期时间|流量重置|节点超时请|请.*更新订阅|官网[:：\s]|网址[:：\s]|最新地址|订阅到期|Traffic\s*:|Expire\s*:)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>识别订阅顶部用于显示剩余流量、到期时间或官网公告的占位假节点，防止其抢占默认选点或参与自动换线。</summary>
    public static bool IsInformationalBannerNode(string? nodeName) =>
        !string.IsNullOrWhiteSpace(nodeName) && RxInfoBannerNode.IsMatch(nodeName);

    public static string NormalizeCode(string? raw)
    {
        var s = (raw ?? "").Trim().ToUpperInvariant();
        if (s == "UK") return "GB";
        if (s is "ANY" or "SAME") return s;
        if (s.Length == 2 && char.IsLetter(s[0]) && char.IsLetter(s[1])) return s;
        foreach (var kv in DisplayNames)
        {
            if (string.Equals(kv.Value, raw?.Trim(), StringComparison.OrdinalIgnoreCase))
                return kv.Key;
        }
        return "";
    }

    public static string GetDisplayName(string? code)
    {
        var c = NormalizeCode(code);
        if (string.IsNullOrEmpty(c)) return "未知地区";
        if (c == "ANY") return "不限地区";
        if (c == "SAME") return "当前地区";
        if (DisplayNames.TryGetValue(c, out var zh)) return zh;
        try { return new RegionInfo(c).DisplayName; }
        catch { return c; }
    }

    public static string InferFromNodeName(string? nodeName)
    {
        if (string.IsNullOrWhiteSpace(nodeName)) return "";

        // 1. 国旗 Emoji Regional Indicator 解码
        string flag = TryDecodeFlagEmoji(nodeName);
        if (!string.IsNullOrEmpty(flag)) return flag;

        // 2. 剔除 100GB / 500MB 等流量单位避免 GB 误判英国
        string clean = RxTrafficUnit.Replace(nodeName, " ");

        // 3. 中英文长关键词匹配
        foreach (var (code, keywords) in KeywordTable)
        {
            foreach (var kw in keywords)
            {
                if (clean.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0)
                    return code;
            }
        }

        // 4. 词边界 2 字母国码或 3 字母 IATA 码
        foreach (Match m in RxShortCodeToken.Matches(clean))
        {
            string tok = m.Groups[1].Value.ToUpperInvariant();
            if (tok.Length == 3)
            {
                if (IataCodeMap.TryGetValue(tok, out var iata)) return iata;
                continue;
            }
            if (tok == "UK") return "GB";
            if (DisplayNames.ContainsKey(tok)) return tok;
        }
        return "";
    }

    private static string TryDecodeFlagEmoji(string text)
    {
        var enumerator = StringInfo.GetTextElementEnumerator(text);
        while (enumerator.MoveNext())
        {
            var elem = enumerator.GetTextElement();
            if (elem.Length == 4 && char.IsSurrogatePair(elem[0], elem[1]) && char.IsSurrogatePair(elem[2], elem[3]))
            {
                int cp1 = char.ConvertToUtf32(elem[0], elem[1]);
                int cp2 = char.ConvertToUtf32(elem[2], elem[3]);
                if (cp1 is >= 0x1F1E6 and <= 0x1F1FF && cp2 is >= 0x1F1E6 and <= 0x1F1FF)
                {
                    char c1 = (char)('A' + (cp1 - 0x1F1E6));
                    char c2 = (char)('A' + (cp2 - 0x1F1E6));
                    var code = new string([c1, c2]);
                    return code == "UK" ? "GB" : code;
                }
            }
        }
        return "";
    }
}
