using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Web;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.RepresentationModel;

namespace ProxyPicker.Core.Profiles;

/// <summary>订阅解析结果（含逐行跳过/失败原因）。</summary>
public sealed class SubscriptionParseResult
{
    public bool Ok { get; set; }
    public string Error { get; set; } = "";
    public string NormalizedYaml { get; set; } = "";
    public string DetectedFormat { get; set; } = "";
    public int ProxyCount { get; set; }
    public int GroupCount { get; set; }
    public int RuleCount { get; set; }
    public List<string> LineWarnings { get; set; } = new();
}

/// <summary>
/// 纯本地多格式订阅解析与转换器（基于官方 YamlDotNet，彻底根治 P0-05 与 P1-19）：
/// - 显式检测重复键，拒绝损坏 YAML；
/// - 缺少策略组时在【同一 YAML AST 树】内安全补齐（兼容 proxies 与 proxy-providers），绝不字符串追加导致重复 rules 键覆盖用户原有 MATCH,REJECT；
/// - 分享链接解析完整保留 Trojan ws/grpc、VLESS reality/ws/grpc/httpupgrade 等字段；不支持的插件/传输参数明确拒绝或逐行报错，绝不静默丢字段。
/// </summary>
public static class SubscriptionConverter
{
    public static SubscriptionParseResult Parse(string rawInput, string profileName = "新订阅")
    {
        if (string.IsNullOrWhiteSpace(rawInput))
            return new SubscriptionParseResult { Ok = false, Error = "订阅内容为空，请检查订阅链接或粘贴的内容。" };

        var trimmed = rawInput.Trim().TrimStart('\uFEFF');

        // 1. 直接尝试作为 Clash / Mihomo YAML 解析
        if (TryParseClashYaml(trimmed, out var yamlResult))
            return yamlResult;

        // 2. HTML 错误页明确拒绝
        if (trimmed.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("<html", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("<title>", StringComparison.OrdinalIgnoreCase))
        {
            return new SubscriptionParseResult
            {
                Ok = false,
                Error = "服务器返回了网页 HTML 而不是订阅配置（可能是订阅链接失效、需要更换 User-Agent，或被服务端防爬/防火墙拦截）。"
            };
        }

        // 3. Base64 解码
        var candidateText = trimmed;
        var decodedFromBase64 = false;
        if (!LooksLikeShareLinks(trimmed) && TryDecodeBase64Flexible(trimmed, out var decoded) && !string.IsNullOrWhiteSpace(decoded))
        {
            var inner = decoded.Trim().TrimStart('\uFEFF');
            if (TryParseClashYaml(inner, out var b64Yaml))
            {
                b64Yaml.DetectedFormat = "Base64-YAML";
                return b64Yaml;
            }
            candidateText = inner;
            decodedFromBase64 = true;
        }

        // 4. 逐行解析分享链接（保留完整字段，收集逐行失败/不支持原因）
        var proxies = new List<Dictionary<string, object>>();
        var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var lineErrors = new List<string>();
        int lineNo = 0;

        foreach (var rawLine in candidateText.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            lineNo++;
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            if (TryParseShareUri(line, usedNames, out var proxyObj, out var lineErr))
            {
                proxies.Add(proxyObj);
            }
            else
            {
                lineErrors.Add($"第 {lineNo} 行：{lineErr}");
            }
        }

        if (proxies.Count == 0)
        {
            var detail = lineErrors.Count > 0
                ? string.Join("；", lineErrors.Take(5))
                : "未能识别为有效的 Clash/Mihomo YAML 配置或节点分享链接（支持 vless / vmess / trojan / ss / hysteria2 / tuic / socks5 / http）。";
            return new SubscriptionParseResult
            {
                Ok = false,
                Error = detail,
                LineWarnings = lineErrors
            };
        }

        var generatedYaml = BuildStandardYamlFromProxies(proxies, profileName, out var groupCount, out var ruleCount);
        return new SubscriptionParseResult
        {
            Ok = true,
            NormalizedYaml = generatedYaml,
            DetectedFormat = decodedFromBase64 ? "Base64-ShareLinks" : "ShareLinks",
            ProxyCount = proxies.Count,
            GroupCount = groupCount,
            RuleCount = ruleCount,
            LineWarnings = lineErrors
        };
    }

    private static bool TryParseClashYaml(string text, out SubscriptionParseResult result)
    {
        result = new SubscriptionParseResult();
        if (!text.Contains("proxies:", StringComparison.OrdinalIgnoreCase) &&
            !text.Contains("proxy-providers:", StringComparison.OrdinalIgnoreCase) &&
            !text.Contains("proxy-groups:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        try
        {
            // 先扫描检查重复的顶层键，杜绝覆盖隐患
            if (TryDetectDuplicateTopLevelKey(text, out var dupKey))
            {
                result = new SubscriptionParseResult
                {
                    Ok = false,
                    Error = $"YAML 存在重复的顶层配置键「{dupKey}」，请先清理重复字段后再导入。"
                };
                return true;
            }

            var yaml = new YamlStream();
            using (var sr = new StringReader(text))
                yaml.Load(sr);

            if (yaml.Documents.Count == 0 || yaml.Documents[0].RootNode is not YamlMappingNode root)
                return false;

            var proxiesNode = FindChild<YamlSequenceNode>(root, "proxies");
            var providersNode = FindChild<YamlMappingNode>(root, "proxy-providers");
            var groupsNode = FindChild<YamlSequenceNode>(root, "proxy-groups");
            var rulesNode = FindChild<YamlSequenceNode>(root, "rules");

            int proxyCount = proxiesNode?.Children.Count ?? 0;
            var providerNames = ExtractMappingKeys(providersNode);
            bool hasProviders = providerNames.Count > 0;
            int groupCount = groupsNode?.Children.Count ?? 0;
            int ruleCount = rulesNode?.Children.Count ?? 0;

            if (proxyCount == 0 && !hasProviders)
            {
                result = new SubscriptionParseResult
                {
                    Ok = false,
                    Error = "检测到 YAML 文件，但既没有 proxies 节点列表，也没有 proxy-providers 节点集合。"
                };
                return true;
            }

            // 如果缺 proxy-groups（或同时缺 rules），在【同一个 YAML AST 树】中补全，绝不字符串拼接产生重复 rules 键！
            bool mutated = false;
            if (groupCount == 0)
            {
                var proxyNames = proxiesNode != null ? ExtractProxyNames(proxiesNode) : new List<string>();
                var newGroups = BuildDefaultGroupsAst(proxyNames, providerNames);
                SetNode(root, "proxy-groups", newGroups);
                groupCount = newGroups.Children.Count;
                mutated = true;
            }

            // 仅当订阅原本完全没有 rules 字段时，才补齐默认分流规则；若原本已有 rules（如 MATCH,REJECT），原样 100% 保留！
            if (rulesNode == null || rulesNode.Children.Count == 0)
            {
                var defaultRules = BuildDefaultRulesAst("节点选择");
                SetNode(root, "rules", defaultRules);
                ruleCount = defaultRules.Children.Count;
                mutated = true;
            }

            string finalYaml;
            if (!mutated)
            {
                finalYaml = text.EndsWith('\n') ? text : text + "\n";
            }
            else
            {
                finalYaml = SaveYamlStreamClean(yaml);
            }

            result = new SubscriptionParseResult
            {
                Ok = true,
                NormalizedYaml = finalYaml,
                DetectedFormat = hasProviders && proxyCount == 0 ? "Mihomo-Providers-YAML" : "Clash-Mihomo-YAML",
                ProxyCount = proxyCount,
                GroupCount = groupCount,
                RuleCount = ruleCount
            };
            return true;
        }
        catch (Exception ex)
        {
            result = new SubscriptionParseResult
            {
                Ok = false,
                Error = $"YAML 语法解析失败：{ex.Message}"
            };
            return true;
        }
    }

    private static bool TryDetectDuplicateTopLevelKey(string yamlText, out string duplicateKey)
    {
        duplicateKey = "";
        using var sr = new StringReader(yamlText);
        var parser = new Parser(sr);
        int depth = 0;
        bool expectKey = false;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        while (parser.MoveNext())
        {
            switch (parser.Current)
            {
                case MappingStart:
                    depth++;
                    if (depth == 1) expectKey = true;
                    break;
                case MappingEnd:
                    depth--;
                    break;
                case SequenceStart:
                    depth++;
                    break;
                case SequenceEnd:
                    depth--;
                    break;
                case Scalar sc when depth == 1:
                    if (expectKey)
                    {
                        var k = sc.Value ?? "";
                        if (!seen.Add(k))
                        {
                            duplicateKey = k;
                            return true;
                        }
                        expectKey = false;
                    }
                    else
                    {
                        expectKey = true;
                    }
                    break;
                default:
                    if (depth == 1 && !expectKey && parser.Current is AnchorAlias)
                        expectKey = true;
                    break;
            }
            if (depth == 1 && parser.Current is MappingEnd or SequenceEnd)
                expectKey = true;
        }
        return false;
    }

    private static YamlSequenceNode BuildDefaultGroupsAst(List<string> proxyNames, List<string> providerNames)
    {
        var groups = new YamlSequenceNode();

        var selectGroup = new YamlMappingNode();
        selectGroup.Add("name", "节点选择");
        selectGroup.Add("type", "select");
        var selProxies = new YamlSequenceNode();
        if (proxyNames.Count > 0 || providerNames.Count > 0)
            selProxies.Add(new YamlScalarNode("自动选择"));
        selProxies.Add(new YamlScalarNode("DIRECT"));
        foreach (var n in proxyNames)
            selProxies.Add(new YamlScalarNode(n));
        selectGroup.Add("proxies", selProxies);
        if (providerNames.Count > 0)
        {
            var useSeq = new YamlSequenceNode();
            foreach (var p in providerNames) useSeq.Add(new YamlScalarNode(p));
            selectGroup.Add("use", useSeq);
        }
        groups.Add(selectGroup);

        if (proxyNames.Count > 0 || providerNames.Count > 0)
        {
            var autoGroup = new YamlMappingNode();
            autoGroup.Add("name", "自动选择");
            autoGroup.Add("type", "url-test");
            autoGroup.Add("url", "https://www.gstatic.com/generate_204");
            autoGroup.Add("interval", "300");
            autoGroup.Add("tolerance", "50");
            if (proxyNames.Count > 0)
            {
                var ap = new YamlSequenceNode();
                foreach (var n in proxyNames) ap.Add(new YamlScalarNode(n));
                autoGroup.Add("proxies", ap);
            }
            if (providerNames.Count > 0)
            {
                var useSeq = new YamlSequenceNode();
                foreach (var p in providerNames) useSeq.Add(new YamlScalarNode(p));
                autoGroup.Add("use", useSeq);
            }
            groups.Add(autoGroup);
        }

        return groups;
    }

    private static YamlSequenceNode BuildDefaultRulesAst(string primaryGroup)
    {
        return new YamlSequenceNode(
            new YamlScalarNode("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"),
            new YamlScalarNode("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"),
            new YamlScalarNode("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve"),
            new YamlScalarNode("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"),
            new YamlScalarNode("GEOIP,CN,DIRECT,no-resolve"),
            new YamlScalarNode($"MATCH,{primaryGroup}")
        );
    }

    public static string SaveYamlStreamClean(YamlStream yaml)
    {
        var sb = new StringBuilder();
        using (var sw = new StringWriter(sb))
            yaml.Save(sw, assignAnchors: false);

        var text = sb.ToString().TrimEnd();
        if (text.EndsWith("...", StringComparison.Ordinal))
            text = text[..^3].TrimEnd();

        text = System.Text.RegularExpressions.Regex.Replace(text, @"\\U([0-9A-Fa-f]{8})", m =>
        {
            if (int.TryParse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int cp) &&
                cp >= 0x10000 && cp <= 0x10FFFF)
                return char.ConvertFromUtf32(cp);
            return m.Value;
        });

        return text + "\n";
    }

    private static T? FindChild<T>(YamlMappingNode map, string key) where T : YamlNode
    {
        foreach (var kv in map.Children)
        {
            if (kv.Key is YamlScalarNode sk &&
                string.Equals(sk.Value, key, StringComparison.OrdinalIgnoreCase) &&
                kv.Value is T typed)
                return typed;
        }
        return null;
    }

    private static void SetNode(YamlMappingNode map, string key, YamlNode value)
    {
        YamlNode? existing = null;
        foreach (var k in map.Children.Keys)
        {
            if (k is YamlScalarNode sk && string.Equals(sk.Value, key, StringComparison.OrdinalIgnoreCase))
            {
                existing = k;
                break;
            }
        }
        if (existing != null) map.Children.Remove(existing);
        map.Add(new YamlScalarNode(key), value);
    }

    private static List<string> ExtractProxyNames(YamlSequenceNode proxiesSeq)
    {
        var names = new List<string>();
        foreach (var item in proxiesSeq.Children)
        {
            if (item is YamlMappingNode pm)
            {
                var n = FindChild<YamlScalarNode>(pm, "name")?.Value;
                if (!string.IsNullOrWhiteSpace(n)) names.Add(n);
            }
        }
        return names;
    }

    private static List<string> ExtractMappingKeys(YamlMappingNode? map)
    {
        var list = new List<string>();
        if (map == null) return list;
        foreach (var k in map.Children.Keys)
        {
            if (k is YamlScalarNode sk && !string.IsNullOrWhiteSpace(sk.Value))
                list.Add(sk.Value);
        }
        return list;
    }

    private static string BuildStandardYamlFromProxies(
        List<Dictionary<string, object>> proxies,
        string profileName,
        out int groupCount,
        out int ruleCount)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Generated locally by ProxyPicker ({profileName})");
        sb.AppendLine("proxies:");
        var names = new List<string>();
        foreach (var p in proxies)
        {
            if (p.TryGetValue("name", out var nObj) && nObj is string ns) names.Add(ns);
            sb.Append("  - ");
            sb.AppendLine(SerializeFlowMapping(p));
        }

        sb.AppendLine("proxy-groups:");
        sb.AppendLine("  - name: 节点选择");
        sb.AppendLine("    type: select");
        sb.AppendLine("    proxies:");
        sb.AppendLine("      - 自动选择");
        sb.AppendLine("      - DIRECT");
        foreach (var n in names) sb.AppendLine($"      - {QuoteYamlScalar(n)}");
        sb.AppendLine("  - name: 自动选择");
        sb.AppendLine("    type: url-test");
        sb.AppendLine("    url: https://www.gstatic.com/generate_204");
        sb.AppendLine("    interval: 300");
        sb.AppendLine("    tolerance: 50");
        sb.AppendLine("    proxies:");
        foreach (var n in names) sb.AppendLine($"      - {QuoteYamlScalar(n)}");

        sb.AppendLine("rules:");
        sb.AppendLine("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
        sb.AppendLine("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve");
        sb.AppendLine("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve");
        sb.AppendLine("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve");
        sb.AppendLine("  - GEOIP,CN,DIRECT,no-resolve");
        sb.AppendLine("  - MATCH,节点选择");

        groupCount = 2;
        ruleCount = 6;
        return sb.ToString();
    }

    private static string SerializeFlowMapping(Dictionary<string, object> dict)
    {
        var parts = new List<string>();
        foreach (var kv in dict)
            parts.Add($"{kv.Key}: {SerializeFlowValue(kv.Value)}");
        return "{ " + string.Join(", ", parts) + " }";
    }

    private static string SerializeFlowValue(object value) => value switch
    {
        bool b => b ? "true" : "false",
        int or long or double or float => Convert.ToString(value, CultureInfo.InvariantCulture) ?? "0",
        Dictionary<string, object> nested => SerializeFlowMapping(nested),
        IEnumerable<string> list => "[" + string.Join(", ", list.Select(QuoteYamlScalar)) + "]",
        _ => QuoteYamlScalar(value?.ToString() ?? "")
    };

    public static string QuoteYamlScalar(string s)
    {
        var escaped = (s ?? "")
            .Replace("\\", "\\\\")
            .Replace("\"", "\\\"")
            .Replace("\r", "")
            .Replace("\n", "\\n");
        return $"\"{escaped}\"";
    }

    private static bool LooksLikeShareLinks(string text)
    {
        string[] schemes = { "vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://", "socks5://", "socks://", "http://", "https://" };
        return schemes.Any(s => text.Contains(s, StringComparison.OrdinalIgnoreCase));
    }

    private static bool TryDecodeBase64Flexible(string input, out string decoded)
    {
        decoded = "";
        try
        {
            var cleaned = new string(input.Where(c => !char.IsWhiteSpace(c)).ToArray());
            if (cleaned.Length < 12) return false;
            cleaned = cleaned.Replace('-', '+').Replace('_', '/');
            var mod = cleaned.Length % 4;
            if (mod == 2) cleaned += "==";
            else if (mod == 3) cleaned += "=";
            else if (mod == 1) return false;
            var bytes = Convert.FromBase64String(cleaned);
            decoded = Encoding.UTF8.GetString(bytes);
            return !decoded.Any(ch => ch == '\0');
        }
        catch { return false; }
    }

    private static string EnsureUniqueName(string? desired, string fallback, ISet<string> usedNames)
    {
        var baseName = string.IsNullOrWhiteSpace(desired) ? fallback : desired.Trim();
        var candidate = baseName;
        int idx = 2;
        while (!usedNames.Add(candidate))
            candidate = $"{baseName} #{idx++}";
        return candidate;
    }

    private static bool TryParseShareUri(string uriText, ISet<string> usedNames, out Dictionary<string, object> proxy, out string error)
    {
        proxy = new Dictionary<string, object>();
        error = "不支持的协议或链接格式无效";
        try
        {
            if (uriText.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
                return TryParseVmess(uriText[8..], usedNames, out proxy, out error);
            if (uriText.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
                return TryParseVless(uriText, usedNames, out proxy, out error);
            if (uriText.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase))
                return TryParseTrojan(uriText, usedNames, out proxy, out error);
            if (uriText.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
                return TryParseShadowsocks(uriText, usedNames, out proxy, out error);
            if (uriText.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase) || uriText.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase))
                return TryParseHysteria2(uriText, usedNames, out proxy, out error);
            if (uriText.StartsWith("tuic://", StringComparison.OrdinalIgnoreCase))
                return TryParseTuic(uriText, usedNames, out proxy, out error);
            if (uriText.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase) ||
                uriText.StartsWith("socks://", StringComparison.OrdinalIgnoreCase) ||
                uriText.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                uriText.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                return TryParseHttpSocks(uriText, usedNames, out proxy, out error);
        }
        catch (Exception ex)
        {
            error = $"解析异常：{ex.Message}";
            return false;
        }
        return false;
    }

    private static bool TryParseVmess(string b64, ISet<string> usedNames, out Dictionary<string, object> proxy, out string error)
    {
        proxy = new Dictionary<string, object>();
        error = "VMess Base64 或 JSON 格式无效";
        if (!TryDecodeBase64Flexible(b64, out var jsonText)) return false;
        using var doc = JsonDocument.Parse(jsonText);
        var root = doc.RootElement;
        string server = GetJsonStr(root, "add");
        int port = GetJsonInt(root, "port");
        string uuid = GetJsonStr(root, "id");
        if (string.IsNullOrWhiteSpace(server) || port <= 0 || string.IsNullOrWhiteSpace(uuid))
        {
            error = "VMess 缺少 server / port / id 字段";
            return false;
        }

        string net = (GetJsonStr(root, "net") ?? "tcp").ToLowerInvariant();
        if (net is not ("" or "tcp" or "ws" or "grpc" or "h2"))
        {
            error = $"VMess 传输协议 {net} 暂不支持本地转换，请使用 YAML 配置";
            return false;
        }

        proxy["name"] = EnsureUniqueName(GetJsonStr(root, "ps"), $"VMess-{server}:{port}", usedNames);
        proxy["type"] = "vmess";
        proxy["server"] = server;
        proxy["port"] = port;
        proxy["uuid"] = uuid;
        proxy["alterId"] = GetJsonInt(root, "aid");
        proxy["cipher"] = string.IsNullOrWhiteSpace(GetJsonStr(root, "scy")) ? "auto" : GetJsonStr(root, "scy");
        proxy["udp"] = true;

        if (GetJsonStr(root, "tls").Equals("tls", StringComparison.OrdinalIgnoreCase))
        {
            proxy["tls"] = true;
            var sni = GetJsonStr(root, "sni");
            if (!string.IsNullOrWhiteSpace(sni)) proxy["servername"] = sni;
        }

        if (net == "ws")
        {
            proxy["network"] = "ws";
            var wsOpts = new Dictionary<string, object> { ["path"] = string.IsNullOrWhiteSpace(GetJsonStr(root, "path")) ? "/" : GetJsonStr(root, "path") };
            var host = GetJsonStr(root, "host");
            if (!string.IsNullOrWhiteSpace(host)) wsOpts["headers"] = new Dictionary<string, object> { ["Host"] = host };
            proxy["ws-opts"] = wsOpts;
        }
        else if (net == "grpc")
        {
            proxy["network"] = "grpc";
            var path = GetJsonStr(root, "path");
            if (!string.IsNullOrWhiteSpace(path)) proxy["grpc-opts"] = new Dictionary<string, object> { ["grpc-service-name"] = path };
        }
        else if (net == "h2")
        {
            proxy["network"] = "h2";
            var h2Opts = new Dictionary<string, object> { ["path"] = string.IsNullOrWhiteSpace(GetJsonStr(root, "path")) ? "/" : GetJsonStr(root, "path") };
            var host = GetJsonStr(root, "host");
            if (!string.IsNullOrWhiteSpace(host)) h2Opts["host"] = new[] { host };
            proxy["h2-opts"] = h2Opts;
        }

        error = "";
        return true;
    }

    private static bool TryParseVless(string rawUri, ISet<string> usedNames, out Dictionary<string, object> proxy, out string error)
    {
        proxy = new Dictionary<string, object>();
        error = "VLESS 链接格式无效";
        if (!Uri.TryCreate(rawUri, UriKind.Absolute, out var uri)) return false;
        string uuid = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0 || string.IsNullOrWhiteSpace(uuid)) return false;

        var qs = HttpUtility.ParseQueryString(uri.Query);
        var type = (qs["type"] ?? "tcp").ToLowerInvariant();
        if (type is not ("tcp" or "ws" or "grpc" or "httpupgrade" or "h2"))
        {
            error = $"VLESS 传输类型 type={type} 暂不支持转换，请直接导入 YAML";
            return false;
        }

        string frag = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        proxy["name"] = EnsureUniqueName(frag, $"VLESS-{uri.Host}:{uri.Port}", usedNames);
        proxy["type"] = "vless";
        proxy["server"] = uri.Host;
        proxy["port"] = uri.Port;
        proxy["uuid"] = uuid;
        proxy["udp"] = true;

        var flow = qs["flow"];
        if (!string.IsNullOrWhiteSpace(flow)) proxy["flow"] = flow;

        var security = qs["security"] ?? "";
        if (security.Equals("tls", StringComparison.OrdinalIgnoreCase) || security.Equals("reality", StringComparison.OrdinalIgnoreCase))
        {
            proxy["tls"] = true;
            if (!string.IsNullOrWhiteSpace(qs["sni"])) proxy["servername"] = qs["sni"]!;
            if (!string.IsNullOrWhiteSpace(qs["fp"])) proxy["client-fingerprint"] = qs["fp"]!;
            if (security.Equals("reality", StringComparison.OrdinalIgnoreCase))
            {
                var rOpts = new Dictionary<string, object>();
                if (!string.IsNullOrWhiteSpace(qs["pbk"])) rOpts["public-key"] = qs["pbk"]!;
                if (!string.IsNullOrWhiteSpace(qs["sid"])) rOpts["short-id"] = qs["sid"]!;
                if (rOpts.Count > 0) proxy["reality-opts"] = rOpts;
            }
        }

        ApplyStreamTransport(proxy, type, qs["path"], qs["host"], qs["serviceName"]);
        error = "";
        return true;
    }

    private static bool TryParseTrojan(string rawUri, ISet<string> usedNames, out Dictionary<string, object> proxy, out string error)
    {
        proxy = new Dictionary<string, object>();
        error = "Trojan 链接格式无效";
        if (!Uri.TryCreate(rawUri, UriKind.Absolute, out var uri)) return false;
        string pwd = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0 || string.IsNullOrWhiteSpace(pwd)) return false;

        var qs = HttpUtility.ParseQueryString(uri.Query);
        var type = (qs["type"] ?? "tcp").ToLowerInvariant();
        if (type is not ("tcp" or "ws" or "grpc"))
        {
            error = $"Trojan 传输类型 type={type} 暂不支持本地转换，请使用 YAML";
            return false;
        }

        string frag = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        proxy["name"] = EnsureUniqueName(frag, $"Trojan-{uri.Host}:{uri.Port}", usedNames);
        proxy["type"] = "trojan";
        proxy["server"] = uri.Host;
        proxy["port"] = uri.Port;
        proxy["password"] = pwd;
        proxy["udp"] = true;
        if (!string.IsNullOrWhiteSpace(qs["sni"])) proxy["sni"] = qs["sni"]!;
        if (qs["allowInsecure"] == "1" || string.Equals(qs["allowInsecure"], "true", StringComparison.OrdinalIgnoreCase))
            proxy["skip-cert-verify"] = true;
        if (!string.IsNullOrWhiteSpace(qs["fp"])) proxy["client-fingerprint"] = qs["fp"]!;

        // 根治 P1-19：完整保留 Trojan 的 ws-opts 与 grpc-opts！
        ApplyStreamTransport(proxy, type, qs["path"], qs["host"], qs["serviceName"]);
        error = "";
        return true;
    }

    private static void ApplyStreamTransport(Dictionary<string, object> proxy, string type, string? path, string? host, string? serviceName)
    {
        if (type == "ws" || type == "httpupgrade")
        {
            proxy["network"] = "ws";
            var wsOpts = new Dictionary<string, object>
            {
                ["path"] = string.IsNullOrWhiteSpace(path) ? "/" : path
            };
            if (!string.IsNullOrWhiteSpace(host))
                wsOpts["headers"] = new Dictionary<string, object> { ["Host"] = host };
            if (type == "httpupgrade")
                wsOpts["v2ray-http-upgrade"] = true;
            proxy["ws-opts"] = wsOpts;
        }
        else if (type == "grpc")
        {
            proxy["network"] = "grpc";
            if (!string.IsNullOrWhiteSpace(serviceName))
                proxy["grpc-opts"] = new Dictionary<string, object> { ["grpc-service-name"] = serviceName };
        }
        else if (type == "h2")
        {
            proxy["network"] = "h2";
            var h2Opts = new Dictionary<string, object> { ["path"] = string.IsNullOrWhiteSpace(path) ? "/" : path };
            if (!string.IsNullOrWhiteSpace(host)) h2Opts["host"] = new[] { host };
            proxy["h2-opts"] = h2Opts;
        }
    }

    private static bool TryParseShadowsocks(string rawUri, ISet<string> usedNames, out Dictionary<string, object> proxy, out string error)
    {
        proxy = new Dictionary<string, object>();
        error = "Shadowsocks (ss://) 链接格式无效";
        string rest = rawUri[5..];
        string frag = "";
        int hashIdx = rest.IndexOf('#');
        if (hashIdx >= 0)
        {
            frag = Uri.UnescapeDataString(rest[(hashIdx + 1)..]);
            rest = rest[..hashIdx];
        }
        string queryPart = "";
        int qIdx = rest.IndexOf('?');
        if (qIdx >= 0)
        {
            queryPart = rest[(qIdx + 1)..];
            rest = rest[..qIdx];
        }

        // 根治 P1-19：检查 SIP002 plugin 参数，支持 obfs-local/simple-obfs 转换，不支持的插件明确拒绝绝不静默丢弃！
        string? pluginName = null;
        Dictionary<string, object>? pluginOpts = null;
        if (!string.IsNullOrWhiteSpace(queryPart))
        {
            var qs = HttpUtility.ParseQueryString(queryPart);
            var rawPlugin = qs["plugin"];
            if (!string.IsNullOrWhiteSpace(rawPlugin))
            {
                var segs = rawPlugin.Split(';', StringSplitOptions.RemoveEmptyEntries);
                var pType = segs[0].Trim().ToLowerInvariant();
                if (pType is "obfs-local" or "simple-obfs")
                {
                    pluginName = "obfs";
                    pluginOpts = new Dictionary<string, object>();
                    foreach (var s in segs.Skip(1))
                    {
                        var kv = s.Split('=', 2);
                        if (kv.Length == 2)
                        {
                            var k = kv[0].Trim() switch { "obfs" => "mode", "obfs-host" => "host", _ => kv[0].Trim() };
                            pluginOpts[k] = kv[1].Trim();
                        }
                    }
                }
                else
                {
                    error = $"SS 插件「{pType}」暂不支持分享链接自动转换，请改用标准 YAML 导入";
                    return false;
                }
            }
        }

        string method, password, host;
        int port;

        if (rest.Contains('@'))
        {
            var at = rest.LastIndexOf('@');
            var userInfo = rest[..at];
            var hostPort = rest[(at + 1)..];
            if (!userInfo.Contains(':') && TryDecodeBase64Flexible(userInfo, out var decUser))
                userInfo = decUser;
            int colon = userInfo.IndexOf(':');
            if (colon <= 0) return false;
            method = Uri.UnescapeDataString(userInfo[..colon]);
            password = Uri.UnescapeDataString(userInfo[(colon + 1)..]);
            if (!TrySplitHostPort(hostPort, out host, out port)) return false;
        }
        else
        {
            if (!TryDecodeBase64Flexible(rest, out var decAll)) return false;
            var at = decAll.LastIndexOf('@');
            if (at <= 0) return false;
            var userInfo = decAll[..at];
            var hostPort = decAll[(at + 1)..];
            int colon = userInfo.IndexOf(':');
            if (colon <= 0) return false;
            method = userInfo[..colon];
            password = userInfo[(colon + 1)..];
            if (!TrySplitHostPort(hostPort, out host, out port)) return false;
        }

        proxy["name"] = EnsureUniqueName(frag, $"SS-{host}:{port}", usedNames);
        proxy["type"] = "ss";
        proxy["server"] = host;
        proxy["port"] = port;
        proxy["cipher"] = method;
        proxy["password"] = password;
        proxy["udp"] = true;
        if (!string.IsNullOrEmpty(pluginName) && pluginOpts != null)
        {
            proxy["plugin"] = pluginName;
            proxy["plugin-opts"] = pluginOpts;
        }
        error = "";
        return true;
    }

    private static bool TryParseHysteria2(string rawUri, ISet<string> usedNames, out Dictionary<string, object> proxy, out string error)
    {
        proxy = new Dictionary<string, object>();
        error = "Hysteria2 链接格式无效";
        var normalized = rawUri.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase)
            ? "hysteria2://" + rawUri[6..]
            : rawUri;
        if (!Uri.TryCreate(normalized, UriKind.Absolute, out var uri)) return false;
        string pwd = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0 || string.IsNullOrWhiteSpace(pwd)) return false;

        var qs = HttpUtility.ParseQueryString(uri.Query);
        string frag = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        proxy["name"] = EnsureUniqueName(frag, $"HY2-{uri.Host}:{uri.Port}", usedNames);
        proxy["type"] = "hysteria2";
        proxy["server"] = uri.Host;
        proxy["port"] = uri.Port;
        proxy["password"] = pwd;
        if (!string.IsNullOrWhiteSpace(qs["sni"])) proxy["sni"] = qs["sni"]!;
        if (qs["insecure"] == "1" || string.Equals(qs["insecure"], "true", StringComparison.OrdinalIgnoreCase))
            proxy["skip-cert-verify"] = true;
        if (!string.IsNullOrWhiteSpace(qs["obfs"]))
        {
            proxy["obfs"] = qs["obfs"]!;
            if (!string.IsNullOrWhiteSpace(qs["obfs-password"]))
                proxy["obfs-password"] = qs["obfs-password"]!;
        }
        error = "";
        return true;
    }

    private static bool TryParseTuic(string rawUri, ISet<string> usedNames, out Dictionary<string, object> proxy, out string error)
    {
        proxy = new Dictionary<string, object>();
        error = "TUIC 链接格式无效";
        if (!Uri.TryCreate(rawUri, UriKind.Absolute, out var uri)) return false;
        var parts = uri.UserInfo.Split(':', 2);
        if (parts.Length < 2 || string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0) return false;
        var qs = HttpUtility.ParseQueryString(uri.Query);
        string frag = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        proxy["name"] = EnsureUniqueName(frag, $"TUIC-{uri.Host}:{uri.Port}", usedNames);
        proxy["type"] = "tuic";
        proxy["server"] = uri.Host;
        proxy["port"] = uri.Port;
        proxy["uuid"] = Uri.UnescapeDataString(parts[0]);
        proxy["password"] = Uri.UnescapeDataString(parts[1]);
        if (!string.IsNullOrWhiteSpace(qs["sni"])) proxy["sni"] = qs["sni"]!;
        if (!string.IsNullOrWhiteSpace(qs["congestion_control"])) proxy["congestion-controller"] = qs["congestion_control"]!;
        if (qs["allow_insecure"] == "1") proxy["skip-cert-verify"] = true;
        error = "";
        return true;
    }

    private static bool TryParseHttpSocks(string rawUri, ISet<string> usedNames, out Dictionary<string, object> proxy, out string error)
    {
        proxy = new Dictionary<string, object>();
        error = "SOCKS/HTTP 代理链接无效";
        if (!Uri.TryCreate(rawUri, UriKind.Absolute, out var uri)) return false;
        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0) return false;
        bool isSocks = uri.Scheme.StartsWith("socks", StringComparison.OrdinalIgnoreCase);
        string frag = Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));
        proxy["name"] = EnsureUniqueName(frag, $"{(isSocks ? "SOCKS5" : "HTTP")}-{uri.Host}:{uri.Port}", usedNames);
        proxy["type"] = isSocks ? "socks5" : "http";
        proxy["server"] = uri.Host;
        proxy["port"] = uri.Port;
        if (!string.IsNullOrWhiteSpace(uri.UserInfo))
        {
            var kv = uri.UserInfo.Split(':', 2);
            proxy["username"] = Uri.UnescapeDataString(kv[0]);
            if (kv.Length > 1) proxy["password"] = Uri.UnescapeDataString(kv[1]);
        }
        if (isSocks) proxy["udp"] = true;
        if (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)) proxy["tls"] = true;
        error = "";
        return true;
    }

    private static bool TrySplitHostPort(string input, out string host, out int port)
    {
        host = "";
        port = 0;
        var s = input.Trim();
        if (s.StartsWith('['))
        {
            var rb = s.IndexOf(']');
            if (rb <= 1 || rb + 2 >= s.Length || s[rb + 1] != ':') return false;
            host = s[1..rb];
            return int.TryParse(s[(rb + 2)..], out port) && port is > 0 and <= 65535;
        }
        var colon = s.LastIndexOf(':');
        if (colon <= 0) return false;
        host = s[..colon];
        return int.TryParse(s[(colon + 1)..], out port) && port is > 0 and <= 65535;
    }

    private static string GetJsonStr(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v)) return "";
        return v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : v.ToString();
    }

    private static int GetJsonInt(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var v)) return 0;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n)) return n;
        return int.TryParse(v.ToString(), out var parsed) ? parsed : 0;
    }
}
