using System.Net.Http.Headers;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Engine;

/// <summary>
/// 现代 Mihomo REST + WebSocket 控制客户端（支持模式回读、GLOBAL 叶节点解析与实时流）。
/// </summary>
public sealed class MihomoClient : IDisposable
{
    private readonly HttpClient _http;
    private string _baseUrl = "";
    private string _secret = "";

    public MihomoClient()
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(4)
        };
        _http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(12)
        };
    }

    public void Configure(int controllerPort, string secret)
    {
        _baseUrl = $"http://127.0.0.1:{controllerPort}";
        _secret = secret ?? "";
    }

    public async Task<(bool Ok, string Version)> GetVersionAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return (false, "");
        try
        {
            using var req = CreateRequest(HttpMethod.Get, "/version");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return (false, "");
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var ver = doc.RootElement.TryGetProperty("version", out var v) ? (v.GetString() ?? "") : "";
            return (true, ver);
        }
        catch { return (false, ""); }
    }

    /// <summary>真实回读 Mihomo 运行态配置（含底层 mode 与 tun.enable 状态）。</summary>
    public async Task<(bool Ok, string Mode, bool TunEnable)> GetLiveConfigsAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return (false, "", false);
        try
        {
            using var req = CreateRequest(HttpMethod.Get, "/configs");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return (false, "", false);
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            string mode = root.TryGetProperty("mode", out var m) ? (m.GetString() ?? "rule") : "rule";
            bool tunEn = false;
            if (root.TryGetProperty("tun", out var tunEl) && tunEl.ValueKind == JsonValueKind.Object &&
                tunEl.TryGetProperty("enable", out var enEl) && enEl.ValueKind == JsonValueKind.True)
                tunEn = true;
            return (true, mode, tunEn);
        }
        catch { return (false, "", false); }
    }

    public async Task<OperationResult> PatchModeRawAsync(string modeStr, CancellationToken ct = default)
    {
        return await PatchConfigFieldAsync(new { mode = modeStr }, $"内核已切换为 {modeStr} 模式", ct).ConfigureAwait(false);
    }

    public async Task<OperationResult> PatchModeAsync(RoutingMode mode, CancellationToken ct = default)
    {
        var modeStr = mode switch
        {
            RoutingMode.Global => "global",
            RoutingMode.Direct => "direct",
            _ => "rule"
        };
        return await PatchModeRawAsync(modeStr, ct).ConfigureAwait(false);
    }

    public async Task<OperationResult> PatchConfigFieldAsync(object payload, string okMsg, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return OperationResult.Fail("内核未启动");
        try
        {
            using var req = CreateRequest(HttpMethod.Patch, "/configs");
            req.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode) return OperationResult.Success(okMsg);
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return OperationResult.Fail($"内核拒绝更新配置 (HTTP {(int)resp.StatusCode})", body);
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("与内核通信失败", ex.Message);
        }
    }

    public async Task<OperationResult> ReloadConfigFileAsync(string configFilePath, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return OperationResult.Fail("内核未启动");
        try
        {
            using var req = CreateRequest(HttpMethod.Put, "/configs?force=true");
            req.Content = new StringContent(JsonSerializer.Serialize(new { path = configFilePath }), Encoding.UTF8, "application/json");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode) return OperationResult.Success("配置已热重载生效");
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return OperationResult.Fail($"热重载配置失败 (HTTP {(int)resp.StatusCode})", body);
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("热重载配置请求异常", ex.Message);
        }
    }

    /// <summary>通过 PUT /configs?force=true 直接下发内存 YAML payload，绕过 Mihomo SAFE_PATHS 目录限制且免磁盘落盘。</summary>
    public async Task<OperationResult> ReloadConfigPayloadAsync(string yamlContent, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return OperationResult.Fail("内核未启动");
        try
        {
            using var req = CreateRequest(HttpMethod.Put, "/configs?force=true");
            req.Content = new StringContent(JsonSerializer.Serialize(new { payload = yamlContent }), Encoding.UTF8, "application/json");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode) return OperationResult.Success("配置已热重载生效");
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return OperationResult.Fail($"热重载配置失败 (HTTP {(int)resp.StatusCode})", body);
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("热重载配置请求异常", ex.Message);
        }
    }

    public async Task<ProxyOverviewResponse> GetProxiesOverviewAsync(string preferredPrimaryGroup = "", CancellationToken ct = default)
    {
        var overview = new ProxyOverviewResponse();
        if (string.IsNullOrEmpty(_baseUrl)) return overview;

        try
        {
            using var req = CreateRequest(HttpMethod.Get, "/proxies");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return overview;
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("proxies", out var proxiesEl) || proxiesEl.ValueKind != JsonValueKind.Object)
                return overview;

            var groupTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "Selector", "URLTest", "Fallback", "LoadBalance", "Relay"
            };

            var groupOrder = new List<string>();
            if (proxiesEl.TryGetProperty("GLOBAL", out var globalEl) &&
                globalEl.TryGetProperty("all", out var gAll) && gAll.ValueKind == JsonValueKind.Array)
            {
                foreach (var x in gAll.EnumerateArray())
                {
                    var s = x.GetString();
                    if (!string.IsNullOrWhiteSpace(s)) groupOrder.Add(s);
                }
            }

            var groupMap = new Dictionary<string, ProxyGroupInfo>(StringComparer.OrdinalIgnoreCase);

            foreach (var prop in proxiesEl.EnumerateObject())
            {
                var name = prop.Name;
                var val = prop.Value;
                var type = val.TryGetProperty("type", out var t) ? (t.GetString() ?? "") : "";
                bool udp = val.TryGetProperty("udp", out var u) && u.ValueKind == JsonValueKind.True;
                bool alive = !val.TryGetProperty("alive", out var al) || al.ValueKind != JsonValueKind.False;

                int delayMs = -1;
                if (val.TryGetProperty("history", out var hist) && hist.ValueKind == JsonValueKind.Array)
                {
                    foreach (var h in hist.EnumerateArray())
                    {
                        if (h.TryGetProperty("delay", out var d) && d.TryGetInt32(out var ms))
                            delayMs = ms > 0 ? ms : -1;
                    }
                }

                overview.Nodes[name] = new ProxyNodeInfo
                {
                    Name = name,
                    Type = type,
                    Udp = udp,
                    DelayMs = delayMs,
                    Alive = alive
                };

                if (groupTypes.Contains(type) && val.TryGetProperty("all", out var allArr) && allArr.ValueKind == JsonValueKind.Array)
                {
                    var g = new ProxyGroupInfo
                    {
                        Name = name,
                        Type = type,
                        Now = val.TryGetProperty("now", out var nowEl) ? (nowEl.GetString() ?? "") : ""
                    };
                    foreach (var item in allArr.EnumerateArray())
                    {
                        var itemName = item.GetString();
                        if (!string.IsNullOrWhiteSpace(itemName)) g.All.Add(itemName);
                    }
                    groupMap[name] = g;
                }
            }

            var added = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var gName in groupOrder)
            {
                if (!string.Equals(gName, "GLOBAL", StringComparison.OrdinalIgnoreCase) &&
                    groupMap.TryGetValue(gName, out var grp) && added.Add(gName))
                    overview.Groups.Add(grp);
            }
            foreach (var kv in groupMap)
            {
                if (!string.Equals(kv.Key, "GLOBAL", StringComparison.OrdinalIgnoreCase) && added.Add(kv.Key))
                    overview.Groups.Add(kv.Value);
            }
            if (groupMap.TryGetValue("GLOBAL", out var globalGroup))
                overview.Groups.Add(globalGroup);

            if (!string.IsNullOrWhiteSpace(preferredPrimaryGroup) && groupMap.ContainsKey(preferredPrimaryGroup))
            {
                overview.PrimaryGroup = groupMap[preferredPrimaryGroup].Name;
            }
            else
            {
                var firstNonGlobal = overview.Groups.FirstOrDefault(g =>
                    !string.Equals(g.Name, "GLOBAL", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(g.Type, "Selector", StringComparison.OrdinalIgnoreCase));
                overview.PrimaryGroup = firstNonGlobal?.Name
                    ?? overview.Groups.FirstOrDefault(g => !string.Equals(g.Name, "GLOBAL", StringComparison.OrdinalIgnoreCase))?.Name
                    ?? (groupMap.ContainsKey("GLOBAL") ? "GLOBAL" : "");
            }

            if (groupMap.TryGetValue("GLOBAL", out var gg))
                overview.GlobalLeafNode = ResolveLeaf(gg.Now, overview);
        }
        catch { }

        return overview;
    }

    public static string ResolveLeaf(string startName, ProxyOverviewResponse overview)
    {
        var cur = startName;
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (!string.IsNullOrWhiteSpace(cur) && visited.Add(cur))
        {
            var grp = overview.Groups.FirstOrDefault(g => string.Equals(g.Name, cur, StringComparison.OrdinalIgnoreCase));
            if (grp == null || string.IsNullOrWhiteSpace(grp.Now)) break;
            cur = grp.Now;
        }
        return cur;
    }

    public async Task<OperationResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return OperationResult.Fail("内核未启动");
        try
        {
            var path = $"/proxies/{Uri.EscapeDataString(groupName)}";
            using var req = CreateRequest(HttpMethod.Put, path);
            req.Content = new StringContent(JsonSerializer.Serialize(new { name = proxyName }), Encoding.UTF8, "application/json");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
                return OperationResult.Success($"已将「{groupName}」切换至「{proxyName}」");
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return OperationResult.Fail($"切换节点失败 (HTTP {(int)resp.StatusCode})", body);
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("切换节点异常", ex.Message);
        }
    }

    public async Task<int> MeasureProxyDelayAsync(string proxyName, string testUrl, int timeoutMs = 5000, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return -1;
        try
        {
            var url = $"/proxies/{Uri.EscapeDataString(proxyName)}/delay?timeout={timeoutMs}&url={Uri.EscapeDataString(testUrl)}";
            using var req = CreateRequest(HttpMethod.Get, url);
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return -1;
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.TryGetProperty("delay", out var d) && d.TryGetInt32(out var ms) && ms > 0 ? ms : -1;
        }
        catch { return -1; }
    }

    public async Task<(bool Ok, Dictionary<string, int> Delays, string Error)> MeasureGroupDelayDetailedAsync(string groupName, string testUrl, int timeoutMs = 5000, CancellationToken ct = default)
    {
        var result = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(_baseUrl)) return (false, result, "内核未启动");
        try
        {
            var url = $"/group/{Uri.EscapeDataString(groupName)}/delay?timeout={timeoutMs}&url={Uri.EscapeDataString(testUrl)}";
            using var req = CreateRequest(HttpMethod.Get, url);
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return (false, result, $"测速接口返回 HTTP {(int)resp.StatusCode}：{json}");
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    if (prop.Value.TryGetInt32(out var ms) && ms > 0)
                        result[prop.Name] = ms;
                }
            }
            return result.Count > 0
                ? (true, result, "")
                : (false, result, "该组所有节点均超时或未返回有效延迟");
        }
        catch (Exception ex)
        {
            return (false, result, ex.Message);
        }
    }

    public async Task<(long UploadTotal, long DownloadTotal, List<LiveConnectionItem> Connections)> GetConnectionsAsync(CancellationToken ct = default)
    {
        var list = new List<LiveConnectionItem>();
        long upTotal = 0, downTotal = 0;
        if (string.IsNullOrEmpty(_baseUrl)) return (0, 0, list);

        try
        {
            using var req = CreateRequest(HttpMethod.Get, "/connections");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return (0, 0, list);
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.TryGetProperty("uploadTotal", out var upEl) && upEl.TryGetInt64(out var up)) upTotal = up;
            if (root.TryGetProperty("downloadTotal", out var dnEl) && dnEl.TryGetInt64(out var dn)) downTotal = dn;

            if (root.TryGetProperty("connections", out var conns) && conns.ValueKind == JsonValueKind.Array)
            {
                foreach (var c in conns.EnumerateArray())
                {
                    var item = new LiveConnectionItem
                    {
                        Id = GetStr(c, "id"),
                        Upload = GetLong(c, "upload"),
                        Download = GetLong(c, "download"),
                        StartTime = GetStr(c, "start"),
                        Rule = GetStr(c, "rule"),
                        RulePayload = GetStr(c, "rulePayload")
                    };
                    if (c.TryGetProperty("chains", out var chArr) && chArr.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var ch in chArr.EnumerateArray())
                        {
                            var s = ch.GetString();
                            if (!string.IsNullOrWhiteSpace(s)) item.Chains.Add(s);
                        }
                    }
                    if (c.TryGetProperty("metadata", out var meta) && meta.ValueKind == JsonValueKind.Object)
                    {
                        item.Process = GetStr(meta, "process");
                        item.ProcessPath = GetStr(meta, "processPath");
                        item.Host = GetStr(meta, "host");
                        item.DestinationIp = GetStr(meta, "destinationIP");
                        item.DestinationPort = GetStr(meta, "destinationPort");
                        item.Network = GetStr(meta, "network");
                        item.Type = GetStr(meta, "type");
                    }
                    list.Add(item);
                }
            }
        }
        catch { }

        return (upTotal, downTotal, list);
    }

    public async Task<bool> CloseConnectionAsync(string id, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl) || string.IsNullOrWhiteSpace(id)) return false;
        try
        {
            using var req = CreateRequest(HttpMethod.Delete, $"/connections/{Uri.EscapeDataString(id)}");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch { return false; }
    }

    public async Task<bool> CloseAllConnectionsAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return false;
        try
        {
            using var req = CreateRequest(HttpMethod.Delete, "/connections");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch { return false; }
    }

    public async Task StreamTrafficAsync(Action<long, long> onSample, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return;
        var wsUri = new Uri(_baseUrl.Replace("http://", "ws://") + "/traffic?token=" + Uri.EscapeDataString(_secret));
        using var ws = new ClientWebSocket();
        if (!string.IsNullOrEmpty(_secret))
            ws.Options.SetRequestHeader("Authorization", "Bearer " + _secret);
        await ws.ConnectAsync(wsUri, ct).ConfigureAwait(false);
        var buf = new byte[4096];
        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            var res = await ws.ReceiveAsync(buf, ct).ConfigureAwait(false);
            if (res.MessageType == WebSocketMessageType.Close) break;
            var text = Encoding.UTF8.GetString(buf, 0, res.Count);
            try
            {
                using var doc = JsonDocument.Parse(text);
                onSample(GetLong(doc.RootElement, "up"), GetLong(doc.RootElement, "down"));
            }
            catch { }
        }
    }

    public async Task StreamLogsAsync(Action<KernelLogItem> onLog, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(_baseUrl)) return;
        var wsUri = new Uri(_baseUrl.Replace("http://", "ws://") + "/logs?level=info&token=" + Uri.EscapeDataString(_secret));
        using var ws = new ClientWebSocket();
        if (!string.IsNullOrEmpty(_secret))
            ws.Options.SetRequestHeader("Authorization", "Bearer " + _secret);
        await ws.ConnectAsync(wsUri, ct).ConfigureAwait(false);
        var buf = new byte[16384];
        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            var res = await ws.ReceiveAsync(buf, ct).ConfigureAwait(false);
            if (res.MessageType == WebSocketMessageType.Close) break;
            var text = Encoding.UTF8.GetString(buf, 0, res.Count);
            try
            {
                using var doc = JsonDocument.Parse(text);
                onLog(new KernelLogItem
                {
                    Timestamp = DateTime.Now,
                    Level = GetStr(doc.RootElement, "type"),
                    Source = "mihomo",
                    Message = GetStr(doc.RootElement, "payload")
                });
            }
            catch { }
        }
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string relativePath)
    {
        var req = new HttpRequestMessage(method, _baseUrl + relativePath);
        if (!string.IsNullOrEmpty(_secret))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _secret);
        return req;
    }

    private static string GetStr(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : "";

    private static long GetLong(JsonElement el, string prop) =>
        el.TryGetProperty(prop, out var v) && v.TryGetInt64(out var n) ? n : 0;

    public void Dispose() => _http.Dispose();
}
