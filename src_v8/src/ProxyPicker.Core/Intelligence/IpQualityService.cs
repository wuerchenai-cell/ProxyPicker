using System.Diagnostics;
using System.Net;
using System.Text.Json;
using MaxMind.Db;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Intelligence;

/// <summary>
/// 真实可信的出口 IP 质量与归属探测引擎：
/// - 使用官方 MaxMind.Db 离线解析随包 Country.mmdb 与 ASN.mmdb；
/// - 经由真实代理端口（主代理或指定固定 IP 专属探针端口）查询出口公网 IP、延迟、国家/城市、ASN、组织；
/// - 明确标注数据来源，不伪造虚假纯净度评分。
/// </summary>
public sealed class IpQualityService : IDisposable
{
    private readonly Reader? _countryReader;
    private readonly Reader? _asnReader;

    private static readonly string[] DatacenterKeywords =
    {
        "amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean", "vultr",
        "linode", "akamai", "ovh", "hetzner", "alibaba", "aliyun", "tencent", "oracle",
        "cloudflare", "choopa", "leaseweb", "datacamp", "m247", "zenlayer", "dmit",
        "bandwagon", "it7", "racknerd", "contabo", "scaleway", "fly.io", "hosting", "datacenter", "vps", "cloud"
    };

    public IpQualityService(string geoDirectory)
    {
        try
        {
            var countryPath = Path.Combine(geoDirectory, "Country.mmdb");
            if (File.Exists(countryPath)) _countryReader = new Reader(countryPath);
        }
        catch { }

        try
        {
            var asnPath = Path.Combine(geoDirectory, "ASN.mmdb");
            if (File.Exists(asnPath)) _asnReader = new Reader(asnPath);
        }
        catch { }
    }

    /// <summary>通过指定的本地代理端口探测真实公网出口 IP 与归属信息（port<=0 时直连探测本机出口）。</summary>
    public async Task<IpProbeResult> ProbeExitAsync(int localProxyPort, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        using var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            UseProxy = localProxyPort > 0,
            Proxy = localProxyPort > 0 ? new WebProxy($"http://127.0.0.1:{localProxyPort}") : null
        };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(14) };
        client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "ProxyPicker/6.0");

        var sources = new (string Name, Func<HttpClient, CancellationToken, Task<IpProbeResult?>> Runner)[]
        {
            ("ipwho.is", QueryIpWhoIsAsync),
            ("ipinfo.io", QueryIpInfoAsync),
            ("ip.sb", QueryIpSbAsync),
            ("ipify", QueryIpifyAsync)
        };

        var errors = new List<string>();
        foreach (var (name, runner) in sources)
        {
            try
            {
                sw.Restart();
                var res = await runner(client, ct).ConfigureAwait(false);
                sw.Stop();
                if (res != null && res.Ok && !string.IsNullOrWhiteSpace(res.ExitIp))
                {
                    res.DelayMs = (int)sw.ElapsedMilliseconds;
                    res.CheckedAtUtc = DateTime.UtcNow;
                    EnrichWithOfflineMmdb(res);
                    InferIpTypeHonestly(res);
                    return res;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return new IpProbeResult { Ok = false, Error = "已取消出口 IP 检测" };
            }
            catch (Exception ex)
            {
                errors.Add($"{name}: {ex.Message}");
            }
        }

        return new IpProbeResult
        {
            Ok = false,
            Error = "出口 IP 探测失败（无法连接外网或代理通道不通）：" + string.Join("；", errors.Take(2))
        };
    }

    public IpProbeResult LookupOfflineOnly(string ipText)
    {
        var res = new IpProbeResult
        {
            Ok = IPAddress.TryParse((ipText ?? "").Trim(), out _),
            ExitIp = (ipText ?? "").Trim(),
            DataSource = "本地离线 MMDB",
            CheckedAtUtc = DateTime.UtcNow
        };
        if (res.Ok)
        {
            EnrichWithOfflineMmdb(res);
            InferIpTypeHonestly(res);
        }
        return res;
    }

    private void EnrichWithOfflineMmdb(IpProbeResult res)
    {
        if (!IPAddress.TryParse(res.ExitIp, out var ip)) return;

        if (_countryReader != null)
        {
            try
            {
                var data = _countryReader.Find<Dictionary<string, object>>(ip);
                if (data != null && data.TryGetValue("country", out var cObj) && cObj is Dictionary<string, object> cMap)
                {
                    if (string.IsNullOrWhiteSpace(res.CountryCode) && cMap.TryGetValue("iso_code", out var iso))
                        res.CountryCode = iso?.ToString() ?? "";
                    if (string.IsNullOrWhiteSpace(res.Country) && cMap.TryGetValue("names", out var nObj) && nObj is Dictionary<string, object> names)
                    {
                        if (names.TryGetValue("zh-CN", out var zh)) res.Country = zh?.ToString() ?? "";
                        else if (names.TryGetValue("en", out var en)) res.Country = en?.ToString() ?? "";
                    }
                }
            }
            catch { }
        }

        if (_asnReader != null)
        {
            try
            {
                var data = _asnReader.Find<Dictionary<string, object>>(ip);
                if (data != null)
                {
                    if (string.IsNullOrWhiteSpace(res.Asn) && data.TryGetValue("autonomous_system_number", out var asnNum))
                        res.Asn = "AS" + asnNum;
                    if (string.IsNullOrWhiteSpace(res.Org) && data.TryGetValue("autonomous_system_organization", out var org))
                        res.Org = org?.ToString() ?? "";
                }
            }
            catch { }
        }
    }

    private static void InferIpTypeHonestly(IpProbeResult res)
    {
        if (!string.IsNullOrWhiteSpace(res.IpType) && res.IpType != "未知") return;
        var orgLower = (res.Org ?? "").ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(orgLower))
        {
            res.IpType = "未知（缺少 ASN/组织信息）";
            return;
        }
        if (DatacenterKeywords.Any(k => orgLower.Contains(k)))
            res.IpType = "数据中心 / 云机房（据 ASN 归属）";
        else
            res.IpType = "ISP / 宽带运营商（据 ASN 归属）";
    }

    private static async Task<IpProbeResult?> QueryIpWhoIsAsync(HttpClient client, CancellationToken ct)
    {
        var text = await client.GetStringAsync("https://ipwho.is/", ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(text);
        var r = doc.RootElement;
        if (r.TryGetProperty("success", out var s) && s.ValueKind == JsonValueKind.False) return null;
        var ip = Str(r, "ip");
        if (string.IsNullOrWhiteSpace(ip)) return null;

        string asn = "", org = "";
        if (r.TryGetProperty("connection", out var conn) && conn.ValueKind == JsonValueKind.Object)
        {
            if (conn.TryGetProperty("asn", out var a) && a.TryGetInt32(out var num) && num > 0) asn = "AS" + num;
            org = Str(conn, "isp");
            if (string.IsNullOrWhiteSpace(org)) org = Str(conn, "org");
        }
        return new IpProbeResult
        {
            Ok = true,
            ExitIp = ip,
            Country = Str(r, "country"),
            CountryCode = Str(r, "country_code"),
            Region = Str(r, "region"),
            City = Str(r, "city"),
            Asn = asn,
            Org = org,
            DataSource = "ipwho.is + 本地 MMDB"
        };
    }

    private static async Task<IpProbeResult?> QueryIpInfoAsync(HttpClient client, CancellationToken ct)
    {
        var text = await client.GetStringAsync("https://ipinfo.io/json", ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(text);
        var r = doc.RootElement;
        var ip = Str(r, "ip");
        if (string.IsNullOrWhiteSpace(ip)) return null;
        var orgFull = Str(r, "org");
        string asn = "", org = orgFull;
        if (orgFull.StartsWith("AS", StringComparison.OrdinalIgnoreCase))
        {
            var sp = orgFull.IndexOf(' ');
            if (sp > 2) { asn = orgFull[..sp]; org = orgFull[(sp + 1)..].Trim(); }
        }
        return new IpProbeResult
        {
            Ok = true,
            ExitIp = ip,
            CountryCode = Str(r, "country"),
            Region = Str(r, "region"),
            City = Str(r, "city"),
            Asn = asn,
            Org = org,
            DataSource = "ipinfo.io + 本地 MMDB"
        };
    }

    private static async Task<IpProbeResult?> QueryIpSbAsync(HttpClient client, CancellationToken ct)
    {
        var text = await client.GetStringAsync("https://api.ip.sb/geoip", ct).ConfigureAwait(false);
        using var doc = JsonDocument.Parse(text);
        var r = doc.RootElement;
        var ip = Str(r, "ip");
        if (string.IsNullOrWhiteSpace(ip)) return null;
        string asn = r.TryGetProperty("asn", out var a) && a.TryGetInt32(out var num) && num > 0 ? $"AS{num}" : "";
        return new IpProbeResult
        {
            Ok = true,
            ExitIp = ip,
            Country = Str(r, "country"),
            CountryCode = Str(r, "country_code"),
            Region = Str(r, "region"),
            City = Str(r, "city"),
            Asn = asn,
            Org = Str(r, "organization"),
            DataSource = "api.ip.sb + 本地 MMDB"
        };
    }

    private static async Task<IpProbeResult?> QueryIpifyAsync(HttpClient client, CancellationToken ct)
    {
        var ip = (await client.GetStringAsync("https://api.ipify.org", ct).ConfigureAwait(false)).Trim();
        if (!IPAddress.TryParse(ip, out _)) return null;
        return new IpProbeResult
        {
            Ok = true,
            ExitIp = ip,
            DataSource = "api.ipify.org + 本地 MMDB"
        };
    }

    private static string Str(JsonElement el, string key) =>
        el.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : "";

    public void Dispose()
    {
        _countryReader?.Dispose();
        _asnReader?.Dispose();
    }
}
