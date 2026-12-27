using System.Globalization;
using System.Net;
using System.Text;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Profiles;

/// <summary>远程订阅下载结果（含流量配额与标题头解析）。</summary>
public sealed class SubscriptionDownloadResult
{
    public bool Ok { get; set; }
    public string Error { get; set; } = "";
    public string Body { get; set; } = "";
    public string UsedChannel { get; set; } = "";
    public string SuggestedTitle { get; set; } = "";

    public bool HasQuota { get; set; }
    public long UploadBytes { get; set; }
    public long DownloadBytes { get; set; }
    public long TotalBytes { get; set; }
    public DateTime? ExpireAtUtc { get; set; }
}

/// <summary>
/// 现代 .NET 8 远程订阅下载器（根治 P1-08 与 P1-18）：
/// - 强制指定 CoreProxy / SystemProxy 时绝不静默降级直连；
/// - 严格限定解压后响应体积上限 (16 MB) 与单次/整体读取超时，完整响应取消信号；
/// - Auto 模式智能多通道尝试并在最终返回明确记录所用通道。
/// </summary>
public static class SubscriptionDownloader
{
    public const int MaxDecompressedBodyBytes = 16 * 1024 * 1024; // 16 MB

    public static async Task<SubscriptionDownloadResult> DownloadAsync(
        string url,
        SubscriptionDownloadMode mode,
        string? userAgent,
        int activeCoreMixedPort,
        CancellationToken ct = default,
        int maxBodyBytes = MaxDecompressedBodyBytes,
        TimeSpan? overallTimeout = null)
    {
        if (!Uri.TryCreate((url ?? "").Trim(), UriKind.Absolute, out var uri) ||
            (!uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
             !uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)))
        {
            return new SubscriptionDownloadResult { Ok = false, Error = "请输入有效的 http:// 或 https:// 订阅链接。" };
        }

        // 根治 P1-08：强制指定通道不可用时直接明确拒绝，绝不静默降级直连！
        if (mode == SubscriptionDownloadMode.CoreProxy && activeCoreMixedPort <= 0)
        {
            return new SubscriptionDownloadResult
            {
                Ok = false,
                Error = "已指定「通过本软件代理」下载，但代理内核当前未运行；未降级直连。请先启动内核或改选自动/直连通道。"
            };
        }

        var ua = string.IsNullOrWhiteSpace(userAgent) ? "clash-verge/v2.2.3" : userAgent.Trim();
        var (planOk, planErr, attempts) = BuildAttemptPlan(mode, uri, activeCoreMixedPort);
        if (!planOk)
            return new SubscriptionDownloadResult { Ok = false, Error = planErr };

        using var totalCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        totalCts.CancelAfter(overallTimeout ?? TimeSpan.FromSeconds(35));

        var errors = new List<string>();
        foreach (var (channelName, proxy) in attempts)
        {
            try
            {
                var res = await FetchOnceAsync(uri, ua, proxy, channelName, maxBodyBytes, totalCts.Token).ConfigureAwait(false);
                if (res.Ok) return res;
                errors.Add($"[{channelName}] {res.Error}");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return new SubscriptionDownloadResult { Ok = false, Error = "已取消订阅下载。" };
            }
            catch (OperationCanceledException)
            {
                errors.Add($"[{channelName}] 超过整体下载时限");
                break;
            }
            catch (Exception ex)
            {
                errors.Add($"[{channelName}] {DescribeException(ex)}");
            }
        }

        return new SubscriptionDownloadResult
        {
            Ok = false,
            Error = "无法下载远程订阅：\n" + string.Join("\n", errors)
        };
    }

    private static (bool Ok, string Error, List<(string ChannelName, IWebProxy? Proxy)> Plan) BuildAttemptPlan(
        SubscriptionDownloadMode mode,
        Uri targetUri,
        int activeCoreMixedPort)
    {
        var plan = new List<(string, IWebProxy?)>();
        IWebProxy? coreProxy = activeCoreMixedPort > 0
            ? new WebProxy($"http://127.0.0.1:{activeCoreMixedPort}")
            : null;
        IWebProxy sysProxy = WebRequest.DefaultWebProxy ?? WebRequest.GetSystemWebProxy();
        bool hasDistinctSystemProxy = false;
        try
        {
            var resolved = sysProxy.GetProxy(targetUri);
            hasDistinctSystemProxy = resolved != null && !string.Equals(resolved.AbsoluteUri, targetUri.AbsoluteUri, StringComparison.OrdinalIgnoreCase);
        }
        catch { }

        switch (mode)
        {
            case SubscriptionDownloadMode.Direct:
                plan.Add(("直连", null));
                return (true, "", plan);

            case SubscriptionDownloadMode.SystemProxy:
                if (!hasDistinctSystemProxy)
                    return (false, "已指定「通过 Windows 系统代理」下载，但当前系统未配置指向该地址的系统代理；未降级直连。", plan);
                plan.Add(("Windows 系统代理", sysProxy));
                return (true, "", plan);

            case SubscriptionDownloadMode.CoreProxy:
                if (coreProxy == null)
                    return (false, "代理内核当前未运行，无法经本软件代理下载。", plan);
                plan.Add(($"本软件内核代理 (127.0.0.1:{activeCoreMixedPort})", coreProxy));
                return (true, "", plan);

            case SubscriptionDownloadMode.Auto:
            default:
                if (hasDistinctSystemProxy)
                {
                    plan.Add(("Windows 系统代理", sysProxy));
                    plan.Add(("直连", null));
                    if (coreProxy != null) plan.Add(($"本软件内核代理 (127.0.0.1:{activeCoreMixedPort})", coreProxy));
                }
                else
                {
                    plan.Add(("直连", null));
                    if (coreProxy != null) plan.Add(($"本软件内核代理 (127.0.0.1:{activeCoreMixedPort})", coreProxy));
                }
                return (true, "", plan);
        }
    }

    private static async Task<SubscriptionDownloadResult> FetchOnceAsync(
        Uri uri,
        string userAgent,
        IWebProxy? proxy,
        string channelName,
        int maxBodyBytes,
        CancellationToken ct)
    {
        using var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 8,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            UseProxy = proxy != null,
            Proxy = proxy
        };
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(20)
        };

        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.TryAddWithoutValidation("User-Agent", userAgent);
        req.Headers.TryAddWithoutValidation("Accept", "*/*");

        using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            return new SubscriptionDownloadResult
            {
                Ok = false,
                Error = $"HTTP {(int)resp.StatusCode} {resp.ReasonPhrase}"
            };
        }

        // 流式限额读取解压后正文，防止超大响应或慢速流耗尽内存
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        int totalRead = 0;
        while (true)
        {
            int n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (n == 0) break;
            totalRead += n;
            if (totalRead > maxBodyBytes)
            {
                return new SubscriptionDownloadResult
                {
                    Ok = false,
                    Error = $"订阅响应正文超过最大允许大小 ({maxBodyBytes / (1024 * 1024)} MB)，已中止下载。"
                };
            }
            ms.Write(buffer, 0, n);
        }

        var body = Encoding.UTF8.GetString(ms.ToArray());
        if (string.IsNullOrWhiteSpace(body))
        {
            return new SubscriptionDownloadResult { Ok = false, Error = "服务器返回了空响应体" };
        }

        var result = new SubscriptionDownloadResult
        {
            Ok = true,
            Body = body,
            UsedChannel = channelName
        };

        if (resp.Headers.TryGetValues("Subscription-Userinfo", out var userInfoVals))
            ParseUserInfoHeader(string.Join(";", userInfoVals), result);

        if (resp.Headers.TryGetValues("Profile-Title", out var titleVals))
            result.SuggestedTitle = DecodeProfileTitle(titleVals.FirstOrDefault() ?? "");

        if (string.IsNullOrWhiteSpace(result.SuggestedTitle))
        {
            var cd = resp.Content.Headers.ContentDisposition;
            var fileName = cd?.FileNameStar ?? cd?.FileName;
            if (!string.IsNullOrWhiteSpace(fileName))
                result.SuggestedTitle = Path.GetFileNameWithoutExtension(fileName.Trim().Trim('"'));
        }

        if (string.IsNullOrWhiteSpace(result.SuggestedTitle))
            result.SuggestedTitle = uri.Host;

        return result;
    }

    public static void ParseUserInfoHeader(string header, SubscriptionDownloadResult target)
    {
        if (string.IsNullOrWhiteSpace(header)) return;
        long up = 0, down = 0, total = 0, expire = 0;
        foreach (var part in header.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            if (eq <= 0) continue;
            var k = part[..eq].Trim().ToLowerInvariant();
            var v = part[(eq + 1)..].Trim();
            if (!long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var num)) continue;
            switch (k)
            {
                case "upload": up = Math.Max(0, num); break;
                case "download": down = Math.Max(0, num); break;
                case "total": total = Math.Max(0, num); break;
                case "expire": expire = Math.Max(0, num); break;
            }
        }

        target.UploadBytes = up;
        target.DownloadBytes = down;
        if (total > 0)
        {
            target.TotalBytes = total;
            target.HasQuota = true;
        }
        if (expire > 0)
        {
            try { target.ExpireAtUtc = DateTimeOffset.FromUnixTimeSeconds(expire).UtcDateTime; }
            catch { }
        }
    }

    private static string DecodeProfileTitle(string raw)
    {
        var s = (raw ?? "").Trim();
        if (s.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
        {
            try { return Encoding.UTF8.GetString(Convert.FromBase64String(s[7..].Trim())).Trim(); }
            catch { }
        }
        return Uri.UnescapeDataString(s);
    }

    private static string DescribeException(Exception ex)
    {
        if (ex is TaskCanceledException) return "连接或读取超时";
        if (ex.InnerException != null) return $"{ex.Message} ({ex.InnerException.Message})";
        return ex.Message;
    }
}
