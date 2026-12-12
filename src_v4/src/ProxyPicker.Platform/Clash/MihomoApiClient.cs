using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Text;
using System.Threading;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Json;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Platform.Clash
{
    /// <summary>
    /// 无锁并发官方 mihomo 控制 API 客户端（优先命名管道，其次本地回环 HTTP）：
    /// - 严格 16 MiB 响应防 OOM 上限；
    /// - 真 CancellationToken 取消关闭句柄防超时挂死；
    /// - 探测节点连通性支持 expected=200-499，避免对 OpenAI / Claude / GitHub API 返回 401/404 误判不通。
    /// </summary>
    public sealed class MihomoApiClient : IMihomoClient, IMultiClientDiscoveryClient
    {
        const int MaxResponseBytes = 16 * 1024 * 1024;
        readonly ClientDiscoveryService _discovery;

        public ClientEnvironment CurrentEnvironment => _discovery.Detect(false);

        public MihomoApiClient(ClientDiscoveryService discovery)
        {
            _discovery = discovery ?? new ClientDiscoveryService();
        }

        public ClientEnvironment RefreshEnvironment(bool force = false) => _discovery.Detect(force);

        public List<ClientEnvironment> GetAvailableClients(bool force = false) => _discovery.DetectAllAvailable(force);

        public void SetPreferredClientKey(string clientKey) => _discovery.SetPreferredClientKey(clientKey);

        public MihomoJsonResult GetJson(string path, int timeoutMs = 3500, CancellationToken ct = default)
        {
            var resp = SendRaw("GET", path, null, timeoutMs, ct);
            if (!resp.Ok)
                return new MihomoJsonResult { Ok = false, StatusCode = resp.StatusCode, Error = resp.Error };
            var data = JsonCodec.ParseObject(resp.Body);
            if (data == null && !string.IsNullOrWhiteSpace(resp.Body))
                return new MihomoJsonResult { Ok = false, StatusCode = resp.StatusCode, Error = "响应不是有效 JSON 对象" };
            return new MihomoJsonResult { Ok = true, StatusCode = resp.StatusCode, Data = data ?? new Dictionary<string, object>() };
        }

        public MihomoWriteResult PutConfigPayload(string yamlPayload, int timeoutMs = 8000, CancellationToken ct = default)
        {
            string body = JsonCodec.Stringify(new Dictionary<string, object> { ["payload"] = yamlPayload ?? "" });
            var resp = SendRaw("PUT", "/configs?force=true", body, timeoutMs, ct);
            return new MihomoWriteResult { Ok = resp.Ok, StatusCode = resp.StatusCode, Error = resp.Error };
        }

        public MihomoWriteResult SwitchProxyGroup(string groupName, string targetName, int timeoutMs = 4000, CancellationToken ct = default)
        {
            string path = "/proxies/" + Uri.EscapeDataString(groupName ?? "");
            string body = JsonCodec.Stringify(new Dictionary<string, object> { ["name"] = targetName ?? "" });
            var resp = SendRaw("PUT", path, body, timeoutMs, ct);
            return new MihomoWriteResult { Ok = resp.Ok, StatusCode = resp.StatusCode, Error = resp.Error };
        }

        [Obsolete("T59 已退役通用解固定组 API 在生产中的使用")]
        public MihomoWriteResult UnfixProxyGroup(string groupName, int timeoutMs = 4000, CancellationToken ct = default)
        {
            string path = "/proxies/" + Uri.EscapeDataString(groupName ?? "");
            var resp = SendRaw("DELETE", path, null, timeoutMs, ct);
            return new MihomoWriteResult { Ok = resp.Ok, StatusCode = resp.StatusCode, Error = resp.Error };
        }

        public MihomoWriteResult PatchMode(string mode, int timeoutMs = 4000, CancellationToken ct = default)
        {
            string body = JsonCodec.Stringify(new Dictionary<string, object> { ["mode"] = (mode ?? "rule").Trim().ToLowerInvariant() });
            var resp = SendRaw("PATCH", "/configs", body, timeoutMs, ct);
            return new MihomoWriteResult { Ok = resp.Ok, StatusCode = resp.StatusCode, Error = resp.Error };
        }

        public MihomoWriteResult CloseConnection(string connectionId, int timeoutMs = 2500, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(connectionId))
                return new MihomoWriteResult { Ok = false, Error = "连接 ID 为空" };
            var resp = SendRaw("DELETE", "/connections/" + Uri.EscapeDataString(connectionId), null, timeoutMs, ct);
            return new MihomoWriteResult { Ok = resp.Ok, StatusCode = resp.StatusCode, Error = resp.Error };
        }

        public ServiceProbeResult ProbeProxyDelay(string proxyName, ConnectivityProbeTarget target, int timeoutMs = 5000, CancellationToken ct = default)
        {
            var res = new ServiceProbeResult
            {
                TargetId = target?.Id ?? "",
                DisplayName = target?.DisplayName ?? "",
                Url = target?.Url ?? "",
                Reachable = false,
                Status = ServiceProbeStatus.TimeoutOrUnreachable,
                DelayMs = -1
            };
            if (string.IsNullOrWhiteSpace(proxyName) || target == null || string.IsNullOrWhiteSpace(target.Url))
            {
                res.Error = "参数无效";
                return res;
            }

            int clamped = Math.Max(1500, Math.Min(12000, timeoutMs));
            string basePath = "/proxies/" + Uri.EscapeDataString(proxyName) +
                              "/delay?timeout=" + clamped +
                              "&url=" + Uri.EscapeDataString(target.Url);

            // 1. 先探测 200-399 直达（正常访问成功）
            var r200 = GetJson(basePath + "&expected=200-399", clamped + 1500, ct);
            if (r200.Ok && r200.Data != null)
            {
                int delay = JsonCodec.Int(r200.Data, "delay", -1);
                if (delay > 0)
                {
                    res.Reachable = true;
                    res.Status = ServiceProbeStatus.Reachable;
                    res.DelayMs = delay;
                    return res;
                }
            }

            // 2. 若返回非 200-399（如 401/403 需登录、429 被限流、404 等），进一步精准区分状态，绝不笼统归类
            string errText = r200.Error ?? "";
            bool statusMismatch = r200.StatusCode == 503 && (errText.IndexOf("status", StringComparison.OrdinalIgnoreCase) >= 0 || errText.IndexOf("expected", StringComparison.OrdinalIgnoreCase) >= 0);
            if (statusMismatch)
            {
                // 查 401 / 403 / 404（网络可达但接口要求登录或鉴权）
                var rAuth = GetJson(basePath + "&expected=401,403,404", Math.Min(3500, clamped) + 1000, ct);
                if (rAuth.Ok && rAuth.Data != null)
                {
                    int d = JsonCodec.Int(rAuth.Data, "delay", -1);
                    if (d > 0)
                    {
                        res.Reachable = true;
                        res.Status = ServiceProbeStatus.AuthRequired;
                        res.DelayMs = d;
                        return res;
                    }
                }
                // 查 429（被限流）
                var r429 = GetJson(basePath + "&expected=429", Math.Min(3500, clamped) + 1000, ct);
                if (r429.Ok && r429.Data != null)
                {
                    int d = JsonCodec.Int(r429.Data, "delay", -1);
                    if (d > 0)
                    {
                        res.Reachable = true;
                        res.RateLimitedOrBlocked = true;
                        res.Status = ServiceProbeStatus.RateLimited;
                        res.DelayMs = d;
                        res.Error = "接口返回 429 被限流";
                        return res;
                    }
                }
                // 查 500-599（服务异常）
                var r5xx = GetJson(basePath + "&expected=500-599", Math.Min(3500, clamped) + 1000, ct);
                if (r5xx.Ok && r5xx.Data != null)
                {
                    int d = JsonCodec.Int(r5xx.Data, "delay", -1);
                    if (d > 0)
                    {
                        res.Reachable = false;
                        res.Status = ServiceProbeStatus.ServerError;
                        res.DelayMs = d;
                        res.Error = "远端服务返回 5xx";
                        return res;
                    }
                }
            }

            // 兼容极少数旧版内核不支持 expected 参数的情况
            if (!r200.Ok && r200.StatusCode == 400 && errText.IndexOf("expected", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                var r2 = GetJson(basePath, clamped + 1500, ct);
                if (r2.Ok && r2.Data != null)
                {
                    int d2 = JsonCodec.Int(r2.Data, "delay", -1);
                    if (d2 > 0) { res.Reachable = true; res.Status = ServiceProbeStatus.Reachable; res.DelayMs = d2; return res; }
                }
                res.Error = r2.Error;
                return res;
            }

            res.Status = ServiceProbeStatus.TimeoutOrUnreachable;
            res.Error = string.IsNullOrWhiteSpace(errText) ? "超时或不可达" : errText;
            return res;
        }

        sealed class RawHttpResp
        {
            public bool Ok;
            public int StatusCode;
            public string Body = "";
            public string Error = "";
        }

        RawHttpResp SendRaw(string method, string path, string jsonBody, int timeoutMs, CancellationToken ct)
        {
            var env = _discovery.Detect(false);
            if (!string.IsNullOrEmpty(env.PipeName))
            {
                var pipeResp = SendViaNamedPipe(env.PipeName, method, path, jsonBody, timeoutMs, ct);
                if (pipeResp.Ok || pipeResp.StatusCode > 0) return pipeResp;
                // 管道失效时刷新一次环境再尝试 HTTP
                env = _discovery.Detect(true);
                if (!string.IsNullOrEmpty(env.PipeName))
                {
                    var retry = SendViaNamedPipe(env.PipeName, method, path, jsonBody, timeoutMs, ct);
                    if (retry.Ok || retry.StatusCode > 0) return retry;
                }
            }

            if (!string.IsNullOrEmpty(env.ControllerUrl))
                return SendViaLoopbackHttp(env.ControllerUrl, env.Secret, method, path, jsonBody, timeoutMs, ct);

            return new RawHttpResp { Ok = false, Error = "未检测到运行中的 Clash 内核控制接口" };
        }

        static RawHttpResp SendViaNamedPipe(string pipeName, string method, string path, string jsonBody, int timeoutMs, CancellationToken ct)
        {
            byte[] bodyBytes = string.IsNullOrEmpty(jsonBody) ? new byte[0] : Encoding.UTF8.GetBytes(jsonBody);
            var sb = new StringBuilder();
            sb.Append(method).Append(' ').Append(path).Append(" HTTP/1.1\r\n");
            sb.Append("Host: localhost\r\n");
            sb.Append("Connection: close\r\n");
            if (bodyBytes.Length > 0)
            {
                sb.Append("Content-Type: application/json\r\n");
                sb.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
            }
            sb.Append("\r\n");
            byte[] headerBytes = Encoding.ASCII.GetBytes(sb.ToString());

            using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                linked.CancelAfter(Math.Max(1000, timeoutMs));
                using (linked.Token.Register(() => { try { pipe.Dispose(); } catch { } }))
                {
                    try
                    {
                        pipe.Connect(Math.Min(2500, Math.Max(800, timeoutMs)));
                        pipe.Write(headerBytes, 0, headerBytes.Length);
                        if (bodyBytes.Length > 0) pipe.Write(bodyBytes, 0, bodyBytes.Length);
                        pipe.Flush();

                        byte[] raw = ReadHttpResponseBounded(pipe, linked.Token);
                        return ParseRawHttp(raw);
                    }
                    catch (OperationCanceledException)
                    {
                        return new RawHttpResp { Ok = false, Error = "请求超时" };
                    }
                    catch (ObjectDisposedException)
                    {
                        return new RawHttpResp { Ok = false, Error = "请求超时" };
                    }
                    catch (Exception ex)
                    {
                        return new RawHttpResp { Ok = false, Error = ex.Message };
                    }
                }
            }
        }

        static byte[] ReadHttpResponseBounded(Stream stream, CancellationToken ct)
        {
            using (var ms = new MemoryStream())
            {
                byte[] buf = new byte[8192];
                int headerEnd = -1;
                int contentLength = -1;
                bool isChunked = false;
                bool isNoBodyStatus = false;

                while (!ct.IsCancellationRequested)
                {
                    int n = stream.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    if (ms.Length + n > MaxResponseBytes)
                        throw new InvalidOperationException("内核响应超过 16 MiB 安全上限");
                    ms.Write(buf, 0, n);

                    if (headerEnd < 0)
                    {
                        byte[] cur = ms.ToArray();
                        headerEnd = FindHeaderEnd(cur);
                        if (headerEnd >= 0)
                        {
                            string hdr = Encoding.ASCII.GetString(cur, 0, headerEnd);
                            ParseResponseHeaders(hdr, out contentLength, out isChunked, out isNoBodyStatus);
                            if (isNoBodyStatus) break;
                        }
                    }

                    if (headerEnd >= 0)
                    {
                        int bodyLen = (int)ms.Length - (headerEnd + 4);
                        if (contentLength >= 0 && bodyLen >= contentLength) break;
                        if (isChunked && bodyLen >= 5)
                        {
                            byte[] cur = ms.ToArray();
                            string tail = Encoding.ASCII.GetString(cur, Math.Max(headerEnd + 4, cur.Length - 12), Math.Min(12, cur.Length - (headerEnd + 4)));
                            if (tail.Contains("0\r\n\r\n")) break;
                        }
                    }
                }
                return ms.ToArray();
            }
        }

        static int FindHeaderEnd(byte[] data)
        {
            for (int i = 0; i <= data.Length - 4; i++)
            {
                if (data[i] == 13 && data[i + 1] == 10 && data[i + 2] == 13 && data[i + 3] == 10)
                    return i;
            }
            return -1;
        }

        static void ParseResponseHeaders(string headerText, out int contentLength, out bool isChunked, out bool isNoBodyStatus)
        {
            contentLength = -1;
            isChunked = false;
            isNoBodyStatus = false;
            string[] lines = headerText.Split(new[] { "\r\n" }, StringSplitOptions.None);
            if (lines.Length > 0 && (lines[0].Contains(" 204 ") || lines[0].Contains(" 304 ")))
                isNoBodyStatus = true;

            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon <= 0) continue;
                string k = lines[i].Substring(0, colon).Trim();
                string v = lines[i].Substring(colon + 1).Trim();
                if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                    int.TryParse(v, out contentLength);
                else if (k.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) && v.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                    isChunked = true;
            }
        }

        static RawHttpResp ParseRawHttp(byte[] raw)
        {
            int hdrEnd = FindHeaderEnd(raw);
            if (hdrEnd < 0)
                return new RawHttpResp { Ok = false, Error = "内核返回了不完整的 HTTP 响应" };

            string hdrText = Encoding.ASCII.GetString(raw, 0, hdrEnd);
            string[] hdrLines = hdrText.Split(new[] { "\r\n" }, StringSplitOptions.None);
            int code = 0;
            if (hdrLines.Length > 0)
            {
                string[] parts = hdrLines[0].Split(' ');
                if (parts.Length >= 2) int.TryParse(parts[1], out code);
            }

            int bodyOffset = hdrEnd + 4;
            int bodyLen = Math.Max(0, raw.Length - bodyOffset);
            bool chunked = hdrText.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0;
            string body = chunked
                ? DecodeChunked(raw, bodyOffset, bodyLen)
                : Encoding.UTF8.GetString(raw, bodyOffset, bodyLen);

            bool ok = code >= 200 && code < 300;
            return new RawHttpResp
            {
                Ok = ok,
                StatusCode = code,
                Body = body,
                Error = ok ? "" : (string.IsNullOrWhiteSpace(body) ? ("HTTP " + code) : body.Trim())
            };
        }

        static string DecodeChunked(byte[] raw, int offset, int length)
        {
            using (var ms = new MemoryStream())
            {
                int pos = offset;
                int end = offset + length;
                while (pos < end)
                {
                    int lineEnd = -1;
                    for (int i = pos; i <= end - 2; i++)
                    {
                        if (raw[i] == 13 && raw[i + 1] == 10) { lineEnd = i; break; }
                    }
                    if (lineEnd < 0) break;
                    string hex = Encoding.ASCII.GetString(raw, pos, lineEnd - pos).Split(';')[0].Trim();
                    int chunkSize;
                    if (!int.TryParse(hex, System.Globalization.NumberStyles.HexNumber, null, out chunkSize) || chunkSize <= 0)
                        break;
                    pos = lineEnd + 2;
                    int copy = Math.Min(chunkSize, end - pos);
                    ms.Write(raw, pos, copy);
                    pos += copy + 2;
                }
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        static RawHttpResp SendViaLoopbackHttp(string baseUrl, string secret, string method, string path, string jsonBody, int timeoutMs, CancellationToken ct)
        {
            Uri uri;
            if (!Uri.TryCreate(baseUrl.TrimEnd('/') + path, UriKind.Absolute, out uri) || !uri.IsLoopback)
                return new RawHttpResp { Ok = false, Error = "出于安全限制，仅允许访问本机回环控制地址" };
            if (ct.IsCancellationRequested)
                return new RawHttpResp { Ok = false, Error = "请求已取消" };

            var req = (HttpWebRequest)WebRequest.Create(uri);
            req.Method = method;
            req.Timeout = Math.Max(1000, timeoutMs);
            req.ReadWriteTimeout = Math.Max(1000, timeoutMs);
            req.Proxy = null; // 绝对不走系统代理，防死循环
            if (!string.IsNullOrEmpty(secret))
                req.Headers["Authorization"] = "Bearer " + secret;

            using (ct.Register(() => { try { req.Abort(); } catch { } }))
            {
                try
                {
                    if (!string.IsNullOrEmpty(jsonBody))
                    {
                        byte[] data = Encoding.UTF8.GetBytes(jsonBody);
                        req.ContentType = "application/json";
                        req.ContentLength = data.Length;
                        using (var s = req.GetRequestStream()) s.Write(data, 0, data.Length);
                    }

                    using (var resp = (HttpWebResponse)req.GetResponse())
                    using (var sr = new StreamReader(resp.GetResponseStream() ?? Stream.Null, Encoding.UTF8))
                    {
                        int code = (int)resp.StatusCode;
                        string body = sr.ReadToEnd();
                        return new RawHttpResp { Ok = code >= 200 && code < 300, StatusCode = code, Body = body };
                    }
                }
                catch (WebException wex)
                {
                    if (ct.IsCancellationRequested)
                        return new RawHttpResp { Ok = false, Error = "请求已取消" };
                    if (wex.Response is HttpWebResponse errResp)
                    {
                        using (errResp)
                        using (var sr = new StreamReader(errResp.GetResponseStream() ?? Stream.Null, Encoding.UTF8))
                        {
                            string errBody = sr.ReadToEnd();
                            return new RawHttpResp { Ok = false, StatusCode = (int)errResp.StatusCode, Error = string.IsNullOrWhiteSpace(errBody) ? wex.Message : errBody.Trim() };
                        }
                    }
                    return new RawHttpResp { Ok = false, Error = wex.Message };
                }
                catch (Exception ex)
                {
                    return new RawHttpResp { Ok = false, Error = ct.IsCancellationRequested ? "请求已取消" : ex.Message };
                }
            }
        }
    }
}
