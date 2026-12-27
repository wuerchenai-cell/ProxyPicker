using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ProxyPicker.Core;
using ProxyPicker.Core.Apps;
using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Intelligence;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Profiles;
using ProxyPicker.Core.Storage;
using Xunit;

namespace ProxyPicker.Tests;

[Collection("RealMihomoKernel")]
public sealed class EndToEndCoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _runtimeDir;

    public EndToEndCoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ProxyPickerNextTests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
        _runtimeDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "runtime"));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void SubscriptionConverter_SupportsAllFormatsAndRejectsHtml()
    {
        // 1. 多协议分享链接 + Base64 编码订阅
        var vmessJson = JsonSerializer.Serialize(new
        {
            v = "2", ps = "日本东京 VMess", add = "jp.example.com", port = 443,
            id = "11111111-2222-3333-4444-555555555555", aid = 0, scy = "auto",
            net = "ws", path = "/ws", host = "jp.example.com", tls = "tls", sni = "jp.example.com"
        });
        var vmessUri = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(vmessJson));
        var ssCred = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:secret-pass"));
        var links = string.Join("\n", new[]
        {
            vmessUri,
            "vless://11111111-2222-3333-4444-555555555555@us.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=abc123&sid=01ab&type=tcp&flow=xtls-rprx-vision#%E7%BE%8E%E5%9B%BD%20Reality",
            "trojan://pass123@sg.example.com:443?sni=sg.example.com#%E6%96%B0%E5%8A%A0%E5%9D%A1Trojan",
            $"ss://{ssCred}@hk.example.com:8388#%E9%A6%99%E6%B8%AFSS",
            "hy2://hy2pass@kr.example.com:8443?sni=kr.example.com&insecure=1#%E9%9F%A9%E5%9B%BDHY2",
            "tuic://11111111-2222-3333-4444-555555555555:tuicpass@uk.example.com:443?sni=uk.example.com#%E8%8B%B1%E5%9B%BDTUIC",
            "socks5://user:pwd@127.0.0.1:1080#%E6%9C%AC%E5%9C%B0SOCKS"
        });
        var b64Bundle = Convert.ToBase64String(Encoding.UTF8.GetBytes(links));

        var parsed = SubscriptionConverter.Parse(b64Bundle, "全协议测试");
        Assert.True(parsed.Ok, parsed.Error);
        Assert.Equal(7, parsed.ProxyCount);
        Assert.Equal("Base64-ShareLinks", parsed.DetectedFormat);
        Assert.Contains("proxy-groups:", parsed.NormalizedYaml);
        Assert.Contains("reality-opts", parsed.NormalizedYaml);

        // 2. HTML 错误页必须被明确识别并给出人话提示
        var htmlRes = SubscriptionConverter.Parse("<!DOCTYPE html><html><title>403 Forbidden</title><body>Blocked</body></html>");
        Assert.False(htmlRes.Ok);
        Assert.Contains("HTML", htmlRes.Error);
    }

    [Fact]
    public async Task RealMihomo_FullLifecycle_GzipSubscription_Modes_Apps_And_FixedIp_Traffic()
    {
        Assert.True(File.Exists(Path.Combine(_runtimeDir, "mihomo.exe")), $"缺少测试内核: {_runtimeDir}");

        // 1. 启动本地模拟机场 HTTP 服务器（返回 GZip 压缩 + Subscription-Userinfo + Base64 中文机场名 + 标准 YAML）
        int subPort = GetFreeTcpPort();
        int mockTargetPort = GetFreeTcpPort();
        int mockFixedProxyPort = GetFreeTcpPort();

        const string sampleYaml = """
            proxies:
              - { name: "🇭🇰 香港 01", type: socks5, server: 127.0.0.1, port: 19991 }
              - { name: "🇯🇵 日本 01", type: socks5, server: 127.0.0.1, port: 19992 }
              - { name: "🇺🇸 美国 01", type: socks5, server: 127.0.0.1, port: 19993 }
            proxy-groups:
              - name: "节点选择"
                type: select
                proxies:
                  - "🇭🇰 香港 01"
                  - "🇯🇵 日本 01"
                  - "🇺🇸 美国 01"
                  - DIRECT
            rules:
              - DOMAIN-SUFFIX,local,DIRECT
              - MATCH,节点选择
            """;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        using var subServer = StartMockSubscriptionServer(subPort, sampleYaml, "测试高速机场");
        using var targetServer = StartMockEchoTargetServer(mockTargetPort, "HELLO_VIA_FIXED_IP");
        using var fixedHttpProxy = StartMockHttpForwardProxy(mockFixedProxyPort, out var proxyHitCounter);

        using var controller = new ProxyEngineController(
            customDataDir: _tempDir,
            customRuntimeDir: _runtimeDir,
            dryRunNoHostMutation: true);

        // 2. 零订阅也能先拉起内核并正常开启/关闭系统代理
        var startRes = await controller.StartCoreAsync(enableSystemProxy: true, enableTun: false, ct: cts.Token);
        Assert.True(startRes.Ok, startRes.Message + " " + startRes.Detail);

        var st1 = await controller.GetStatusSnapshotAsync(cts.Token);
        Assert.True(st1.CoreRunning);
        Assert.True(st1.CorePid > 0);
        Assert.True(st1.SystemProxyEnabled);
        Assert.False(string.IsNullOrWhiteSpace(st1.CoreVersion));

        // 3. 通过 HTTP + GZip 导入模拟机场订阅并验证中文名、流量配额、节点数与激活生效
        var impRes = await controller.ImportSubscriptionFromUrlAsync(
            $"http://127.0.0.1:{subPort}/sub",
            customName: null,
            downloadMode: SubscriptionDownloadMode.Direct,
            activateNow: true,
            ct: cts.Token);
        Assert.True(impRes.Ok, impRes.Message + " | " + impRes.Detail);

        var profiles = controller.GetProfiles();
        Assert.Single(profiles);
        Assert.Equal("测试高速机场", profiles[0].Name);
        Assert.Equal(3, profiles[0].ProxyCount);
        Assert.True(profiles[0].HasQuota);
        Assert.Equal(100L * 1024 * 1024 * 1024, profiles[0].TotalBytes);

        // 4. 验证 Clash 三大路由模式（Rule -> Global -> Direct -> Rule）真实热切换且 Mihomo REST 回读一致！
        var modeGlobal = await controller.SetRoutingModeAsync(RoutingMode.Global, cts.Token);
        Assert.True(modeGlobal.Ok, modeGlobal.Message);
        Assert.Equal("global", await QueryLiveMihomoModeAsync(controller.Kernel.ActiveControllerPort, controller.Kernel.ControllerSecret));

        var modeDirect = await controller.SetRoutingModeAsync(RoutingMode.Direct, cts.Token);
        Assert.True(modeDirect.Ok, modeDirect.Message);
        Assert.Equal("direct", await QueryLiveMihomoModeAsync(controller.Kernel.ActiveControllerPort, controller.Kernel.ControllerSecret));

        var modeRule = await controller.SetRoutingModeAsync(RoutingMode.Rule, cts.Token);
        Assert.True(modeRule.Ok, modeRule.Message);
        Assert.Equal("rule", await QueryLiveMihomoModeAsync(controller.Kernel.ActiveControllerPort, controller.Kernel.ControllerSecret));

        // 5. 验证策略组节点切换真实生效
        var selRes = await controller.SelectProxyAsync("节点选择", "🇯🇵 日本 01", cts.Token);
        Assert.True(selRes.Ok, selRes.Message);
        var ov = await controller.GetProxiesAsync(cts.Token);
        var grp = ov.Groups.First(g => g.Name == "节点选择");
        Assert.Equal("🇯🇵 日本 01", grp.Now);

        // 6. 验证固定 IP 通道（DPAPI 加密 + Direct 落地到本机模拟 HTTP 代理）真实转发流量并通过专属探针端口穿透！
        var saveFip = await controller.SaveFixedIpAsync(new FixedIpChannel
        {
            Name = "本地自测固定落地",
            Protocol = "http",
            Server = "127.0.0.1",
            Port = mockFixedProxyPort,
            Username = "demo",
            PlainPasswordInput = "p@ssw0rd_secret",
            FrontHopMode = FrontHopMode.Direct,
            AllowUdp = false,
            FailClosed = true,
            Enabled = true
        }, cts.Token);
        Assert.True(saveFip.Ok, saveFip.Message + " | " + saveFip.Detail);

        var fips = controller.GetFixedIps();
        Assert.Single(fips);
        Assert.True(fips[0].HasPassword);
        Assert.Null(fips[0].PlainPasswordInput); // 落盘与内存中绝不保留明文密码输入字段
        Assert.NotEqual("p@ssw0rd_secret", fips[0].ProtectedPassword);

        // 通过 Mihomo 分配给该固定 IP 的权威已核对探针端口真正请求目标服务，验证真实流量穿过了模拟固定 IP 落地代理！
        int probePort = RuntimeConfigCompiler.ResolveProbePortForFixedIp(controller.ActiveCompiledConfig, fips[0].Id);
        Assert.True(probePort > 0);
        using (var probeHandler = new SocketsHttpHandler { UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{probePort}") })
        using (var probeHttp = new HttpClient(probeHandler) { Timeout = TimeSpan.FromSeconds(8) })
        {
            var body = await probeHttp.GetStringAsync($"http://127.0.0.1:{mockTargetPort}/ping", cts.Token);
            Assert.Equal("HELLO_VIA_FIXED_IP", body);
        }
        Assert.True(Volatile.Read(ref proxyHitCounter[0]) >= 1, "流量必须真实经过固定 IP 落地代理");

        // 7. 验证应用分流（含精确路径 + 固定 IP QUIC/UDP 防漏 + 白名单模式）真实编译且通过真内核热重载！
        var appRuleRes = await controller.SaveAppRuleAsync(new AppRuleEntry
        {
            AppName = "测试专用浏览器",
            ExeName = "chrome.exe",
            FullPath = @"C:\CustomBrowser\chrome.exe",
            MatchByFullPath = true,
            Policy = AppRoutingPolicy.FixedIp,
            FixedIpId = fips[0].Id,
            Enabled = true
        }, cts.Token);
        Assert.True(appRuleRes.Ok, appRuleRes.Message + " | " + appRuleRes.Detail);

        var wlRes = await controller.SetWhitelistModeAsync(true, cts.Token);
        Assert.True(wlRes.Ok, wlRes.Message);

        var liveConfigText = await File.ReadAllTextAsync(controller.Kernel.RuntimeConfigPath, cts.Token);
        Assert.Contains(@"PROCESS-PATH,C:\CustomBrowser\chrome.exe,PP_FIXED_", liveConfigText);
        Assert.Contains(@"AND,((NETWORK,UDP),(PROCESS-PATH,C:\CustomBrowser\chrome.exe)),REJECT", liveConfigText);
        Assert.Contains("MATCH,DIRECT", liveConfigText);

        // 8. 验证固定 IP 停用后触发 Fail-Closed 保护（严格 REJECT，绝不降级直连）
        fips[0].Enabled = false;
        fips[0].PlainPasswordInput = null;
        var disableFip = await controller.SaveFixedIpAsync(fips[0], cts.Token);
        Assert.True(disableFip.Ok, disableFip.Message);
        var failClosedYaml = await File.ReadAllTextAsync(controller.Kernel.RuntimeConfigPath, cts.Token);
        Assert.Contains(@"PROCESS-PATH,C:\CustomBrowser\chrome.exe,REJECT", failClosedYaml);

        // 9. 验证 TUN 配置编译块能真实通过 mihomo -t 预检（不改动宿主机网卡，仅验证内核接受配置）
        var tunCompiled = RuntimeConfigCompiler.Compile(
            sampleYaml,
            controller.GetSettings(),
            controller.Store.LoadAppRules(),
            controller.GetFixedIps(),
            controller.Kernel.ControllerSecret,
            controller.Kernel.ActiveMixedPort,
            controller.Kernel.ActiveControllerPort,
            controller.Kernel.ActiveProbePort,
            tunActive: true);
        Assert.Contains("enhanced-mode: fake-ip", tunCompiled.Yaml);
        var tunValidate = await controller.Kernel.ValidateConfigAsync(tunCompiled.Yaml, cts.Token);
        Assert.True(tunValidate.Ok, tunValidate.Message + " | " + tunValidate.Detail);

        // 10. 验证一键关闭代理彻底清理内核进程与系统代理
        var stopRes = await controller.StopCoreAsync(cts.Token);
        Assert.True(stopRes.Ok);
        var stFinal = await controller.GetStatusSnapshotAsync(cts.Token);
        Assert.False(stFinal.CoreRunning);
        Assert.False(stFinal.SystemProxyEnabled);
        Assert.Equal(0, stFinal.CorePid);
    }

    [Fact]
    public void OfflineMmdb_And_WindowsAppDiscovery_WorkInRealEnvironment()
    {
        using var ipSvc = new IpQualityService(_runtimeDir);
        var lookup = ipSvc.LookupOfflineOnly("8.8.8.8");
        Assert.True(lookup.Ok);
        Assert.Equal("AS15169", lookup.Asn);
        Assert.Contains("Google", lookup.Org, StringComparison.OrdinalIgnoreCase);

        var discovery = new WindowsAppDiscoveryService();
        var apps = discovery.DiscoverApps(new List<AppRuleEntry>());
        Assert.NotEmpty(apps);
    }

    [Fact]
    public async Task ComplexAirportYaml_PreservesProvidersAndSniffer_And_CleansConflictingPorts()
    {
        const string complexAirportYaml = """
            port: 7890
            socks-port: 7891
            external-controller: 0.0.0.0:9090
            sniffer:
              enable: true
              parse-pure-ip: true
              sniff:
                TLS:
                  ports: [443, 8443]
                HTTP:
                  ports: [80, 8080-8880]
            proxies:
              - { name: "🇭🇰 HK IEPL 01", type: vless, server: hk.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, udp: true, flow: xtls-rprx-vision }
              - { name: "🇸🇬 SG HY2 01", type: hysteria2, server: sg.example.com, port: 8443, password: demo-password, sni: sg.example.com }
            proxy-groups:
              - name: "🚀 节点选择"
                type: select
                proxies:
                  - "♻️ 自动选择"
                  - "🇭🇰 HK IEPL 01"
                  - "🇸🇬 SG HY2 01"
                  - DIRECT
              - name: "♻️ 自动选择"
                type: url-test
                url: https://www.gstatic.com/generate_204
                interval: 300
                proxies:
                  - "🇭🇰 HK IEPL 01"
                  - "🇸🇬 SG HY2 01"
            rules:
              - DOMAIN-SUFFIX,openai.com,🚀 节点选择
              - GEOIP,CN,DIRECT
              - MATCH,🚀 节点选择
            """;

        var parsed = SubscriptionConverter.Parse(complexAirportYaml, "复杂机场");
        Assert.True(parsed.Ok, parsed.Error);

        using var controller = new ProxyEngineController(_tempDir, _runtimeDir, dryRunNoHostMutation: true);
        var imp = await controller.ImportSubscriptionFromTextAsync("复杂机场", complexAirportYaml, ProfileSourceKind.YamlText, activateNow: true);
        Assert.True(imp.Ok, imp.Message + " | " + imp.Detail);

        var compiled = RuntimeConfigCompiler.Compile(
            controller.GetProfileRawYaml(controller.GetProfiles()[0].Id),
            controller.GetSettings(),
            new List<AppRuleEntry>(),
            new List<FixedIpChannel>(),
            "test-secret",
            17897,
            19190,
            17999,
            tunActive: false);

        Assert.Contains("sniffer:", compiled.Yaml);
        Assert.Contains("🚀 节点选择", compiled.Yaml);
        Assert.DoesNotContain("\nport: 7890", compiled.Yaml);
        Assert.DoesNotContain("socks-port: 7891", compiled.Yaml);

        var check = await controller.Kernel.ValidateConfigAsync(compiled.Yaml);
        Assert.True(check.Ok, check.Message + " | " + check.Detail);
    }

    [Fact]
    public async Task PersistenceAcrossRestart_And_BackupRedactsSecrets()
    {
        const string yaml = """
            proxies:
              - { name: "NodeA", type: socks5, server: 127.0.0.1, port: 19981 }
            proxy-groups:
              - { name: "PROXY", type: select, proxies: ["NodeA", "DIRECT"] }
            rules:
              - MATCH,PROXY
            """;

        using (var c1 = new ProxyEngineController(_tempDir, _runtimeDir, dryRunNoHostMutation: true))
        {
            Assert.True((await c1.ImportSubscriptionFromTextAsync("主力", yaml)).Ok);
            Assert.True((await c1.SetRoutingModeAsync(RoutingMode.Global)).Ok);
            Assert.True((await c1.SaveFixedIpAsync(new FixedIpChannel
            {
                Name = "美西住宅",
                Protocol = "socks5",
                Server = "203.0.113.88",
                Port = 10800,
                Username = "u1",
                PlainPasswordInput = "TopSecret#9988",
                FrontHopMode = FrontHopMode.FollowPrimary,
                Enabled = true
            })).Ok);
            Assert.True((await c1.SaveAppRuleAsync(new AppRuleEntry
            {
                AppName = "Cursor",
                ExeName = "Cursor.exe",
                FullPath = @"C:\Apps\Cursor\Cursor.exe",
                MatchByFullPath = true,
                Policy = AppRoutingPolicy.Proxy,
                Enabled = true
            })).Ok);
        }

        // 模拟软件完全退出后重新启动
        using (var c2 = new ProxyEngineController(_tempDir, _runtimeDir, dryRunNoHostMutation: true))
        {
            Assert.Equal(RoutingMode.Global, c2.GetSettings().RoutingMode);
            Assert.Single(c2.GetProfiles());
            Assert.Single(c2.GetFixedIps());
            Assert.True(ConfigStore.TryUnprotectSecret(c2.GetFixedIps()[0].ProtectedPassword, out var plain));
            Assert.Equal("TopSecret#9988", plain);

            var backup = c2.Store.ExportSanitizedDiagnosticJson();
            Assert.DoesNotContain("TopSecret#9988", backup);
            Assert.DoesNotContain(c2.GetFixedIps()[0].ProtectedPassword, backup);
            Assert.DoesNotContain("NodeA", backup);
        }
    }

    private static async Task<string> QueryLiveMihomoModeAsync(int ctrlPort, string secret)
    {
        using var http = new HttpClient();
        using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{ctrlPort}/configs");
        req.Headers.Add("Authorization", "Bearer " + secret);
        using var resp = await http.SendAsync(req);
        resp.EnsureSuccessStatusCode();
        var json = await resp.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("mode").GetString() ?? "";
    }

    private static int GetFreeTcpPort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private static IDisposable StartMockSubscriptionServer(int port, string yamlBody, string chineseTitle)
    {
        var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (listener.IsListening)
            {
                try
                {
                    var ctx = await listener.GetContextAsync();
                    ctx.Response.Headers.Add("Subscription-Userinfo", $"upload=1073741824; download=2147483648; total={100L * 1024 * 1024 * 1024}; expire=1893456000");
                    ctx.Response.Headers.Add("Profile-Title", "base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(chineseTitle)));
                    ctx.Response.Headers.Add("Content-Encoding", "gzip");
                    ctx.Response.ContentType = "text/yaml; charset=utf-8";
                    using (var gz = new GZipStream(ctx.Response.OutputStream, CompressionMode.Compress, leaveOpen: true))
                    {
                        var bytes = Encoding.UTF8.GetBytes(yamlBody);
                        await gz.WriteAsync(bytes);
                    }
                    ctx.Response.Close();
                }
                catch { break; }
            }
        });
        return listener;
    }

    private static IDisposable StartMockEchoTargetServer(int port, string payload)
    {
        var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (listener.IsListening)
            {
                try
                {
                    var ctx = await listener.GetContextAsync();
                    var bytes = Encoding.UTF8.GetBytes(payload);
                    ctx.Response.ContentLength64 = bytes.Length;
                    await ctx.Response.OutputStream.WriteAsync(bytes);
                    ctx.Response.Close();
                }
                catch { break; }
            }
        });
        return listener;
    }

    /// <summary>极简 HTTP 正向代理（支持 CONNECT 与绝对 URI 转发），用于验证 Mihomo 固定 IP 通道真穿透。</summary>
    private static IDisposable StartMockHttpForwardProxy(int port, out int[] hitCounter)
    {
        var hits = new int[1];
        hitCounter = hits;
        var tcp = new TcpListener(IPAddress.Loopback, port);
        tcp.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient client;
                try { client = await tcp.AcceptTcpClientAsync(); }
                catch { break; }

                _ = Task.Run(async () =>
                {
                    using (client)
                    using (var ns = client.GetStream())
                    {
                        try
                        {
                            var reqBuf = new byte[8192];
                            int read = await ns.ReadAsync(reqBuf);
                            if (read <= 0) return;
                            var reqText = Encoding.ASCII.GetString(reqBuf, 0, read);
                            var firstLine = reqText.Split("\r\n", 2)[0];
                            var parts = firstLine.Split(' ');
                            if (parts.Length < 2) return;
                            Interlocked.Increment(ref hits[0]);

                            if (parts[0].Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
                            {
                                var hp = parts[1].Split(':');
                                using var upstream = new TcpClient();
                                await upstream.ConnectAsync(hp[0], int.Parse(hp[1]));
                                var okBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                                await ns.WriteAsync(okBytes);
                                using var us = upstream.GetStream();
                                await Task.WhenAny(ns.CopyToAsync(us), us.CopyToAsync(ns));
                            }
                            else if (Uri.TryCreate(parts[1], UriKind.Absolute, out var uri))
                            {
                                using var upstream = new TcpClient();
                                await upstream.ConnectAsync(uri.Host, uri.Port);
                                using var us = upstream.GetStream();
                                var rewritten = reqText.Replace(parts[1], uri.PathAndQuery);
                                await us.WriteAsync(Encoding.ASCII.GetBytes(rewritten));
                                await us.CopyToAsync(ns);
                            }
                        }
                        catch { }
                    }
                });
            }
        });
        return new ActionDisposable(() => { try { tcp.Stop(); } catch { } });
    }

    private sealed class ActionDisposable(Action onDispose) : IDisposable
    {
        public void Dispose() => onDispose();
    }
}
