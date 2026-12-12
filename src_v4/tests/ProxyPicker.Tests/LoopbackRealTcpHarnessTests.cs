using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Security;
using ProxyPicker.Engine;
using ProxyPicker.Platform.Storage;
using static ProxyPicker.Tests.DualAgentLongConnectionHarnessTests;

namespace ProxyPicker.Tests
{
    /// <summary>
    /// T59 真实本机回环 TCP 长流验收夹具：
    /// 启动 3 个独立的真实本机 TcpListener（直连服务端、普通代理服务端、固定 IP 服务端），
    /// 通过真实 Socket 长流持续发送单调递增序号帧，由独立服务端独立计数与验证序号连续性，
    /// 验证：
    /// 1) 空白名单及重载后，普通代理与固定 IP 服务端收到连接数为 0；
    /// 2) 连续 10 次切换 Agent A 与主组期间，Agent B（代理长流）与微信对照（直连长流）0 断流、0 丢帧、请求 ID 与序号 100% 连续；
    /// 3) 固定 IP 通道被删除/停用后，Agent A 新建连接被 Fail-Closed 阻断，普通代理与直连服务端收到来自 A 的请求数严格为 0。
    /// </summary>
    public sealed class LoopbackRealTcpHarnessTests
    {
        sealed class IndependentLoopbackServer : IDisposable
        {
            readonly TcpListener _listener;
            readonly CancellationTokenSource _cts = new CancellationTokenSource();
            readonly ConcurrentBag<string> _receivedFrames = new ConcurrentBag<string>();
            readonly List<TcpClient> _clients = new List<TcpClient>();
            readonly object _lock = new object();
            int _acceptedCount;

            public string Name { get; }
            public int Port { get; }
            public int AcceptedCount => Volatile.Read(ref _acceptedCount);
            public IReadOnlyCollection<string> ReceivedFrames => _receivedFrames;

            public IndependentLoopbackServer(string name)
            {
                Name = name;
                _listener = new TcpListener(IPAddress.Loopback, 0);
                _listener.Start();
                Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
                _ = Task.Run(AcceptLoopAsync);
            }

            async Task AcceptLoopAsync()
            {
                while (!_cts.IsCancellationRequested)
                {
                    TcpClient client;
                    try { client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false); }
                    catch { break; }
                    Interlocked.Increment(ref _acceptedCount);
                    lock (_lock) { _clients.Add(client); }
                    _ = Task.Run(() => HandleClientAsync(client));
                }
            }

            async Task HandleClientAsync(TcpClient client)
            {
                try
                {
                    using (client)
                    using (var ns = client.GetStream())
                    using (var sr = new StreamReader(ns, Encoding.UTF8, false, 1024, leaveOpen: true))
                    using (var sw = new StreamWriter(ns, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true })
                    {
                        string line;
                        while (!_cts.IsCancellationRequested && (line = await sr.ReadLineAsync().ConfigureAwait(false)) != null)
                        {
                            _receivedFrames.Add(line);
                            await sw.WriteLineAsync("ACK|" + Name + "|" + line).ConfigureAwait(false);
                        }
                    }
                }
                catch { }
            }

            public void Dispose()
            {
                try { _cts.Cancel(); } catch { }
                try { _listener.Stop(); } catch { }
                lock (_lock)
                {
                    foreach (var c in _clients) { try { c.Close(); } catch { } }
                    _clients.Clear();
                }
            }
        }

        sealed class RealStreamSession : IDisposable
        {
            public string ConnId { get; }
            public TcpClient Client { get; }
            public StreamReader Reader { get; }
            public StreamWriter Writer { get; }
            public string RoutedServer { get; }

            public RealStreamSession(string connId, TcpClient client, string routedServer)
            {
                ConnId = connId;
                Client = client;
                RoutedServer = routedServer;
                var ns = client.GetStream();
                Reader = new StreamReader(ns, Encoding.UTF8, false, 1024, leaveOpen: true);
                Writer = new StreamWriter(ns, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };
            }

            public async Task<string> SendFrameAsync(string payload)
            {
                await Writer.WriteLineAsync(payload).ConfigureAwait(false);
                return await Reader.ReadLineAsync().ConfigureAwait(false);
            }

            public void Dispose()
            {
                try { Writer.Dispose(); } catch { }
                try { Reader.Dispose(); } catch { }
                try { Client.Close(); } catch { }
            }
        }

        /// <summary>将内核实时决策映射为对 3 个独立真实回环 TCP 服务端的真实拨号，并挂载内核 CloseConnection 真实掐断 Socket。</summary>
        sealed class LoopbackTrafficFabric : IDisposable
        {
            readonly SimulatedMihomoKernel _kernel;
            readonly IndependentLoopbackServer _directSrv;
            readonly IndependentLoopbackServer _primarySrv;
            readonly IndependentLoopbackServer _staticSrv;
            readonly ConcurrentDictionary<string, RealStreamSession> _openSockets = new ConcurrentDictionary<string, RealStreamSession>();
            int _seq;

            public LoopbackTrafficFabric(SimulatedMihomoKernel kernel, IndependentLoopbackServer directSrv, IndependentLoopbackServer primarySrv, IndependentLoopbackServer staticSrv)
            {
                _kernel = kernel;
                _directSrv = directSrv;
                _primarySrv = primarySrv;
                _staticSrv = staticSrv;
                _kernel.OnConnectionClosed = connId =>
                {
                    RealStreamSession sess;
                    if (_openSockets.TryRemove(connId, out sess))
                        sess.Dispose();
                };
            }

            public async Task<RealStreamSession> DialAsync(string exe, string path, string destHost = "api.openai.com")
            {
                string route = _kernel.EvaluateNewConnectionRoute(exe, path, "tcp", destHost);
                if (string.Equals(route, "REJECT", StringComparison.OrdinalIgnoreCase))
                    return null; // Fail-Closed 真实阻断，未触碰任何下游服务端

                IndependentLoopbackServer target;
                string chainHead;
                if (route.StartsWith("PP-STATIC-", StringComparison.OrdinalIgnoreCase))
                {
                    target = _staticSrv;
                    chainHead = route;
                }
                else if (string.Equals(route, "DIRECT", StringComparison.OrdinalIgnoreCase))
                {
                    target = _directSrv;
                    chainHead = "DIRECT";
                }
                else
                {
                    target = _primarySrv;
                    chainHead = _kernel.PrimaryGroupName;
                }

                var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, target.Port).ConfigureAwait(false);
                string cid = "tcp-" + Interlocked.Increment(ref _seq);
                var sess = new RealStreamSession(cid, tcp, target.Name);
                _openSockets[cid] = sess;
                _kernel.ActiveConnections.Add(new LiveConnectionItem
                {
                    Id = cid,
                    Process = exe,
                    ProcessPath = path,
                    Host = destHost,
                    Network = "tcp",
                    Chains = new List<string> { chainHead }
                });
                return sess;
            }

            public void Dispose()
            {
                foreach (var kv in _openSockets) kv.Value.Dispose();
                _openSockets.Clear();
            }
        }

        [TestFact]
        public async Task RealTcp01_ZeroListReload_TenTogglesZeroDropOnStreamingBAndControl_AndStaticDeleteZeroLeak()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            using (var directSrv = new IndependentLoopbackServer("DIRECT_SRV"))
            using (var primarySrv = new IndependentLoopbackServer("PRIMARY_SRV"))
            using (var staticSrv = new IndependentLoopbackServer("STATIC_SRV"))
            {
                try
                {
                    var scanner = new FakeProcessScanner
                    {
                        Processes = new List<ProcessSnapshot>
                        {
                            new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "agent-a.exe", FullPath = @"D:\A\agent-a.exe" },
                            new ProcessSnapshot { Pid = 20, ParentPid = 1, Exe = "agent-b.exe", FullPath = @"D:\B\agent-b.exe" },
                            new ProcessSnapshot { Pid = 30, ParentPid = 1, Exe = "wechat.exe", FullPath = @"C:\WeChat\wechat.exe" }
                        }
                    };
                    var mihomo = new SimulatedMihomoKernel(cfgPath);
                    var red = new LogRedactor();
                    var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                    var store = new FileConfigStore(dataDir, red, audit);
                    string err;
                    store.SaveVault(new StaticChannelVault
                    {
                        Channels = new List<StaticChannelProfile>
                        {
                            new StaticChannelProfile { Id = "static_1", Name = "真实回环固定IP", Enabled = true, Host = "127.0.0.1", Port = staticSrv.Port }
                        }
                    }, out err);

                    using (var fabric = new LoopbackTrafficFabric(mihomo, directSrv, primarySrv, staticSrv))
                    using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                    {
                        await rt.InitializeAsync(startBackgroundTimers: false);
                        // T59 R08：全新用户首次打开未点击开启前零写入；显式开启白名单后才接管
                        AssertEx.Equal(0, mihomo.PutCount, "全新用户首次打开未点击启用前必须零写入");
                        AssertEx.True((await rt.EnableRoutingNowAsync()).Ok);

                        // === 阶段 1：空白名单 + Clash 重载恢复 -> 全部真实 TCP 连接落入直连端，两代理服务端 0 接入 ===
                        mihomo.SimulateClashReloadOrRestart();
                        AssertEx.True(await rt.Routing.CheckAndRecoverOrExpandAsync());
                        using (var s0 = await fabric.DialAsync("agent-a.exe", @"D:\A\agent-a.exe"))
                        {
                            AssertEx.True(s0 != null);
                            string ack = await s0.SendFrameAsync("ZERO_LIST|A|1");
                            AssertEx.Contains("ACK|DIRECT_SRV|", ack);
                        }
                        AssertEx.Equal(0, primarySrv.AcceptedCount, "空白名单重载后普通代理服务端必须收到 0 连接");
                        AssertEx.Equal(0, staticSrv.AcceptedCount, "空白名单重载后固定 IP 服务端必须收到 0 连接");

                        // === 阶段 2：建立 Agent B（普通代理）与微信对照（直连）两条真实持续长流，并发对 A 连续切换 10 次 + 换主组 3 次 ===
                        AssertEx.True((await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                        {
                            new AppRouteRule { Exe = "agent-b.exe", Channel = RouteChannel.PrimaryProxy }
                        }, SplitMode.Whitelist)).Ok);

                        using (var streamB = await fabric.DialAsync("agent-b.exe", @"D:\B\agent-b.exe", "api.anthropic.com"))
                        using (var streamWeChat = await fabric.DialAsync("wechat.exe", @"C:\WeChat\wechat.exe", "wx.qq.com"))
                        {
                            AssertEx.True(streamB != null && streamB.RoutedServer == "PRIMARY_SRV");
                            AssertEx.True(streamWeChat != null && streamWeChat.RoutedServer == "DIRECT_SRV");
                            string bConnIdBefore = streamB.ConnId;
                            string wConnIdBefore = streamWeChat.ConnId;

                            var bAcks = new List<int>();
                            var wAcks = new List<int>();

                            // 后台持续推流 40 帧（真实 TCP Socket 读写），同时主线程连续对 A 做 10 次切换 + 3 次主组切节点
                            var pumpTask = Task.Run(async () =>
                            {
                                for (int seq = 1; seq <= 40; seq++)
                                {
                                    string ackB = await streamB.SendFrameAsync("STREAM_B|reqB|" + seq).ConfigureAwait(false);
                                    AssertEx.Contains("ACK|PRIMARY_SRV|STREAM_B|reqB|" + seq, ackB);
                                    bAcks.Add(seq);

                                    string ackW = await streamWeChat.SendFrameAsync("STREAM_W|reqW|" + seq).ConfigureAwait(false);
                                    AssertEx.Contains("ACK|DIRECT_SRV|STREAM_W|reqW|" + seq, ackW);
                                    wAcks.Add(seq);
                                    await Task.Delay(5).ConfigureAwait(false);
                                }
                            });

                            for (int round = 0; round < 10; round++)
                            {
                                var list = new List<AppRouteRule> { new AppRouteRule { Exe = "agent-b.exe", Channel = RouteChannel.PrimaryProxy } };
                                string expectedA;
                                if (round % 3 == 0)
                                {
                                    list.Add(new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy });
                                    expectedA = "PRIMARY_SRV";
                                }
                                else if (round % 3 == 1)
                                {
                                    list.Add(new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "static_1" });
                                    expectedA = "STATIC_SRV";
                                }
                                else
                                {
                                    expectedA = "DIRECT_SRV";
                                }
                                var r = await rt.Routing.SaveAndApplyAsync(list, SplitMode.Whitelist);
                                AssertEx.True(r.Ok, r.Message);

                                // 每次切换后 A 发起真实新建 TCP 连接，由对应真实独立服务端确认接收
                                using (var connA = await fabric.DialAsync("agent-a.exe", @"D:\A\agent-a.exe"))
                                {
                                    AssertEx.True(connA != null);
                                    AssertEx.Equal(expectedA, connA.RoutedServer, "第 " + round + " 轮 A 新建真实 TCP 出口不符");
                                    string ackA = await connA.SendFrameAsync("TOGGLE_A|r" + round);
                                    AssertEx.Contains("ACK|" + expectedA + "|TOGGLE_A|r" + round, ackA);
                                }
                            }

                            await rt.Connectivity.SwitchPrimaryNodeAsync("🇯🇵日本-Y(流量)");
                            await rt.Connectivity.SwitchPrimaryNodeAsync("🇯🇵日本-S(流量)");
                            await rt.Connectivity.SwitchPrimaryNodeAsync("🇯🇵日本-A(流量)");

                            await pumpTask;

                            // 独立接收端验证：B 和 微信 的 1..40 帧 100% 连续无缺口，连接 ID 不变，0 断流！
                            AssertEx.Equal(40, bAcks.Count);
                            AssertEx.Equal(40, wAcks.Count);
                            AssertEx.Equal(bConnIdBefore, streamB.ConnId);
                            AssertEx.Equal(wConnIdBefore, streamWeChat.ConnId);
                            for (int seq = 1; seq <= 40; seq++)
                            {
                                AssertEx.True(primarySrv.ReceivedFrames.Contains("STREAM_B|reqB|" + seq), "PRIMARY_SRV 缺失 B 帧 " + seq);
                                AssertEx.True(directSrv.ReceivedFrames.Contains("STREAM_W|reqW|" + seq), "DIRECT_SRV 缺失微信对照帧 " + seq);
                            }
                            AssertEx.Equal(0, mihomo.ClosedConnectionIds.Count, "10 次切换与 3 次切主节点期间主动断开连接数必须为 0");
                        }

                        // === 阶段 3：Agent A 绑定固定 IP 后删除通道 -> Fail-Closed 阻断，普通代理端与直连端收到 A 请求数严格为 0！ ===
                        AssertEx.True((await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                        {
                            new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "static_1" }
                        }, SplitMode.Whitelist)).Ok);

                        var del = await rt.StaticTunnel.DeleteChannelAsync("static_1");
                        AssertEx.True(del.Ok, del.Message);

                        int primaryBefore = primarySrv.AcceptedCount;
                        int directBefore = directSrv.AcceptedCount;
                        int staticBefore = staticSrv.AcceptedCount;

                        for (int k = 0; k < 5; k++)
                        {
                            var blocked = await fabric.DialAsync("agent-a.exe", @"D:\A\agent-a.exe");
                            AssertEx.True(blocked == null, "固定 IP 删除后 Agent A 的真实新建连接必须被 Fail-Closed 阻断");
                        }

                        AssertEx.Equal(primaryBefore, primarySrv.AcceptedCount, "固定 IP 失效期间普通代理服务端绝不可收到任何来自 A 的泄漏连接");
                        AssertEx.Equal(directBefore, directSrv.AcceptedCount, "固定 IP 失效期间直连服务端绝不可收到任何来自 A 的泄漏连接");
                        AssertEx.Equal(staticBefore, staticSrv.AcceptedCount);
                    }
                }
                finally { try { Directory.Delete(root, true); } catch { } }
            }
        }
    }
}
