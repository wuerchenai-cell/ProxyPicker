using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyPicker.Core;
using ProxyPicker.Core.Apps;
using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Service;
using ProxyPicker.Core.Storage;
using ProxyPicker.Service;
using Xunit;

namespace ProxyPicker.Tests;

/// <summary>
/// ProxyPicker 7.0 (T78) 全量架构验收与真内核回环流量回归套件：
/// 覆盖 T77 配置三偏差、双来源同名节点+双长流并发隔离、固定出口故障暂停、20+组可信自动换线推演、
/// 应用身份归组/待确认CLI/共享宿主/仅此软件、6.1无损迁移/加密迁移包、以及 Windows 授权服务安全边界。
/// </summary>
[Collection("RealMihomoKernel")]
public sealed class T78V7AcceptanceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _runtimeDir;

    public T78V7AcceptanceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ProxyPickerT78Tests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
        _runtimeDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "runtime"));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    // ==================== 1. 复现并根治 T77 复核发现的三项配置偏差 (T77-29/30/31) ====================

    [Fact]
    public void T78_01_ThreeConfigDeviations_FixedInBothRuntimeAndMultiSourceCompilers()
    {
        const string rawYaml = """
            proxies:
              - { name: Regular, type: socks5, server: 127.0.0.1, port: 51001 }
            proxy-groups:
              - { name: Main, type: select, proxies: [Regular] }
            rules:
              - MATCH,Main
            """;

        var studio = new AppRuleEntry
        {
            Id = "A", AppName = "Studio", ExeName = "Studio.exe",
            FullPath = @"C:\Mock\Studio.exe", MatchByFullPath = true,
            Policy = AppRoutingPolicy.Proxy, TargetProxy = "House", Enabled = true
        };

        // 偏差 1：指定普通目标 House 消失时，绝不静默转去 Main，必须严格阻断并告警！
        var s1 = new AppSettings { WhitelistMode = true, RoutingMode = RoutingMode.Rule };
        var r1 = RuntimeConfigCompiler.Compile(rawYaml, s1, [studio], [], "sec", 51231, 51232, 51233, false);
        Assert.True(r1.Ok);
        Assert.Contains(@"PROCESS-PATH,C:\Mock\Studio.exe,REJECT", r1.Yaml);
        Assert.DoesNotContain(@"PROCESS-PATH,C:\Mock\Studio.exe,Main", r1.Yaml);
        Assert.Contains(r1.Warnings, w => w.Contains("House"));

        // 偏差 2：无可用来源时仍有已选代理软件，必须严格 REJECT 绝不静默退回直连！
        var r2 = RuntimeConfigCompiler.Compile("", s1, [studio], [], "sec", 51231, 51232, 51233, false);
        Assert.True(r2.Ok);
        Assert.Contains(@"PROCESS-PATH,C:\Mock\Studio.exe,REJECT", r2.Yaml);
        Assert.NotEmpty(r2.Warnings);

        // 偏差 3：仅选软件（白名单）模式叠加指向 Main 的自定义域名代理规则，必须隔离掉，不能让未选软件走代理！
        var s3 = new AppSettings
        {
            WhitelistMode = true,
            RoutingMode = RoutingMode.Rule,
            CustomRules = [new CustomRuleOverride { RuleExpression = "DOMAIN-SUFFIX,example.org,Main", Enabled = true }]
        };
        studio.TargetProxy = "Regular";
        var r3 = RuntimeConfigCompiler.Compile(rawYaml, s3, [studio], [], "sec", 51231, 51232, 51233, false);
        Assert.True(r3.Ok);
        Assert.DoesNotContain("DOMAIN-SUFFIX,example.org,Main", r3.Yaml);
        Assert.Contains(r3.ManagedFieldNotices, n => n.Contains("example.org"));

        // 7.0 MultiSourceCompiler 同样验证三大偏差全部根治且切回订阅规则后自定义规则恢复
        var v7State = new V7PersistedState();
        v7State.Preferences.ScopeMode = ScopeMode.SelectedAppsOnly;
        v7State.Preferences.CustomRules.Add(new CustomRuleOverride { RuleExpression = "DOMAIN-SUFFIX,example.org,PROXY", Enabled = true });
        v7State.Preferences.CustomRules.Add(new CustomRuleOverride { RuleExpression = "DOMAIN-SUFFIX,local.corp,DIRECT", Enabled = true });
        v7State.AppBindings.Add(new AppBindingRecord
        {
            Id = "app1", DisplayName = "Studio", PrimaryExePath = @"C:\Mock\Studio.exe", PrimaryExeName = "Studio.exe",
            RouteId = "missing_house_route", Enabled = true
        });
        var m1 = MultiSourceCompiler.Compile(v7State, _ => "", "sec", 51241, 51242, 51243, false);
        Assert.True(m1.Ok);
        Assert.True(m1.HasUnmetConstraints);
        Assert.Contains(@"PROCESS-PATH,C:\Mock\Studio.exe,REJECT", m1.Yaml);
        Assert.DoesNotContain("DOMAIN-SUFFIX,example.org,PROXY", m1.Yaml);
        Assert.Contains("DOMAIN-SUFFIX,example.org,PROXY", m1.PausedCustomRules);
        Assert.Contains("DOMAIN-SUFFIX,local.corp,DIRECT", m1.Yaml);

        // 切回 SubscriptionRules 后自定义代理规则自动恢复！
        v7State.Preferences.ScopeMode = ScopeMode.SubscriptionRules;
        var m2 = MultiSourceCompiler.Compile(v7State, _ => "", "sec", 51241, 51242, 51243, false);
        Assert.Contains("DOMAIN-SUFFIX,example.org,PROXY", m2.Yaml);
    }

    // ==================== 2. 双来源同名节点 + 三路真实流量 + 双长流隔离 + 慢速切换与撤销 + 固定出口暂停 ====================

    [Fact]
    public async Task T78_02_TwoSourcesSameNodeName_ParallelTraffic_LongStreamIsolation_SlowSwitchUndo_AndFixedPause()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var ct = cts.Token;

        // 4 个独立本地回环接收端：直连 ORIGIN、工作家宽 WORK_A1、下载主节点 DL_B1、下载备用节点 DL_B2 + 长连接持续对话端
        using var longEchoTarget = StartPersistentLineEchoServer(ct);
        int longPort = PortOf(longEchoTarget);
        using var origin = StartHttpEchoOrProxyServer(_ => "ORIGIN", ct);
        using var workA1 = StartHttpEchoOrProxyServer(_ => "WORK_A1", ct, relayTargetPort: longPort);
        using var dlB1 = StartHttpEchoOrProxyServer(_ => "DL_B1", ct, relayTargetPort: longPort);
        using var dlB2 = StartHttpEchoOrProxyServer(_ => "DL_B2", ct, relayTargetPort: longPort);

        // 注意：来源 A 和来源 B 刻意都包含同名节点「东京 01」和同名策略组「节点选择」，且 B 含污染 DNS/端口/MATCH 规则！
        string yamlA = $$"""
            proxies:
              - { name: "东京 01", type: http, server: 127.0.0.1, port: {{PortOf(workA1)}} }
            proxy-groups:
              - { name: "节点选择", type: select, proxies: ["东京 01"] }
            rules:
              - MATCH,节点选择
            """;

        string yamlB = $$"""
            port: 7880
            dns:
              enable: true
              nameserver: [1.1.1.1]
            proxies:
              - { name: "东京 01", type: http, server: 127.0.0.1, port: {{PortOf(dlB1)}} }
              - { name: "🇯🇵 大阪极快 02", type: http, server: 127.0.0.1, port: {{PortOf(dlB2)}} }
              - { name: "🇸🇬 新加坡 03", type: http, server: 127.0.0.1, port: {{PortOf(dlB2)}} }
            proxy-groups:
              - { name: "节点选择", type: select, proxies: ["东京 01", "🇯🇵 大阪极快 02", "🇸🇬 新加坡 03"] }
            rules:
              - IP-CIDR,127.0.0.0/8,节点选择,no-resolve
              - MATCH,节点选择
            """;

        using var coord = CreateIsolatedCoordinator("dual_source");
        // 并行导入来源 A 与来源 B
        var addA = await coord.AddSourceFromTextAsync("订阅A·工作家宽", yamlA, SourceKind.LocalYamlFile, RoutePurpose.WorkFixed, ct);
        Assert.True(addA.Ok, addA.Message + " | " + addA.Detail);
        var addB = await coord.AddSourceFromTextAsync("订阅B·大流量", yamlB, SourceKind.LocalYamlFile, RoutePurpose.DownloadDedicated, ct);
        Assert.True(addB.Ok, addB.Message + " | " + addB.Detail);

        var sources = coord.GetSources();
        Assert.Equal(2, sources.Count);
        var srcA = sources.First(s => s.Name.Contains("订阅A"));
        var srcB = sources.First(s => s.Name.Contains("订阅B"));
        Assert.Equal("东京 01", srcA.Nodes[0].DisplayName);
        Assert.Equal("东京 01", srcB.Nodes[0].DisplayName);
        Assert.NotEqual(srcA.Nodes[0].NodeId, srcB.Nodes[0].NodeId);
        Assert.NotEqual(srcA.Nodes[0].RuntimeProxyName, srcB.Nodes[0].RuntimeProxyName);

        // 配置两条独立用途线路：工作家宽（固定锁 A1 + 预期出口 203.0.113.10）和下载专线（仅允许 B 来源、仅日本同区、持续慢速切换）
        var routeWork = coord.GetRoutes().First(r => r.Purpose == RoutePurpose.WorkFixed);
        var routeDl = coord.GetRoutes().First(r => r.Purpose == RoutePurpose.DownloadDedicated);

        // 下载专线的 2 个同区日本节点（名称与实测均为 JP，演示同名「东京 01」各自命中 WORK_A1 与 DL_B1，变慢后切到大阪 DL_B2 且不跨去新加坡）
        var nodeB1 = srcB.Nodes[0];
        var nodeB2 = srcB.Nodes[1];
        var stInit = coord.StateStore.Load();
        stInit.LearnedNodeRegions[nodeB1.NodeId] = "JP";
        stInit.LearnedNodeRegions[nodeB2.NodeId] = "JP";
        coord.StateStore.Save(stInit);

        routeWork.Name = "工作家宽";
        routeWork.IsFixedExit = true;
        routeWork.RequireExpectedExitMatch = true;
        routeWork.ExpectedExitIp = "203.0.113.10";
        routeWork.RegionMode = RegionConstraintMode.Any;
        Assert.True((await coord.SaveRouteAsync(routeWork, ct)).Ok);

        routeDl.Name = "下载专线";
        routeDl.RegionMode = RegionConstraintMode.SpecificRegions;
        routeDl.AllowedRegions = ["JP"];
        routeDl.SwitchMode = AutoSwitchMode.FaultAndSustainedSlow;
        routeDl.BaselineMBps = 8.0;
        routeDl.CurrentNodeId = nodeB1.NodeId;
        Assert.True((await coord.SaveRouteAsync(routeDl, ct)).Ok);

        // 绑定一款虚构未启动软件（无需启动即可提前入库）
        Assert.True((await coord.AddOrUpdateAppBindingFromPathAsync(@"C:\MockWork\WorkApp.exe", "WorkApp", routeWork.Id, ct: ct)).Ok);

        // 一键连接（隔离模式使用 CompatibleProxy，不改宿主机网络）
        var connRes = await coord.ConnectAsync(TakeoverMode.CompatibleProxy, ct);
        Assert.True(connRes.Ok, connRes.Message + " | " + connRes.Detail);

        int mixedPort = coord.Kernel.ActiveMixedPort;
        int workProbePort = coord.ActiveCompiled!.VerifiedProbePorts[routeWork.Id];
        int dlProbePort = coord.ActiveCompiled!.VerifiedProbePorts[routeDl.Id];

        // 1. 验证三路并行互不串线：
        // - 未选当前测试进程经混合端口访问回环，尽管订阅 B 首条规则是 IP-CIDR,127.0.0.0/8,节点选择，仍必须直连返回 ORIGIN！
        Assert.Equal("ORIGIN", await HitViaProxyAsync(mixedPort, PortOf(origin), ct));
        // - 工作家宽线路探针真实命中 WORK_A1！
        Assert.Equal("WORK_A1", await HitViaProxyAsync(workProbePort, PortOf(origin), ct));
        // - 下载专线线路探针真实命中 DL_B1！
        Assert.Equal("DL_B1", await HitViaProxyAsync(dlProbePort, PortOf(origin), ct));

        // 2. 启动一条穿透工作家宽的持续 TCP 长连接（经 CONNECT 到 longEchoTarget）
        using var workLongClient = new TcpClient();
        await workLongClient.ConnectAsync(IPAddress.Loopback, workProbePort, ct);
        using var workStream = workLongClient.GetStream();
        await workStream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{PortOf(longEchoTarget)} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"), ct);
        var connectBuf = new byte[512];
        int cRead = await workStream.ReadAsync(connectBuf, ct);
        Assert.Contains("200", Encoding.ASCII.GetString(connectBuf, 0, cRead));

        // 切换前收发第 1 帧长连接心跳
        Assert.Equal("ECHO:FRAME_1", await SendLineAndReadAsync(workStream, "FRAME_1", ct));

        // 3. 触发下载专线「持续变慢」自动换线（连续 3 窗口 < 基线 50%，同区 B2 稳定快 30% 以上）
        var slowObs = new RouteObservation
        {
            HasActiveTransferDemand = true,
            HasComparableBaseline = true,
            BudgetAllowed = true,
            RecentThroughputMBps = [2.6, 2.5, 2.9],
            CandidateThroughputSamples = new Dictionary<string, List<double>>
            {
                [nodeB2.NodeId] = [5.2, 5.0]
            }
        };
        var slowDecision = await coord.EvaluateAndApplyAutoSwitchAsync(routeDl.Id, slowObs, ct);
        Assert.Equal(SwitchDecisionKind.SwitchNode, slowDecision.Kind);
        Assert.Equal(nodeB2.NodeId, slowDecision.TargetNodeId);

        // 强断言：下载专线后续新连接立刻走 DL_B2，同时工作长连接 FRAME_2 零中断持续存活，工作新连接仍走 WORK_A1！
        Assert.Equal("DL_B2", await HitViaProxyAsync(dlProbePort, PortOf(origin), ct));
        Assert.Equal("ECHO:FRAME_2", await SendLineAndReadAsync(workStream, "FRAME_2", ct));
        Assert.Equal("WORK_A1", await HitViaProxyAsync(workProbePort, PortOf(origin), ct));

        // 4. 一键撤销下载专线换线 -> 下载新连接恢复走 DL_B1，工作长连接 FRAME_3 依然零中断！
        var undoRes = await coord.UndoLastRouteSwitchAsync(routeDl.Id, ct);
        Assert.True(undoRes.Ok, undoRes.Message);
        Assert.Equal("DL_B1", await HitViaProxyAsync(dlProbePort, PortOf(origin), ct));
        Assert.Equal("ECHO:FRAME_3", await SendLineAndReadAsync(workStream, "FRAME_3", ct));

        // 5. 绑定当前测试进程到工作家宽，并制造「工作家宽出口变化/故障暂停」：
        // 强断言：工作进程新连接立刻被阻断返回 HTTP_502（绝不借用 B1/B2 或直连 ORIGIN），同时下载专线继续走 DL_B1！
        string myPath = Environment.ProcessPath!;
        Assert.True((await coord.AddOrUpdateAppBindingFromPathAsync(myPath, "SelfWork", routeWork.Id, ct: ct)).Ok);
        Assert.Equal("WORK_A1", await HitViaProxyAsync(mixedPort, PortOf(origin), ct));

        var faultDecision = await coord.EvaluateAndApplyAutoSwitchAsync(routeWork.Id, new RouteObservation { FixedExitMatches = false }, ct);
        Assert.Equal(SwitchDecisionKind.PauseRoute, faultDecision.Kind);
        Assert.Equal("HTTP_502", await HitViaProxyAsync(mixedPort, PortOf(origin), ct));
        Assert.Equal("DL_B1", await HitViaProxyAsync(dlProbePort, PortOf(origin), ct));

        var snap = await coord.GetStatusSnapshotAsync(ct);
        Assert.Equal(ConnectionPhase.PartiallyAvailable, snap.Phase);

        await coord.DisconnectAsync(ct);
    }

    // ==================== 3. 覆盖 T77 选线推演.py 全部 20 组 + 防抖/预算/手动锁/地区冲突 ====================

    [Fact]
    public void T78_03_AutoSwitchEngine_PassesAll20T77Cases_AndAdditionalSafetyGuards()
    {
        var a1 = new SourceNodeRecord { NodeId = "A1", SourceId = "A", DisplayName = "A01", InferredRegionCode = "US", Alive = true };
        var a2 = new SourceNodeRecord { NodeId = "A2", SourceId = "A", DisplayName = "A02", InferredRegionCode = "US", Alive = true };
        var b1 = new SourceNodeRecord { NodeId = "B1", SourceId = "B", DisplayName = "B01", InferredRegionCode = "SG", Alive = true };
        var b2 = new SourceNodeRecord { NodeId = "B2", SourceId = "B", DisplayName = "B02", InferredRegionCode = "SG", Alive = true };
        var b3Jp = new SourceNodeRecord { NodeId = "B3", SourceId = "B", DisplayName = "B03", InferredRegionCode = "JP", Alive = true };
        var c1Sg = new SourceNodeRecord { NodeId = "C1", SourceId = "C", DisplayName = "C01", InferredRegionCode = "SG", Alive = true };
        var conflictNode = new SourceNodeRecord { NodeId = "B4", SourceId = "B", DisplayName = "B04", InferredRegionCode = "SG", VerifiedRegionCode = "US", Alive = true };

        var allNodes = new[] { a1, b1, b2, b3Jp, c1Sg };

        RouteProfile MakeWork() => new()
        {
            Id = "work", Name = "工作家宽", IsFixedExit = true, AllowedSourceIds = ["A"],
            RegionMode = RegionConstraintMode.SpecificRegions, AllowedRegions = ["US"],
            SwitchMode = AutoSwitchMode.Locked, CurrentNodeId = "A1"
        };

        RouteProfile MakeDown() => new()
        {
            Id = "down", Name = "下载专线", IsFixedExit = false, AllowedSourceIds = ["B"],
            RegionMode = RegionConstraintMode.SpecificRegions, AllowedRegions = ["SG"],
            PoolMode = CandidatePoolMode.AllAllowed, SwitchMode = AutoSwitchMode.FaultAndSustainedSlow,
            CurrentNodeId = "B1", BaselineMBps = 8.0
        };

        RouteObservation MakeSlowObs() => new()
        {
            HasActiveTransferDemand = true,
            HasComparableBaseline = true,
            BudgetAllowed = true,
            RecentThroughputMBps = [2.6, 2.5, 2.9],
            CandidateThroughputSamples = new Dictionary<string, List<double>>
            {
                ["B2"] = [5.2, 5.0],
                ["B3"] = [40.0, 40.0],
                ["C1"] = [20.0, 20.0]
            }
        };

        // 1. 工作固定正常
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeWork(), allNodes, MakeSlowObs()).Kind);
        // 2. 固定出口变化 -> PauseRoute（绝不借线）
        var o2 = MakeSlowObs(); o2.FixedExitMatches = false;
        Assert.Equal(SwitchDecisionKind.PauseRoute, AutoSwitchEngine.Evaluate(MakeWork(), allNodes, o2).Kind);
        // 3. 家宽中断不切同区 A2 -> PauseRoute
        var o3 = MakeSlowObs(); o3.ConsecutiveFailureRounds = 2;
        Assert.Equal(SwitchDecisionKind.PauseRoute, AutoSwitchEngine.Evaluate(MakeWork(), [a1, a2], o3).Kind);
        // 4. 同名跨源且外区更快 -> 只切同源同区 B2
        var d4 = AutoSwitchEngine.Evaluate(MakeDown(), allNodes, MakeSlowObs());
        Assert.Equal(SwitchDecisionKind.SwitchNode, d4.Kind);
        Assert.Equal("B2", d4.TargetNodeId);
        // 5. 无同区备用两轮失败 -> PauseRoute
        Assert.Equal(SwitchDecisionKind.PauseRoute, AutoSwitchEngine.Evaluate(MakeDown(), [b1, b3Jp, c1Sg], o3).Kind);
        // 6. 未知地区 -> NeedsReview
        var r6 = MakeDown(); r6.AllowedRegions = [];
        Assert.Equal(SwitchDecisionKind.NeedsReview, AutoSwitchEngine.Evaluate(r6, allNodes, MakeSlowObs()).Kind);
        // 7. 严格空池 -> PauseRoute
        var r7 = MakeDown(); r7.PoolMode = CandidatePoolMode.StrictPool; r7.CandidateNodeIds = [];
        Assert.Equal(SwitchDecisionKind.PauseRoute, AutoSwitchEngine.Evaluate(r7, allNodes, MakeSlowObs()).Kind);
        // 8. 优先池无可用项 -> 仅在原允许来源/地区边界内扩展到 B2
        var r8 = MakeDown(); r8.PoolMode = CandidatePoolMode.PreferPool; r8.CandidateNodeIds = ["NON_EXIST"];
        Assert.Equal("B2", AutoSwitchEngine.Evaluate(r8, allNodes, MakeSlowObs()).TargetNodeId);
        // 9. 严格池只允许当前节点 B1 -> KeepCurrent
        var r9 = MakeDown(); r9.PoolMode = CandidatePoolMode.StrictPool; r9.CandidateNodeIds = ["B1"];
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(r9, allNodes, MakeSlowObs()).Kind);
        // 10. 仅故障切换模式遇慢速 -> KeepCurrent
        var r10 = MakeDown(); r10.SwitchMode = AutoSwitchMode.FaultOnly;
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(r10, allNodes, MakeSlowObs()).Kind);
        // 11. 仅故障切换两轮失败 -> B2
        Assert.Equal("B2", AutoSwitchEngine.Evaluate(r10, allNodes, o3).TargetNodeId);
        // 12. 仅一轮失败 -> KeepCurrent
        var o12 = MakeSlowObs(); o12.ConsecutiveFailureRounds = 1;
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(r10, allNodes, o12).Kind);
        // 13. 全机离线 -> WaitLocal
        var o13 = MakeSlowObs(); o13.LocalNetworkDown = true;
        Assert.Equal(SwitchDecisionKind.WaitLocal, AutoSwitchEngine.Evaluate(MakeDown(), allNodes, o13).Kind);
        // 14. 单站异常(429) -> KeepCurrent
        var o14 = MakeSlowObs(); o14.SingleSiteRestricted = true;
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeDown(), allNodes, o14).Kind);
        // 15. 冷却中 -> KeepCurrent
        var o15 = MakeSlowObs(); o15.RecentAutoSwitchTimesUtc = [o15.NowUtc.AddMinutes(-2)];
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeDown(), allNodes, o15).Kind);
        // 16. 预算不足 -> KeepCurrent
        var o16 = MakeSlowObs(); o16.BudgetAllowed = false;
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeDown(), allNodes, o16).Kind);
        // 17. 无传输需求（空闲/限速）-> KeepCurrent
        var o17 = MakeSlowObs(); o17.HasActiveTransferDemand = false;
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeDown(), allNodes, o17).Kind);
        // 18. 无可比基线 -> KeepCurrent
        var o18 = MakeSlowObs(); o18.HasComparableBaseline = false;
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeDown(), allNodes, o18).Kind);
        // 19. 短时波动 (8, 2, 8) -> KeepCurrent
        var o19 = MakeSlowObs(); o19.RecentThroughputMBps = [8.0, 2.0, 8.0];
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeDown(), allNodes, o19).Kind);
        // 20. 候选优势不足 (<1.3x) -> KeepCurrent
        var o20 = MakeSlowObs(); o20.CandidateThroughputSamples["B2"] = [3.0, 3.0];
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeDown(), allNodes, o20).Kind);

        // 附加 21：标签与实测地区冲突节点严格排除
        var o21 = MakeSlowObs(); o21.CandidateThroughputSamples["B4"] = [25.0, 25.0];
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(MakeDown(), [b1, conflictNode], o21).Kind);

        // 附加 22：用户手动锁定期绝不自动择优覆盖
        var r22 = MakeDown(); r22.ManualLockNodeId = "B1"; r22.ManualLockUntilUtc = DateTime.UtcNow.AddMinutes(30);
        Assert.Equal(SwitchDecisionKind.KeepCurrent, AutoSwitchEngine.Evaluate(r22, allNodes, MakeSlowObs()).Kind);
    }

    // ==================== 4. 应用身份、专属组件自动纳入、待确认独立 CLI、共享宿主与「只代理这一个」 ====================

    [Fact]
    public async Task T78_04_SoftwareIdentity_Companions_PendingCli_SharedHost_And_OnlyProxySnapshot()
    {
        var suiteDir = Path.Combine(_tempDir, "MyAppSuite");
        var cliDir = Path.Combine(_tempDir, "StandaloneCli");
        Directory.CreateDirectory(suiteDir);
        Directory.CreateDirectory(cliDir);

        string mainExe = Path.Combine(suiteDir, "Codex.exe");
        string helperExe = Path.Combine(suiteDir, "CodexHelper.exe");
        string unrelatedExe = Path.Combine(suiteDir, "OtherTool.exe");
        string cliExe = Path.Combine(cliDir, "Codex.exe");
        string sharedNodeExe = Path.Combine(suiteDir, "node.exe");

        foreach (var f in new[] { mainExe, helperExe, unrelatedExe, cliExe, sharedNodeExe })
            await File.WriteAllBytesAsync(f, [0x4D, 0x5A, 0x00, 0x00]);

        var idSvc = new SoftwareIdentityService();
        var binding = idSvc.CreateOrRefreshBindingFromPath(mainExe, "Codex", "rt_work", "ManualFile");

        // 同专属安装目录的明确 Helper 自动纳入；无产品名佐证的独立工具和共享 node.exe 绝不误纳入！
        Assert.Contains(binding.Members, m => m.ExeName == "Codex.exe" && m.Confidence == MemberConfidence.ConfirmedPrimary);
        Assert.Contains(binding.Members, m => m.ExeName == "CodexHelper.exe" && m.Confidence == MemberConfidence.ConfirmedCompanion);
        Assert.DoesNotContain(binding.Members, m => m.ExeName == "OtherTool.exe");
        Assert.DoesNotContain(binding.Members, m => m.ExeName == "node.exe");

        // 共享运行时显式标注受限
        var nodeBinding = idSvc.CreateOrRefreshBindingFromPath(sharedNodeExe, "Node", "rt_work", "ManualFile");
        Assert.True(nodeBinding.HasSharedHostLimitation);

        // 待确认独立安装：先拒绝记住，再确认记住；以及「只代理这一个」快照恢复
        using var coord = CreateIsolatedCoordinator("app_identity");
        Assert.True((await coord.AddOrUpdateAppBindingFromPathAsync(mainExe, "Codex", "rt_work")).Ok);
        Assert.True((await coord.AddOrUpdateAppBindingFromPathAsync(unrelatedExe, "OtherTool", "rt_dl")).Ok);

        var st = coord.StateStore.Load();
        var codex = st.AppBindings.First(a => a.DisplayName == "Codex");
        codex.PendingMembers.Add(new AppMemberRecord { FullPath = cliExe, ExeName = "Codex.exe", Confidence = MemberConfidence.PendingReview });
        coord.StateStore.Save(st);

        Assert.True((await coord.ResolvePendingMemberAsync(codex.Id, cliExe, acceptTogether: false)).Ok);
        Assert.Contains(cliExe, coord.StateStore.Load().AppBindings.First(a => a.Id == codex.Id).RejectedMemberPaths, StringComparer.OrdinalIgnoreCase);

        Assert.True((await coord.ResolvePendingMemberAsync(codex.Id, cliExe, acceptTogether: true)).Ok);
        Assert.Contains(coord.StateStore.Load().AppBindings.First(a => a.Id == codex.Id).Members, m => string.Equals(m.FullPath, cliExe, StringComparison.OrdinalIgnoreCase));

        // 只代理这一个 + 一键还原
        Assert.True((await coord.OnlyProxyThisAppAsync(codex.Id)).Ok);
        Assert.True(coord.HasOnlyProxySnapshot());
        Assert.False(coord.StateStore.Load().AppBindings.First(a => a.DisplayName == "OtherTool").Enabled);
        Assert.True((await coord.RestoreOnlyProxySnapshotAsync()).Ok);
        Assert.True(coord.StateStore.Load().AppBindings.First(a => a.DisplayName == "OtherTool").Enabled);
    }

    // ==================== 5. 6.1 无损迁移 + 上次保存回滚 + 定时暂停保护固定出口 + 脱敏与加密迁移包 ====================

    [Fact]
    public async Task T78_05_Legacy61Migration_Rollback_PauseProtectsFixed_SanitizedDiag_AndEncryptedBundle()
    {
        var dataDir = Path.Combine(_tempDir, "mig61");
        const string legacyYaml = """
            proxies:
              - { name: "🇯🇵 东京 01", type: http, username: "u", password: "SECRET_NODE_PASSWORD", server: 127.0.0.1, port: 19911 }
            proxy-groups:
              - { name: "PROXY", type: select, proxies: ["🇯🇵 东京 01"] }
            rules:
              - MATCH,PROXY
            """;

        // 构造完整的 6.1 遗留数据目录
        using (var oldCtrl = new ProxyEngineController(dataDir, _runtimeDir, dryRunNoHostMutation: true))
        {
            Assert.True((await oldCtrl.ImportSubscriptionFromTextAsync("旧主力订阅", legacyYaml)).Ok);
            var prof = oldCtrl.GetProfiles().Single();
            prof.SourceUrl = "https://sub.example.invalid/get?token=SECRET_SUB_TOKEN";
            oldCtrl.Store.SaveProfiles([prof]);

            Assert.True((await oldCtrl.SaveFixedIpAsync(new FixedIpChannel
            {
                Id = "fx_legacy", Name = "美西旧家宽", Protocol = "socks5", Server = "198.51.100.25", Port = 10800,
                Username = "u_fx", PlainPasswordInput = "SECRET_FIXED_PASSWORD", ExpectedExitIp = "203.0.113.77", Enabled = true
            })).Ok);

            Assert.True((await oldCtrl.SaveAppRuleAsync(new AppRuleEntry
            {
                AppName = "WorkApp", ExeName = "WorkApp.exe", FullPath = @"C:\Work\WorkApp.exe",
                MatchByFullPath = true, Policy = AppRoutingPolicy.FixedIp, FixedIpId = "fx_legacy", Enabled = true
            })).Ok);
        }

        // 用 7.0 协调器预览并无损迁移
        using var coord = new V7Coordinator(dataDir, _runtimeDir, dryRunNoHostMutation: true);
        var prev = coord.PreviewLegacy61Migration();
        Assert.True(prev.FoundLegacyData);
        Assert.Equal(1, prev.SourceCount);
        Assert.Equal(1, prev.FixedChannelCount);
        Assert.Equal(1, prev.AppRuleCount);

        var migRes = await coord.ExecuteLegacy61MigrationAsync();
        Assert.True(migRes.Ok, migRes.Message);
        Assert.Equal(2, coord.GetSources().Count); // 1 订阅 + 1 静态固定家宽
        Assert.Equal(2, coord.GetRoutes().Count);  // 1 日常浏览 + 1 美西旧家宽
        Assert.Single(coord.StateStore.Load().AppBindings);
        // 原有 6.1 文件必须完好保留，随时可回退！
        Assert.True(File.Exists(coord.BaseStore.SettingsPath));
        Assert.True(File.Exists(coord.BaseStore.FixedIpsPath));

        // 验证定时暂停普通线路 15 分钟时，普通软件走直连而固定出口软件继续严格走固定线路！
        var dailyRoute = coord.GetRoutes().First(r => !r.IsFixedExit);
        Assert.True((await coord.AddOrUpdateAppBindingFromPathAsync(@"C:\Daily\Browser.exe", "Browser", dailyRoute.Id)).Ok);
        Assert.True((await coord.PauseNormalRoutesAsync(15)).Ok);

        var pausedComp = MultiSourceCompiler.Compile(coord.StateStore.Load(), id => coord.BaseStore.LoadProfileYaml(id), "sec", 52001, 52002, 52003, false);
        Assert.Contains(@"PROCESS-PATH,C:\Daily\Browser.exe,DIRECT", pausedComp.Yaml);
        Assert.Contains(@"PROCESS-PATH,C:\Work\WorkApp.exe,PP_ROUTE_", pausedComp.Yaml);

        // 验证「还原上次保存前状态」回滚
        Assert.True(coord.HasPreviousSavedSnapshot());
        Assert.True((await coord.RestorePreviousSavedAsync()).Ok);
        Assert.False(coord.GetPreferences().PauseNormalRoutesActive);

        // 验证默认脱敏诊断零泄露敏感信息
        string diag = coord.ExportSanitizedDiagnosticJson();
        Assert.DoesNotContain("SECRET_SUB_TOKEN", diag);
        Assert.DoesNotContain("SECRET_NODE_PASSWORD", diag);
        Assert.DoesNotContain("SECRET_FIXED_PASSWORD", diag);
        Assert.DoesNotContain("198.51.100.25", diag);

        // 验证 .pp7bak 加密迁移包：密文无明文，错口令拒绝，正口令在干净新目录完整恢复且关闭高危偏好
        byte[] bundle = coord.ExportEncryptedMigrationBundle("Pass#7000", includeStaticPasswords: true);
        string rawStr = Encoding.UTF8.GetString(bundle);
        Assert.DoesNotContain("SECRET_SUB_TOKEN", rawStr);
        Assert.DoesNotContain("SECRET_NODE_PASSWORD", rawStr);
        Assert.DoesNotContain("SECRET_FIXED_PASSWORD", rawStr);

        using var freshCoord = new V7Coordinator(Path.Combine(_tempDir, "fresh_v7"), _runtimeDir, dryRunNoHostMutation: true);
        Assert.False((await freshCoord.ImportEncryptedMigrationBundleAsync(bundle, "WrongPass#")).Ok);
        var okImp = await freshCoord.ImportEncryptedMigrationBundleAsync(bundle, "Pass#7000");
        Assert.True(okImp.Ok, okImp.Message + " | " + okImp.Detail);
        Assert.Equal(2, freshCoord.GetSources().Count);
        var restoredStatic = freshCoord.GetSources().First(s => s.Kind == SourceKind.StaticChannel);
        Assert.True(ConfigStore.TryUnprotectSecret(restoredStatic.StaticLanding!.ProtectedPassword, out var plain));
        Assert.Equal("SECRET_FIXED_PASSWORD", plain);
        Assert.False(freshCoord.GetPreferences().AllowLan);
        Assert.False(freshCoord.GetPreferences().LaunchAtStartup);
    }

    // ==================== 6. Windows 授权服务安全边界、跨用户拒绝与多来源并发安全 ====================

    [Fact]
    public async Task T78_06_ServiceSecurityBoundary_CrossUserDenied_And_NoSilentDowngrade_And_SourceRace()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = cts.Token;

        // 1. 测试独立授权服务 ControlledKernelServiceHost 的全部安全约束
        var svcBase = Path.GetFullPath(Path.Combine(_runtimeDir, ".."));
        using var svcHost = new ControlledKernelServiceHost(svcBase);

        // 协议版本不兼容 -> 拒绝；篡改 SHA-256 -> 拒绝；非法非 .yaml 路径 -> 拒绝
        var badSha = svcHost.ExecuteValidatedCommand(new ServiceCommandRequest
        {
            Command = "start",
            ConfigFilePath = Path.Combine(_tempDir, "dummy.yaml"),
            ExpectedMihomoSha256 = "0000000000000000000000000000000000000000000000000000000000000000"
        }, "S-1-5-21-USER-A");
        Assert.False(badSha.Ok);

        var badPath = svcHost.ExecuteValidatedCommand(new ServiceCommandRequest
        {
            Command = "start",
            ConfigFilePath = @"C:\Windows\System32\calc.exe",
            ExpectedMihomoSha256 = ServiceBridgeClient.ComputeFileSha256(Path.Combine(_runtimeDir, "mihomo.exe"))
        }, "S-1-5-21-USER-A");
        Assert.False(badPath.Ok);

        // 真实用有效受控 YAML 启动，再验证第二用户 SID 严格无法抢占或停止！
        string validYamlPath = Path.Combine(_tempDir, "svc_valid.yaml");
        await File.WriteAllTextAsync(validYamlPath, $"mixed-port: {GetFreeTcpPort()}\nmode: rule\nrules: ['MATCH,DIRECT']\n", ct);
        string realSha = ServiceBridgeClient.ComputeFileSha256(Path.Combine(_runtimeDir, "mihomo.exe"));

        var startOk = svcHost.ExecuteValidatedCommand(new ServiceCommandRequest
        {
            Command = "start",
            Generation = 1,
            ConfigFilePath = validYamlPath,
            ExpectedMihomoSha256 = realSha
        }, "S-1-5-21-USER-A");
        Assert.True(startOk.Ok, startOk.Message);
        Assert.True(startOk.KernelRunning);

        var crossUserStop = svcHost.ExecuteValidatedCommand(new ServiceCommandRequest { Command = "stop" }, "S-1-5-21-USER-B");
        Assert.False(crossUserStop.Ok);
        Assert.Contains("另一 Windows 登录用户", crossUserStop.Message);

        var ownStop = svcHost.ExecuteValidatedCommand(new ServiceCommandRequest { Command = "stop" }, "S-1-5-21-USER-A");
        Assert.True(ownStop.Ok);

        // 2. 验证未安装授权服务且非管理员请求 EnhancedService 时进入 AwaitingAuth 绝不静默降级为兼容连接
        using var coord = CreateIsolatedCoordinator("no_downgrade");
        const string simpleYaml = "proxies:\n  - { name: N1, type: http, server: 127.0.0.1, port: 19911 }\n";
        Assert.True((await coord.AddSourceFromTextAsync("S1", simpleYaml, ct: ct)).Ok);
        var s1Id = coord.GetSources()[0].Id;
        Assert.True((await coord.AssignAppToSourceAsync(@"C:\Mock\App.exe", "App", s1Id, ct: ct)).Ok);

        if (!ProxyPicker.Core.Network.WindowsTunElevationService.IsCurrentProcessAdmin())
        {
            var enhRes = await coord.ConnectAsync(TakeoverMode.EnhancedService, ct);
            Assert.False(enhRes.Ok);
            Assert.Equal("NEEDS_ENHANCED_AUTH", enhRes.Detail);
            var stAfter = await coord.GetStatusSnapshotAsync(ct);
            Assert.Equal(ConnectionPhase.AwaitingAuth, stAfter.Phase);
            Assert.False(stAfter.CoreRunning);
        }

        // 3. 验证 7.0 多来源并发刷新期间删除来源绝不复活！
        var started = new ManualResetEventSlim();
        var release = new ManualResetEventSlim();
        using var slowSub = StartHttpEchoOrProxyServer(_ => { started.Set(); release.Wait(ct); return simpleYaml; }, ct);

        var src = coord.GetSources().Single();
        var stMut = coord.StateStore.Load();
        stMut.Sources[0].Kind = SourceKind.SubscriptionUrl;
        stMut.Sources[0].SourceUrl = $"http://127.0.0.1:{PortOf(slowSub)}/sub";
        stMut.Sources[0].DownloadMode = SubscriptionDownloadMode.Direct;
        coord.StateStore.Save(stMut);

        var refreshTask = coord.RefreshSourceAsync(src.Id, ct);
        Assert.True(started.Wait(TimeSpan.FromSeconds(5)));
        Assert.True((await coord.DeleteSourceAsync(src.Id, ct)).Ok);
        Assert.Empty(coord.GetSources());
        release.Set();
        var refreshRes = await refreshTask;
        Assert.False(refreshRes.Ok);
        Assert.Empty(coord.GetSources()); // 绝不复活！
    }

    // ==================== 辅助本地回环基础设施 ====================

    private V7Coordinator CreateIsolatedCoordinator(string suffix)
    {
        var dir = Path.Combine(_tempDir, suffix);
        var c = new V7Coordinator(dir, _runtimeDir, dryRunNoHostMutation: true);
        var st = c.StateStore.Load();
        st.Preferences.MixedPort = GetFreeTcpPort();
        st.Preferences.ControllerPort = GetFreeTcpPort();
        st.Preferences.ProbePort = GetFreeTcpPort();
        while (st.Preferences.ProbePort > 65400 || st.Preferences.ProbePort == st.Preferences.MixedPort || st.Preferences.ProbePort == st.Preferences.ControllerPort)
            st.Preferences.ProbePort = GetFreeTcpPort();
        c.StateStore.Save(st);
        return c;
    }

    private static int PortOf(TcpListener s) => ((IPEndPoint)s.LocalEndpoint).Port;

    private static int _nextSafePort = 32100;

    private static int GetFreeTcpPort()
    {
        for (int attempt = 0; attempt < 200; attempt++)
        {
            int candidate = Interlocked.Increment(ref _nextSafePort);
            if (candidate > 58000)
            {
                Interlocked.Exchange(ref _nextSafePort, 32100);
                candidate = Interlocked.Increment(ref _nextSafePort);
            }
            try
            {
                using var l = new TcpListener(IPAddress.Loopback, candidate);
                l.Start();
                l.Stop();
                return candidate;
            }
            catch { }
        }
        using var fallback = new TcpListener(IPAddress.Loopback, 0);
        fallback.Start();
        return ((IPEndPoint)fallback.LocalEndpoint).Port;
    }

    private static async Task<string> HitViaProxyAsync(int proxyPort, int targetPort, CancellationToken ct)
    {
        using var h = new SocketsHttpHandler { UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{proxyPort}") };
        using var http = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            using var resp = await http.GetAsync($"http://127.0.0.1:{targetPort}/test", ct);
            return resp.IsSuccessStatusCode ? await resp.Content.ReadAsStringAsync(ct) : $"HTTP_{(int)resp.StatusCode}";
        }
        catch (Exception ex) { return ex.GetType().Name; }
    }

    private static async Task<string> SendLineAndReadAsync(NetworkStream ns, string line, CancellationToken ct)
    {
        var outBytes = Encoding.ASCII.GetBytes(line + "\n");
        await ns.WriteAsync(outBytes, ct);
        await ns.FlushAsync(ct);
        var buf = new byte[256];
        int n = await ns.ReadAsync(buf, ct);
        return Encoding.ASCII.GetString(buf, 0, n).Trim();
    }

    private static TcpListener StartPersistentLineEchoServer(CancellationToken ct)
    {
        var srv = new TcpListener(IPAddress.Loopback, 0);
        srv.Start();
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient cl;
                try { cl = await srv.AcceptTcpClientAsync(ct); } catch { break; }
                _ = Task.Run(async () =>
                {
                    using var c = cl;
                    using var ns = c.GetStream();
                    using var rd = new StreamReader(ns, Encoding.ASCII, leaveOpen: true);
                    while (!ct.IsCancellationRequested)
                    {
                        var line = await rd.ReadLineAsync(ct);
                        if (line == null) break;
                        var reply = Encoding.ASCII.GetBytes("ECHO:" + line + "\n");
                        await ns.WriteAsync(reply, ct);
                        await ns.FlushAsync(ct);
                    }
                }, ct);
            }
        }, ct);
        return srv;
    }

    private static TcpListener StartHttpEchoOrProxyServer(Func<string, string> answer, CancellationToken ct, int relayTargetPort = 0)
    {
        var srv = new TcpListener(IPAddress.Loopback, 0);
        srv.Start();
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient cl;
                try { cl = await srv.AcceptTcpClientAsync(ct); } catch { break; }
                _ = Task.Run(async () =>
                {
                    using var c = cl;
                    try
                    {
                        var ns = c.GetStream();
                        var rd = new StreamReader(ns, Encoding.ASCII, leaveOpen: true);
                        var head = await rd.ReadLineAsync(ct) ?? "";
                        while (await rd.ReadLineAsync(ct) is { Length: > 0 } l) head += "\n" + l;

                        if (head.StartsWith("CONNECT ", StringComparison.Ordinal))
                        {
                            var target = head.Split(' ')[1].Split(':');
                            int targetPort = target.Length >= 2 && int.TryParse(target[1], out var tp) ? tp : 0;
                            if (relayTargetPort > 0 && targetPort == relayTargetPort)
                            {
                                using var peer = new TcpClient();
                                await peer.ConnectAsync(target[0], targetPort, ct);
                                await ns.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct);
                                using var pns = peer.GetStream();
                                await Task.WhenAny(ns.CopyToAsync(pns, ct), pns.CopyToAsync(ns, ct));
                                return;
                            }

                            // 上游节点模拟出口：接受 CONNECT 隧道后读取内层请求并返回本节点专属出口标识
                            await ns.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct);
                            head = await rd.ReadLineAsync(ct) ?? "";
                            while (await rd.ReadLineAsync(ct) is { Length: > 0 } more) head += "\n" + more;
                        }

                        var body = answer(head);
                        var bytes = Encoding.UTF8.GetBytes(body);
                        var hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {bytes.Length}\r\n\r\n");
                        await ns.WriteAsync(hdr, ct);
                        await ns.WriteAsync(bytes, ct);
                    }
                    catch { }
                }, ct);
            }
        }, ct);
        return srv;
    }
}
