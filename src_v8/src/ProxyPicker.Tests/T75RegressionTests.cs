using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using ProxyPicker.Core;
using ProxyPicker.Core.Apps;
using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Network;
using ProxyPicker.Core.Profiles;
using ProxyPicker.Core.Storage;
using Xunit;

namespace ProxyPicker.Tests;

/// <summary>
/// 针对 T75 独立审查全部 8 组 P0、19 组 P1 与关键 P2 项目的架构级正向自动化回归测试。
/// 全部在临时隔离目录、内存注册表替身与本地回环服务器运行，绝不修改宿主机网络或读取真实订阅。
/// </summary>
[Collection("RealMihomoKernel")]
public sealed class T75RegressionTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _runtimeDir;

    public T75RegressionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ProxyPickerT75Reg_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
        _runtimeDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "runtime"));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    // ==================== P0-01 & P1-09 ====================

    [Fact]
    public async Task P0_01_And_P1_09_GlobalAndDirect_ProtectFixedIpApps_AndReportAccurateGlobalNode()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;

        using var origin = StartEchoOrRelayServer(_ => "ORIGIN", ct);
        using var nodeA = StartEchoOrRelayServer(_ => "NODE_A", ct);
        using var nodeB = StartEchoOrRelayServer(_ => "NODE_B", ct);

        string yaml = BuildTwoNodeYaml(PortOf(nodeA), PortOf(nodeB));
        using var c = CreateIsolatedController();
        Assert.True((await c.ImportSubscriptionFromTextAsync("lab", yaml, ct: ct)).Ok);
        Assert.True((await c.StartCoreAsync(enableSystemProxy: false, enableTun: false, ct: ct)).Ok);

        int mixed = c.Kernel.ActiveMixedPort;
        Assert.True((await c.SelectProxyAsync("PROXY", "B", ct)).Ok);
        Assert.Equal("NODE_B", await HitViaProxyAsync(mixed, PortOf(origin), ct));

        // 1. 绑定当前进程到不存在的固定 IP 通道，保护开启：Rule/Global/Direct/Rule 均必须返回 HTTP_502 绝不绕过！
        string myPath = Environment.ProcessPath!;
        var missingRule = new AppRuleEntry
        {
            AppName = "SelfTest",
            ExeName = Path.GetFileName(myPath),
            FullPath = myPath,
            MatchByFullPath = true,
            Policy = AppRoutingPolicy.FixedIp,
            FixedIpId = "missing_channel_id",
            Enabled = true
        };
        Assert.True((await c.SaveAppRuleAsync(missingRule, ct)).Ok);

        foreach (var mode in new[] { RoutingMode.Rule, RoutingMode.Global, RoutingMode.Direct, RoutingMode.Rule })
        {
            Assert.True((await c.SetRoutingModeAsync(mode, ct)).Ok);
            if (mode == RoutingMode.Global)
                Assert.True((await c.SelectProxyAsync("GLOBAL", "A", ct)).Ok);

            string hit = await HitViaProxyAsync(mixed, PortOf(origin), ct);
            Assert.Equal("HTTP_502", hit);

            var snap = await c.GetStatusSnapshotAsync(ct);
            if (mode == RoutingMode.Global)
            {
                Assert.True(snap.ProtectedRuleGuardActive);
                Assert.Equal("rule", snap.ActualKernelMode);
                Assert.Equal("A", snap.GlobalNodeName);
                Assert.Contains("A", snap.EffectiveDefaultRouteLabel);
            }
            else if (mode == RoutingMode.Direct)
            {
                Assert.True(snap.ProtectedRuleGuardActive);
                Assert.Contains("DIRECT", snap.EffectiveDefaultRouteLabel);
            }
        }

        // 2. 保护开关为 true 时，非固定 IP 的普通进程（将规则指向别的应用路径）在 Global 下必须命中 GLOBAL(A)，Direct 下命中 ORIGIN！
        var otherAppRule = new AppRuleEntry
        {
            AppName = "OtherProtectedApp",
            ExeName = "other_app.exe",
            FullPath = @"C:\ProtectedOnly\other_app.exe",
            MatchByFullPath = true,
            Policy = AppRoutingPolicy.FixedIp,
            FixedIpId = "missing_channel_id",
            Enabled = true
        };
        Assert.True((await c.ClearAllAppRulesAsync(ct)).Ok);
        Assert.True((await c.SaveAppRuleAsync(otherAppRule, ct)).Ok);

        Assert.True((await c.SetRoutingModeAsync(RoutingMode.Global, ct)).Ok);
        Assert.True((await c.SelectProxyAsync("GLOBAL", "A", ct)).Ok);
        Assert.Equal("NODE_A", await HitViaProxyAsync(mixed, PortOf(origin), ct));

        var globalSnap = await c.GetStatusSnapshotAsync(ct);
        Assert.Equal("A", globalSnap.GlobalNodeName);
        Assert.Equal("GLOBAL → A", globalSnap.EffectiveDefaultRouteLabel);

        Assert.True((await c.SetRoutingModeAsync(RoutingMode.Direct, ct)).Ok);
        Assert.Equal("ORIGIN", await HitViaProxyAsync(mixed, PortOf(origin), ct));

        // 3. 确认 ProtectFixedIpInGlobalMode=false 与 true 的编译产物存在实质差异
        var sOn = c.GetSettings();
        sOn.RoutingMode = RoutingMode.Global;
        sOn.ProtectFixedIpInGlobalMode = true;
        var sOff = sOn.Clone();
        sOff.ProtectFixedIpInGlobalMode = false;
        var cOn = RuntimeConfigCompiler.Compile(yaml, sOn, [missingRule], [], "sec", 12340, 12341, 12342, false);
        var cOff = RuntimeConfigCompiler.Compile(yaml, sOff, [missingRule], [], "sec", 12340, 12341, 12342, false);
        Assert.NotEqual(cOn.Yaml, cOff.Yaml);
        Assert.Equal("rule", cOn.ActualKernelMode);
        Assert.Equal("global", cOff.ActualKernelMode);

        await c.StopCoreAsync(ct);
    }

    // ==================== P0-02 ====================

    [Fact]
    public async Task P0_02_WhitelistModeEmpty_IgnoresSubscriptionProxyRules_AndRoutesToOrigin()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = cts.Token;

        using var origin = StartEchoOrRelayServer(_ => "ORIGIN", ct);
        using var nodeA = StartEchoOrRelayServer(_ => "NODE_A", ct);
        using var nodeB = StartEchoOrRelayServer(_ => "NODE_B", ct);

        string yaml = BuildTwoNodeYaml(PortOf(nodeA), PortOf(nodeB));
        using var c = CreateIsolatedController();
        Assert.True((await c.ImportSubscriptionFromTextAsync("lab", yaml, ct: ct)).Ok);
        Assert.True((await c.StartCoreAsync(false, false, ct: ct)).Ok);
        Assert.True((await c.SelectProxyAsync("PROXY", "B", ct)).Ok);

        // 标准规则模式下因首条 IP-CIDR,127.0.0.0/8,PROXY 命中 NODE_B
        Assert.Equal("NODE_B", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));

        // 开启白名单且已选应用数为 0：必须彻底抛弃订阅规则，真实返回 ORIGIN！
        Assert.True((await c.SetWhitelistModeAsync(true, ct)).Ok);
        Assert.Empty(c.Store.LoadAppRules());
        Assert.Equal("ORIGIN", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));

        // 非规则模式下拒绝打开白名单（明确语义边界）
        Assert.True((await c.SetWhitelistModeAsync(false, ct)).Ok);
        Assert.True((await c.SetRoutingModeAsync(RoutingMode.Global, ct)).Ok);
        var denyWl = await c.SetWhitelistModeAsync(true, ct);
        Assert.False(denyWl.Ok);

        await c.StopCoreAsync(ct);
    }

    // ==================== P0-03 ====================

    [Fact]
    public void P0_03_SystemProxyLease_ExactOwnershipAndRecovery_All5Scenarios_AndExactPortMatch()
    {
        foreach (var scenario in new[] { "idle", "owned", "changed", "other-remote", "crash" })
        {
            var dir = Path.Combine(_tempDir, "lease_" + scenario);
            var store = new ConfigStore(dir);
            var reg = new InMemoryProxyRegistry(
                enable: 1,
                server: "127.0.0.1:32123",
                overrideVal: null); // 初始无 ProxyOverride 键

            var svc = new WindowsSystemProxyService(store, dryRunNoHostMutation: false, reg);

            if (scenario != "idle")
            {
                var en = svc.Enable(30111, "lab-bypass");
                Assert.True(en.Ok, en.Message);
                Assert.Equal("127.0.0.1:30111", reg.ReadString("ProxyServer").Value);
                Assert.True(svc.IsPointingToPort(30111));
                Assert.False(svc.IsPointingToPort(3011)); // 前缀防误认
            }

            if (scenario == "changed")
                reg.WriteString("ProxyServer", "127.0.0.1:32124");
            if (scenario == "other-remote")
                reg.WriteString("ProxyServer", "example.invalid:8888");

            reg.ResetWriteCount();

            if (scenario == "crash")
                svc.RecoverCrashLeaseIfNeeded();
            else
                svc.Disable();

            if (scenario == "idle")
            {
                Assert.Equal(0, reg.WriteCount);
                Assert.Equal(1, reg.ReadDword("ProxyEnable").Value);
                Assert.Equal("127.0.0.1:32123", reg.ReadString("ProxyServer").Value);
            }
            else if (scenario is "owned" or "crash")
            {
                Assert.Equal(1, reg.ReadDword("ProxyEnable").Value);
                Assert.Equal("127.0.0.1:32123", reg.ReadString("ProxyServer").Value);
                Assert.False(reg.HasKey("ProxyOverride")); // 原先不存在，必须彻底删除，不能留下 lab-bypass！
            }
            else if (scenario == "changed")
            {
                Assert.Equal(0, reg.WriteCount);
                Assert.Equal("127.0.0.1:32124", reg.ReadString("ProxyServer").Value);
            }
            else if (scenario == "other-remote")
            {
                Assert.Equal(0, reg.WriteCount);
                Assert.Equal("example.invalid:8888", reg.ReadString("ProxyServer").Value);
            }
        }

        // 精确整数端口匹配回归：17899 绝不能被认作 1789
        Assert.False(WindowsSystemProxyService.MatchesExactLoopbackPort("127.0.0.1:17899", 1789));
        Assert.True(WindowsSystemProxyService.MatchesExactLoopbackPort("127.0.0.1:17899", 17899));
        Assert.True(WindowsSystemProxyService.MatchesExactLoopbackPort("http=127.0.0.1:1789;https=127.0.0.1:1789", 1789));
        Assert.False(WindowsSystemProxyService.MatchesExactLoopbackPort("http=127.0.0.1:17890", 1789));
    }

    // ==================== P0-04 ====================

    [Fact]
    public async Task P0_04_FixedIpProbe_UsesVerifiedPortMap_NoCrossChannelShift_AndRespectsPortLimit()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;

        using var origin = StartEchoOrRelayServer(_ => "ORIGIN", ct);
        using var landingB = StartEchoOrRelayServer(_ => "FIXED_B", ct);
        using var landingC = StartEchoOrRelayServer(_ => "FIXED_C", ct);
        using var nodeA = StartEchoOrRelayServer(_ => "NODE_A", ct, permitConnectPort: PortOf(landingB));
        using var nodeB = StartEchoOrRelayServer(_ => "NODE_B", ct, permitConnectPort: PortOf(landingB));

        string yaml = BuildTwoNodeYaml(PortOf(nodeA), PortOf(nodeB));
        using var c = CreateIsolatedController();
        Assert.True((await c.ImportSubscriptionFromTextAsync("lab", yaml, ct: ct)).Ok);
        Assert.True((await c.StartCoreAsync(false, false, ct: ct)).Ok);

        // 按 A(失效前置) -> B(正常) -> C(正常) 顺序添加
        Assert.True((await c.SaveFixedIpAsync(new FixedIpChannel
        {
            Id = "f_gone", Name = "gone", Protocol = "http", Server = "127.0.0.1", Port = PortOf(landingB),
            FrontHopMode = FrontHopMode.PinnedNode, FrontHopNode = "non_existent_node", Enabled = true
        }, ct)).Ok);
        Assert.True((await c.SaveFixedIpAsync(new FixedIpChannel
        {
            Id = "f_b", Name = "working", Protocol = "http", Server = "127.0.0.1", Port = PortOf(landingB),
            FrontHopMode = FrontHopMode.FollowPrimary, Enabled = true
        }, ct)).Ok);
        Assert.True((await c.SaveFixedIpAsync(new FixedIpChannel
        {
            Id = "f_c", Name = "last", Protocol = "http", Server = "127.0.0.1", Port = PortOf(landingC),
            FrontHopMode = FrontHopMode.Direct, Enabled = true
        }, ct)).Ok);

        // 1. A 失效前置必须无探针映射且 ProbeFixedIpAsync 明确拒测，绝不能串台去测 B！
        Assert.Equal(-1, RuntimeConfigCompiler.ResolveProbePortForFixedIp(c.ActiveCompiledConfig, "f_gone"));
        var probeGone = await c.ProbeFixedIpAsync("f_gone", ct);
        Assert.False(probeGone.Ok);
        Assert.Contains("拒绝探测", probeGone.Error);

        // 2. B 的权威端口真实命中 FIXED_B，C 的权威端口真实命中 FIXED_C！
        int portB = RuntimeConfigCompiler.ResolveProbePortForFixedIp(c.ActiveCompiledConfig, "f_b");
        int portC = RuntimeConfigCompiler.ResolveProbePortForFixedIp(c.ActiveCompiledConfig, "f_c");
        Assert.True(portB > 0 && portC > 0 && portB != portC);
        Assert.Equal("FIXED_B", await HitViaProxyAsync(portB, PortOf(origin), ct));
        Assert.Equal("FIXED_C", await HitViaProxyAsync(portC, PortOf(origin), ct));

        // 3. 端口上界 65499 压力测试：最多只分配 <=65500 的监听，超限通道绝不返回假端口！
        var limitCompiled = RuntimeConfigCompiler.Compile(
            yaml, c.GetSettings(), [], c.GetFixedIps(), "sec", 12211, 12212, 65499, false);
        Assert.True(limitCompiled.Ok);
        Assert.Equal(2, limitCompiled.VerifiedProbePorts.Count); // 65499 和 65500
        Assert.DoesNotContain("f_gone", limitCompiled.VerifiedProbePorts.Keys);

        // 基址 65500 时仅能分配 1 个，第 2 个健康通道必须返回 -1 且出告警
        var tightCompiled = RuntimeConfigCompiler.Compile(
            yaml, c.GetSettings(), [], c.GetFixedIps(), "sec", 12211, 12212, 65500, false);
        Assert.Single(tightCompiled.VerifiedProbePorts);
        Assert.Equal(-1, RuntimeConfigCompiler.ResolveProbePortForFixedIp(tightCompiled, "f_c"));
        Assert.Contains(tightCompiled.Warnings, w => w.Contains("65500"));

        await c.StopCoreAsync(ct);
    }

    // ==================== P0-05 & P2-07 ====================

    [Fact]
    public async Task P0_05_And_P2_07_SubscriptionEdgeCases_PreserveReject_SupportProviders_RejectDuplicates_WarnEmpty()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;

        using var origin = StartEchoOrRelayServer(_ => "ORIGIN", ct);
        using var nodeA = StartEchoOrRelayServer(_ => "NODE_A", ct);
        using var nodeB = StartEchoOrRelayServer(_ => "NODE_B", ct);

        string baseProxies = $"proxies:\n  - {{name: A, type: http, server: 127.0.0.1, port: {PortOf(nodeA)}}}\n  - {{name: B, type: http, server: 127.0.0.1, port: {PortOf(nodeB)}}}\n";
        string rejectNoGroup = baseProxies + "rules:\n  - MATCH,REJECT\n";
        string providerOnly = $"proxy-providers:\n  src:\n    type: inline\n    payload:\n      - {{name: A, type: http, server: 127.0.0.1, port: {PortOf(nodeA)}}}\n";
        string duplicateKey = baseProxies + "rules:\n  - MATCH,DIRECT\nrules: []\n";

        // 1. 重复顶层键必须明确拒绝
        var dup = SubscriptionConverter.Parse(duplicateKey);
        Assert.False(dup.Ok);
        Assert.Contains("重复", dup.Error);

        using var c = CreateIsolatedController();

        // 2. 缺组但含 MATCH,REJECT：导入成功，真实流量必须被 REJECT（HTTP_502），绝不能退化为 ORIGIN！
        var impReject = await c.ImportSubscriptionFromTextAsync("reject-sub", rejectNoGroup, activateNow: true, ct: ct);
        Assert.True(impReject.Ok, impReject.Message + " | " + impReject.Detail);
        Assert.True((await c.StartCoreAsync(false, false, ct: ct)).Ok);
        Assert.Equal("HTTP_502", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));

        // 3. 仅有内联 proxy-providers 无组：自动生成 use:[src] 策略组；给当前进程设 Proxy 规则穿透本地回环直连后真实命中 NODE_A！
        var impProvider = await c.ImportSubscriptionFromTextAsync("provider-only", providerOnly, activateNow: true, ct: ct);
        Assert.True(impProvider.Ok, impProvider.Message + " | " + impProvider.Detail);
        Assert.Contains("use:", c.ActiveCompiledConfig!.Yaml);
        Assert.Contains("MATCH,节点选择", c.ActiveCompiledConfig!.Yaml);
        string myPath = Environment.ProcessPath!;
        Assert.True((await c.SaveAppRuleAsync(new AppRuleEntry
        {
            AppName = "ProviderTest", ExeName = Path.GetFileName(myPath), FullPath = myPath,
            MatchByFullPath = true, Policy = AppRoutingPolicy.Proxy, Enabled = true
        }, ct)).Ok);
        Assert.Equal("NODE_A", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));

        await c.StopCoreAsync(ct);

        // 4. 空订阅配置代理规则：编译不能静默变 DIRECT 零告警，必须明确告警
        var noSubCompile = RuntimeConfigCompiler.Compile(
            null, new AppSettings { WhitelistMode = false },
            [new AppRuleEntry { AppName = "Lab", ExeName = "lab.exe", Policy = AppRoutingPolicy.Proxy, Enabled = true }],
            [], "sec", 12501, 12502, 12503, false);
        Assert.True(noSubCompile.Ok);
        Assert.NotEmpty(noSubCompile.Warnings);
        Assert.DoesNotContain("PROCESS-NAME,lab.exe,DIRECT", noSubCompile.Yaml);

        // 5. P2-07 订阅自带自定义 listener 和冲突端口被客户端接管时必须记录 ManagedFieldNotices
        string withListener = BuildTwoNodeYaml(PortOf(nodeA), PortOf(nodeB)) +
                              "port: 7880\nlisteners:\n  - {name: existing, type: mixed, port: 18000, listen: 127.0.0.1}\n";
        var managedCompile = RuntimeConfigCompiler.Compile(
            withListener, new AppSettings(), [], [], "sec", 12501, 12502, 12503, false);
        Assert.Contains(managedCompile.ManagedFieldNotices, n => n.Contains("port"));
        Assert.Contains(managedCompile.ManagedFieldNotices, n => n.Contains("listeners"));
    }

    // ==================== P0-06 ====================

    [Fact]
    public async Task P0_06_TransactionalSaveAndDelete_CommaPathRejectedWithoutDiskMutation_DeleteStopsTrafficImmediately()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;

        using var origin = StartEchoOrRelayServer(_ => "ORIGIN", ct);
        using var landing = StartEchoOrRelayServer(_ => "FIXED_LIVE", ct);
        using var nodeA = StartEchoOrRelayServer(_ => "NODE_A", ct);
        using var nodeB = StartEchoOrRelayServer(_ => "NODE_B", ct);

        string yaml = BuildTwoNodeYaml(PortOf(nodeA), PortOf(nodeB));
        using var c = CreateIsolatedController();
        Assert.True((await c.ImportSubscriptionFromTextAsync("lab", yaml, ct: ct)).Ok);
        Assert.True((await c.StartCoreAsync(false, false, ct: ct)).Ok);

        var ch = new FixedIpChannel
        {
            Id = "fx_live", Name = "Live", Protocol = "http", Server = "127.0.0.1", Port = PortOf(landing),
            FrontHopMode = FrontHopMode.Direct, Enabled = true
        };
        Assert.True((await c.SaveFixedIpAsync(ch, ct)).Ok);

        string myPath = Environment.ProcessPath!;
        var app = new AppRuleEntry
        {
            AppName = "Self", ExeName = Path.GetFileName(myPath), FullPath = myPath,
            MatchByFullPath = true, Policy = AppRoutingPolicy.FixedIp, FixedIpId = "fx_live", Enabled = true
        };
        Assert.True((await c.SaveAppRuleAsync(app, ct)).Ok);
        Assert.Equal("FIXED_LIVE", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));

        // 1. 尝试保存含逗号非法路径：必须返回失败，且磁盘 app_rules.json 与运行态都不改动，流量仍走 FIXED_LIVE！
        var badRule = c.Store.LoadAppRules().Single().Clone();
        badRule.FullPath = @"C:\My,Apps\Review75.exe";
        var badSave = await c.SaveAppRuleAsync(badRule, ct);
        Assert.False(badSave.Ok);
        Assert.Equal(myPath, c.Store.LoadAppRules().Single().FullPath, ignoreCase: true);
        Assert.Equal("FIXED_LIVE", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));

        // 2. 删除正在使用的固定通道：必须热载成功后落盘，运行文件不再含 fx_live，新连接立刻阻断为 HTTP_502！
        var delRes = await c.DeleteFixedIpAsync("fx_live", ct);
        Assert.True(delRes.Ok, delRes.Message + " | " + delRes.Detail);
        Assert.Empty(c.GetFixedIps());
        Assert.DoesNotContain("PP_FIXED_fx_live", await File.ReadAllTextAsync(c.Kernel.RuntimeConfigPath, ct));
        Assert.Equal("HTTP_502", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));

        await c.StopCoreAsync(ct);
    }

    // ==================== P0-07 ====================

    [Fact]
    public async Task P0_07_CorruptedRulesFile_RecoversFromSnapshot_AndRefusesStartIfUnrecoverable()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;

        using var origin = StartEchoOrRelayServer(_ => "ORIGIN", ct);
        using var nodeA = StartEchoOrRelayServer(_ => "NODE_A", ct);
        using var nodeB = StartEchoOrRelayServer(_ => "NODE_B", ct);
        string yaml = BuildTwoNodeYaml(PortOf(nodeA), PortOf(nodeB));

        using var c = CreateIsolatedController();
        Assert.True((await c.ImportSubscriptionFromTextAsync("lab", yaml, ct: ct)).Ok);

        string myPath = Environment.ProcessPath!;
        Assert.True((await c.SaveAppRuleAsync(new AppRuleEntry
        {
            AppName = "Protected", ExeName = Path.GetFileName(myPath), FullPath = myPath,
            MatchByFullPath = true, Policy = AppRoutingPolicy.FixedIp, FixedIpId = "missing_ch", Enabled = true
        }, ct)).Ok);

        Assert.True((await c.StartCoreAsync(false, false, ct: ct)).Ok);
        Assert.Equal("HTTP_502", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));
        await c.StopCoreAsync(ct);

        // 场景 A：app_rules.json 损坏，但存在 last_known_good 快照 -> 自动从完好快照恢复保护，绝不放行！
        await File.WriteAllTextAsync(c.Store.AppRulesPath, "{BROKEN_JSON", ct);
        var startRecovered = await c.StartCoreAsync(false, false, ct: ct);
        Assert.True(startRecovered.Ok, startRecovered.Message);
        Assert.Equal("HTTP_502", await HitViaProxyAsync(c.Kernel.ActiveMixedPort, PortOf(origin), ct));
        var snapRec = await c.GetStatusSnapshotAsync(ct);
        Assert.NotEmpty(snapRec.Warnings);
        await c.StopCoreAsync(ct);

        // 场景 B：app_rules.json 损坏且没有完好快照 -> 必须严格拒绝启核，绝不空规则放行！
        if (Directory.Exists(c.Store.LastKnownGoodDir))
            Directory.Delete(c.Store.LastKnownGoodDir, recursive: true);
        await File.WriteAllTextAsync(c.Store.AppRulesPath, "{BROKEN_JSON", ct);

        var startBlocked = await c.StartCoreAsync(false, false, ct: ct);
        Assert.False(startBlocked.Ok);
        Assert.False(c.Kernel.IsRunning);
    }

    // ==================== P0-08 & P1-07 & P2-05 ====================

    [Fact]
    public async Task P0_08_P1_07_P2_05_SanitizedExport_EncryptedDiskProfiles_CleanStop_AndEncryptedMigrationBundle()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = cts.Token;

        string secretYaml = """
            proxies:
              - { name: "SecretNode", type: http, username: "u_sub", password: "SYNTHETIC_NODE_PASSWORD", server: 127.0.0.1, port: 19881 }
            proxy-groups:
              - { name: "PROXY", type: select, proxies: ["SecretNode", "DIRECT"] }
            rules:
              - MATCH,PROXY
            """;

        using var subServer = StartEchoOrRelayServer(_ => secretYaml, ct);
        using var c = CreateIsolatedController();

        Assert.True((await c.ImportSubscriptionFromUrlAsync(
            $"http://127.0.0.1:{PortOf(subServer)}/sub?token=SYNTHETIC_URL_TOKEN",
            "敏感测试订阅", SubscriptionDownloadMode.Direct, activateNow: true, ct: ct)).Ok);

        Assert.True((await c.SaveFixedIpAsync(new FixedIpChannel
        {
            Name = "敏感通道", Protocol = "socks5", Server = "203.0.113.42", Port = 10800,
            Username = "fx_user", PlainPasswordInput = "SYNTHETIC_FIXED_PASSWORD",
            FrontHopMode = FrontHopMode.Direct, Enabled = true
        }, ct)).Ok);

        Assert.True((await c.StartCoreAsync(false, false, ct: ct)).Ok);
        Assert.True(File.Exists(c.Kernel.RuntimeConfigPath));

        // 1. 停止内核后，运行期 config.yaml 和 .bak 必须全部彻底清除（根治 P1-07）
        Assert.True((await c.StopCoreAsync(ct)).Ok);
        Assert.False(File.Exists(c.Kernel.RuntimeConfigPath));
        Assert.False(File.Exists(c.Kernel.RuntimeConfigPath + ".bak"));

        // 2. 订阅在磁盘为 .yaml.dpapi 加密文件，不含明文节点密码
        var profId = c.GetProfiles().Single().Id;
        var dpapiPath = Path.Combine(c.Store.ProfilesDir, $"{profId}.yaml.dpapi");
        Assert.True(File.Exists(dpapiPath));
        Assert.DoesNotContain("SYNTHETIC_NODE_PASSWORD", await File.ReadAllTextAsync(dpapiPath, ct));

        // 3. 默认诊断导出采用严格字段白名单，绝不包含任何敏感标记（根治 P0-08）
        string diag = c.Store.ExportSanitizedDiagnosticJson();
        Assert.DoesNotContain("SYNTHETIC_URL_TOKEN", diag);
        Assert.DoesNotContain("SYNTHETIC_NODE_PASSWORD", diag);
        Assert.DoesNotContain("SYNTHETIC_FIXED_PASSWORD", diag);
        Assert.DoesNotContain("fx_user", diag);
        Assert.DoesNotContain("203.0.113.42", diag);

        // 4. 加密迁移包（AES-256-GCM + PBKDF2-SHA256）：密文无明文，错口令拒收，正口令在干净目录完整恢复（P2-05）
        byte[] bundle = c.Store.ExportEncryptedMigrationBundle("StrongPass#2026", includeFixedIpPasswords: true);
        string bundleUtf8 = Encoding.UTF8.GetString(bundle);
        Assert.DoesNotContain("SYNTHETIC_URL_TOKEN", bundleUtf8);
        Assert.DoesNotContain("SYNTHETIC_NODE_PASSWORD", bundleUtf8);
        Assert.DoesNotContain("SYNTHETIC_FIXED_PASSWORD", bundleUtf8);

        var (badPrev, _) = c.Store.DecryptMigrationBundle(bundle, "WrongPass#0000");
        Assert.False(badPrev.Ok);

        var freshDir = Path.Combine(_tempDir, "migrated_machine");
        using var c2 = new ProxyEngineController(freshDir, _runtimeDir, dryRunNoHostMutation: true);
        var restored = await c2.ImportEncryptedMigrationBundleAsync(bundle, "StrongPass#2026", ct);
        Assert.True(restored.Ok, restored.Message + " | " + restored.Detail);

        Assert.Single(c2.GetProfiles());
        Assert.Single(c2.GetFixedIps());
        Assert.True(ConfigStore.TryUnprotectSecret(c2.GetFixedIps()[0].ProtectedPassword, out var plainFx));
        Assert.Equal("SYNTHETIC_FIXED_PASSWORD", plainFx);
        Assert.False(c2.GetSettings().AllowLan);
        Assert.False(c2.GetSettings().LaunchAtStartup);
    }

    // ==================== P1-01 / P1-03 / P1-08 / P1-13 / P1-15 ====================

    [Fact]
    public async Task P1_01_03_08_13_15_SafeDefaults_CrashLeaseRelease_NoProxyDowngrade_PortRebind_AndLocalSettings()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;

        // P1-01 出厂默认不自动启核、不自动改系统代理
        var defaults = new AppSettings();
        Assert.False(defaults.AutoStartCoreOnLaunch);
        Assert.False(defaults.AutoEnableSystemProxyOnStart);
        Assert.Equal("light", defaults.Theme);
        Assert.True(defaults.PrivacyMaskIp);

        var reg = new InMemoryProxyRegistry(enable: 1, server: "127.0.0.1:31111", overrideVal: "localhost");
        int startupWriteCalls = 0;

        using var c = new ProxyEngineController(
            customDataDir: Path.Combine(_tempDir, "ctrl_lifecycle"),
            customRuntimeDir: _runtimeDir,
            dryRunNoHostMutation: false,
            customProxyRegistry: reg,
            customStartupWriter: _ => Interlocked.Increment(ref startupWriteCalls));

        // 无订阅初始化不启核、不动原系统代理
        Assert.True((await c.InitializeAsync(false, ct)).Ok);
        var st0 = await c.GetStatusSnapshotAsync(ct);
        Assert.False(st0.CoreRunning);
        Assert.Equal("127.0.0.1:31111", reg.ReadString("ProxyServer").Value);

        // P1-08 停核状态下强制通过代理下载或探测出口，严格拒绝绝不降级直连！
        var dlFail = await SubscriptionDownloader.DownloadAsync("http://127.0.0.1:1/sub", SubscriptionDownloadMode.CoreProxy, null, 0, ct);
        Assert.False(dlFail.Ok);
        var probeFail = await c.ProbeCurrentExitIpAsync(viaProxy: true, ct: ct);
        Assert.False(probeFail.Ok);

        // 手动无参启动尊重 AutoEnableSystemProxyOnStart=false，不会私自改系统代理
        Assert.True((await c.StartCoreAsync(ct: ct)).Ok);
        var st1 = await c.GetStatusSnapshotAsync(ct);
        Assert.True(st1.CoreRunning);
        Assert.False(st1.SystemProxyEnabled);
        Assert.Equal("127.0.0.1:31111", reg.ReadString("ProxyServer").Value);

        // 开启系统代理 -> 内存注册表接管到本内核混合端口
        Assert.True((await c.SetSystemProxyAsync(true, ct)).Ok);
        Assert.Equal($"127.0.0.1:{c.Kernel.ActiveMixedPort}", reg.ReadString("ProxyServer").Value);

        // P1-15 托盘切 Global 后，无论调局部 SetThemeAsync / SetPrivacyMaskAsync 还是拿旧 settings 调 UpdateSettingsAsync，
        // 绝不把模式退回 Rule，也不无故调用自启写入！
        var oldSettingsSnapshot = c.GetSettings();
        Assert.Equal(RoutingMode.Rule, oldSettingsSnapshot.RoutingMode);
        Assert.True((await c.SetRoutingModeAsync(RoutingMode.Global, ct)).Ok);

        Assert.True((await c.SetThemeAsync("dark", ct)).Ok);
        Assert.True((await c.SetPrivacyMaskAsync(false, ct)).Ok);
        oldSettingsSnapshot.DelayTestUrl = "https://www.gstatic.com/generate_204";
        Assert.True((await c.UpdateSettingsAsync(oldSettingsSnapshot, ct)).Ok);
        Assert.Equal(RoutingMode.Global, c.GetSettings().RoutingMode);
        Assert.Equal(0, startupWriteCalls);

        // P1-13 运行中修改 MixedPort 与 ProbePort，真实重绑定到新端口并同步切换系统代理租约！
        int oldMixed = c.Kernel.ActiveMixedPort;
        int newMixed = GetFreeTcpPort();
        int newProbe = GetFreeTcpPort();
        while (newProbe == newMixed || newProbe > 65400) newProbe = GetFreeTcpPort();
        var rebindSettings = c.GetSettings();
        rebindSettings.MixedPort = newMixed;
        rebindSettings.ProbePort = newProbe;
        var rebindRes = await c.UpdateSettingsAsync(rebindSettings, ct);
        Assert.True(rebindRes.Ok, rebindRes.Message + " | " + rebindRes.Detail);
        Assert.NotEqual(oldMixed, c.Kernel.ActiveMixedPort);
        Assert.Equal(newMixed, c.Kernel.ActiveMixedPort);
        Assert.Equal(newProbe, c.Kernel.ActiveProbePort);
        Assert.Equal($"127.0.0.1:{newMixed}", reg.ReadString("ProxyServer").Value);

        // P1-03 意外终止自有子内核：必须自动恢复原系统代理租约（回到 31111）并给出非空 CoreError！
        int childPid = c.Kernel.RunningPid;
        using (var proc = Process.GetProcessById(childPid))
        {
            Assert.Equal(Path.Combine(_runtimeDir, "mihomo.exe"), proc.MainModule?.FileName, ignoreCase: true);
            proc.Kill();
            await proc.WaitForExitAsync(ct);
        }

        // 等待异步崩溃回调释放租约
        RuntimeStatusSnapshot? crashSnap = null;
        for (int i = 0; i < 30; i++)
        {
            await Task.Delay(100, ct);
            crashSnap = await c.GetStatusSnapshotAsync(ct);
            if (!crashSnap.CoreRunning && !string.IsNullOrEmpty(crashSnap.CoreError) &&
                reg.ReadString("ProxyServer").Value == "127.0.0.1:31111")
                break;
        }
        Assert.NotNull(crashSnap);
        Assert.False(crashSnap!.CoreRunning);
        Assert.False(string.IsNullOrWhiteSpace(crashSnap.CoreError));
        Assert.Equal("127.0.0.1:31111", reg.ReadString("ProxyServer").Value);
        Assert.Equal(1, reg.ReadDword("ProxyEnable").Value);
    }

    // ==================== P1-04 & P1-05 并发竞态 ====================

    [Fact]
    public async Task P1_04_And_P1_05_ConcurrencyRaces_DownloadDeleteImport_And_ProbeCasAndStaleClear()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;

        const string sampleYaml = """
            proxies:
              - { name: "N1", type: http, server: 127.0.0.1, port: 19911 }
            proxy-groups:
              - { name: "PROXY", type: select, proxies: ["N1", "DIRECT"] }
            rules:
              - MATCH,PROXY
            """;

        // ---- 1. P1-04 订阅下载期间删除 / 并发导入竞态 ----
        var started = new ManualResetEventSlim();
        var release = new ManualResetEventSlim();
        bool returnFail = false;

        using var slowServer = StartEchoOrRelayServer(_ =>
        {
            started.Set();
            release.Wait(ct);
            return returnFail ? "@denied" : sampleYaml;
        }, ct);

        using var cSub = CreateIsolatedController("sub_race");
        Assert.True((await cSub.ImportSubscriptionFromTextAsync("orig", sampleYaml, ct: ct)).Ok);
        var p = cSub.GetProfiles().Single();
        p.SourceUrl = $"http://127.0.0.1:{PortOf(slowServer)}/sub";
        cSub.Store.SaveProfiles([p]);

        // 场景 A：更新成功返回前已删除 -> 绝不复活！
        var updTask1 = cSub.UpdateSubscriptionAsync(p.Id, ct);
        Assert.True(started.Wait(TimeSpan.FromSeconds(5)));
        Assert.True((await cSub.DeleteProfileAsync(p.Id, ct)).Ok);
        Assert.Empty(cSub.GetProfiles());
        release.Set();
        var updRes1 = await updTask1;
        Assert.False(updRes1.Ok);
        Assert.Empty(cSub.GetProfiles());

        // 场景 B：更新失败返回前并发新导入了第 2 条 -> 绝不丢掉第 2 条！
        started.Reset();
        release.Reset();
        returnFail = true;
        Assert.True((await cSub.ImportSubscriptionFromTextAsync("p1", sampleYaml, ct: ct)).Ok);
        var p1 = cSub.GetProfiles().Single();
        p1.SourceUrl = $"http://127.0.0.1:{PortOf(slowServer)}/sub";
        cSub.Store.SaveProfiles([p1]);

        var updTask2 = cSub.UpdateSubscriptionAsync(p1.Id, ct);
        Assert.True(started.Wait(TimeSpan.FromSeconds(5)));
        Assert.True((await cSub.ImportSubscriptionFromTextAsync("p2", sampleYaml, activateNow: false, ct: ct)).Ok);
        Assert.Equal(2, cSub.GetProfiles().Count);
        release.Set();
        var updRes2 = await updTask2;
        Assert.False(updRes2.Ok);
        Assert.Equal(2, cSub.GetProfiles().Count);
        Assert.Contains(cSub.GetProfiles(), x => x.Name == "p2");

        // ---- 2. P1-05 固定 IP 双通道并发探测 + 迟到不复活 + 编辑清旧出口 + 失败不改成功时间 ----
        var pendingProbes = new ConcurrentDictionary<int, TaskCompletionSource<IpProbeResult>>();
        using var cProbe = new ProxyEngineController(
            customDataDir: Path.Combine(_tempDir, "probe_race"),
            customRuntimeDir: _runtimeDir,
            dryRunNoHostMutation: true,
            customProbeExecutor: (port, token) =>
            {
                var tcs = new TaskCompletionSource<IpProbeResult>(TaskCreationOptions.RunContinuationsAsynchronously);
                pendingProbes[port] = tcs;
                return tcs.Task.WaitAsync(token);
            });

        var chA = new FixedIpChannel { Id = "a", Name = "A", Protocol = "http", Server = "127.0.0.1", Port = 20001, FrontHopMode = FrontHopMode.Direct, Enabled = true };
        var chB = new FixedIpChannel { Id = "b", Name = "B", Protocol = "http", Server = "127.0.0.1", Port = 20002, FrontHopMode = FrontHopMode.Direct, Enabled = true };
        cProbe.Store.SaveFixedIps([chA, chB]);
        Assert.True((await cProbe.StartCoreAsync(false, false, ct: ct)).Ok);

        int portA = RuntimeConfigCompiler.ResolveProbePortForFixedIp(cProbe.ActiveCompiledConfig, "a");
        int portB = RuntimeConfigCompiler.ResolveProbePortForFixedIp(cProbe.ActiveCompiledConfig, "b");

        // 并发同时探测 A 和 B：两者结果必须同时保留，互不覆盖！
        var tA = cProbe.ProbeFixedIpAsync("a", ct);
        var tB = cProbe.ProbeFixedIpAsync("b", ct);
        while (!pendingProbes.ContainsKey(portA) || !pendingProbes.ContainsKey(portB))
            await Task.Delay(20, ct);

        pendingProbes[portA].SetResult(new IpProbeResult { Ok = true, ExitIp = "192.0.2.1", DelayMs = 35 });
        pendingProbes[portB].SetResult(new IpProbeResult { Ok = true, ExitIp = "192.0.2.2", DelayMs = 45 });
        await Task.WhenAll(tA, tB);

        var afterDual = cProbe.GetFixedIps();
        Assert.Equal("192.0.2.1", afterDual.First(x => x.Id == "a").LastExitIp);
        Assert.Equal("192.0.2.2", afterDual.First(x => x.Id == "b").LastExitIp);
        var verifiedTimeA = afterDual.First(x => x.Id == "a").LastVerifiedAtUtc;
        Assert.NotNull(verifiedTimeA);

        // 探测失败只记录 LastCheckError 与 LastAttemptAtUtc，绝不篡改 LastVerifiedAtUtc！
        pendingProbes.Clear();
        var tAFail = cProbe.ProbeFixedIpAsync("a", ct);
        while (!pendingProbes.ContainsKey(portA)) await Task.Delay(20, ct);
        await Task.Delay(30, ct);
        pendingProbes[portA].SetResult(new IpProbeResult { Ok = false, Error = "mock_timeout" });
        await tAFail;
        var aAfterFail = cProbe.GetFixedIps().First(x => x.Id == "a");
        Assert.Equal("mock_timeout", aAfterFail.LastCheckError);
        Assert.Equal(verifiedTimeA, aAfterFail.LastVerifiedAtUtc);
        Assert.NotNull(aAfterFail.LastAttemptAtUtc);

        // 编辑 A 的端口：旧实测出口与时间必须立即清空！
        aAfterFail.Port = 20099;
        Assert.True((await cProbe.SaveFixedIpAsync(aAfterFail, ct)).Ok);
        var aAfterEdit = cProbe.GetFixedIps().First(x => x.Id == "a");
        Assert.Equal("", aAfterEdit.LastExitIp);
        Assert.Null(aAfterEdit.LastVerifiedAtUtc);

        // 探测 B 期间删除 B，迟到结果返回后绝不把 B 复活回列表！
        pendingProbes.Clear();
        var tBLate = cProbe.ProbeFixedIpAsync("b", ct);
        while (!pendingProbes.ContainsKey(portB)) await Task.Delay(20, ct);
        Assert.True((await cProbe.DeleteFixedIpAsync("b", ct)).Ok);
        Assert.Single(cProbe.GetFixedIps());
        pendingProbes[portB].SetResult(new IpProbeResult { Ok = true, ExitIp = "192.0.2.99" });
        await tBLate;
        Assert.Single(cProbe.GetFixedIps());
        Assert.DoesNotContain(cProbe.GetFixedIps(), x => x.Id == "b");

        await cProbe.StopCoreAsync(ct);
    }

    // ==================== P1-10 / P1-11 / P1-12 / P1-18 / P1-19 / P2-05 / P2-06 ====================

    [Fact]
    public async Task P1_10_11_12_18_19_And_P2_05_06_PathScope_Grouping_Favorite_StreamLimit_ShareLinks_CustomRules()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = cts.Token;

        // 1. P1-10：正斜杠路径自动规范化；MatchByFullPath=true 时，无完整路径的子项绝不降级成全局 PROCESS-NAME！
        var normOk = RuntimeConfigCompiler.TryBuildStrictProcessMatchers(new AppRuleEntry
        {
            AppName = "Agent",
            ExeName = "Agent.exe",
            FullPath = "C:/Lab/Agent.exe",
            MatchByFullPath = true,
            AssociatedProcesses = ["helper.exe", "C:/Lab/worker.exe"]
        }, out var matchers, out _);
        Assert.True(normOk);
        Assert.Contains(@"PROCESS-PATH,C:\Lab\Agent.exe", matchers);
        Assert.Contains(@"PROCESS-PATH,C:\Lab\worker.exe", matchers);
        Assert.DoesNotContain("PROCESS-NAME,helper.exe", matchers);

        // 2. P1-11：同目录不因含 "web" 误并，且不同路径同名连接绝不误归属！
        var discovery = new WindowsAppDiscoveryService();
        var map = new Dictionary<string, DiscoveredAppItem>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in new[] { "alpha", "web-editor", "node", "beta" })
        {
            string f = $@"C:\LabSuite\tools\{name}.exe";
            map[f] = new DiscoveredAppItem
            {
                AppKey = f, FullPath = f, ExeName = name + ".exe", InstallDir = @"C:\LabSuite\tools",
                MemoryBytes = name == "alpha" ? 1000 : 1,
                Processes = [new ProcessMemberItem { FullPath = f, ExeName = name + ".exe" }]
            };
        }
        var mergeMethod = typeof(WindowsAppDiscoveryService).GetMethod("MergeSameAppSubExecutables", BindingFlags.Instance | BindingFlags.NonPublic)!;
        mergeMethod.Invoke(discovery, [map]);
        Assert.Equal(4, map.Count); // 四个独立软件必须保持独立！

        var matchMethod = typeof(WindowsAppDiscoveryService).GetMethod("FindMatchingItemForConnection", BindingFlags.Static | BindingFlags.NonPublic)!;
        var wrongMatch = (DiscoveredAppItem?)matchMethod.Invoke(null, [map.Values, new LiveConnectionItem { ProcessPath = @"D:\other\node.exe", Process = "node.exe" }]);
        Assert.Null(wrongMatch);

        // 3. P1-12 & P2-05 & P2-06：局部收藏应用不丢离线子进程；自定义规则 & 节点收藏持久化
        using var c = CreateIsolatedController("app_fav");
        Assert.True((await c.SaveAppRuleAsync(new AppRuleEntry
        {
            AppName = "Studio", ExeName = "Studio.exe", FullPath = @"C:\Studio\Studio.exe",
            MatchByFullPath = true, Policy = AppRoutingPolicy.Proxy,
            AssociatedProcesses = [@"C:\Studio\StudioHelper.exe"], Enabled = true
        }, ct)).Ok);

        Assert.True((await c.SetAppFavoriteAsync("Studio", "Studio.exe", @"C:\Studio\Studio.exe", true, ct)).Ok);
        var afterFav = c.Store.LoadAppRules().Single();
        Assert.True(afterFav.Favorite);
        Assert.Equal(AppRoutingPolicy.Proxy, afterFav.Policy);
        Assert.Contains(@"C:\Studio\StudioHelper.exe", afterFav.AssociatedProcesses);

        Assert.True((await c.ToggleFavoriteNodeAsync("🇯🇵 Tokyo", ct)).Ok);
        Assert.Contains("🇯🇵 Tokyo", c.GetSettings().FavoriteNodes);
        Assert.True((await c.SaveCustomRulesAsync([new CustomRuleOverride { RuleExpression = "DOMAIN-SUFFIX,internal.corp,DIRECT", Note = "内网", Enabled = true }], ct)).Ok);
        Assert.Single(c.GetSettings().CustomRules);

        // 4. P1-19：分享链接完整保留 Trojan ws-opts，无效/不支持项产出逐行 LineWarnings
        var parsedShare = SubscriptionConverter.Parse(
            "trojan://test@127.0.0.1:12244?type=ws&path=%2Fexample&host=cdn.example.com#DemoTrojan\n" +
            "ss://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:pwd")) + "@127.0.0.1:8388?plugin=v2ray-plugin#BadPlugin\n" +
            "ss://invalid");
        Assert.True(parsedShare.Ok);
        Assert.Equal(1, parsedShare.ProxyCount);
        Assert.Contains("ws-opts", parsedShare.NormalizedYaml);
        Assert.Contains("/example", parsedShare.NormalizedYaml);
        Assert.Equal(2, parsedShare.LineWarnings.Count);

        // 5. P1-18：下载器超大响应（超过 16 MB 上限）必须安全拦截不爆内存
        using var hugeServer = StartRawBytesServer(17 * 1024 * 1024, ct);
        var hugeDl = await SubscriptionDownloader.DownloadAsync($"http://127.0.0.1:{PortOf(hugeServer)}/huge", SubscriptionDownloadMode.Direct, null, 0, ct);
        Assert.False(hugeDl.Ok);
        Assert.Contains("16 MB", hugeDl.Error);
    }

    // ==================== 辅助基础设施 ====================

    private ProxyEngineController CreateIsolatedController(string suffix = "")
    {
        var dir = string.IsNullOrEmpty(suffix) ? _tempDir : Path.Combine(_tempDir, suffix);
        var c = new ProxyEngineController(dir, _runtimeDir, dryRunNoHostMutation: true);
        var set = c.GetSettings();
        set.MixedPort = GetFreeTcpPort();
        set.ControllerPort = GetFreeTcpPort();
        set.ProbePort = GetFreeTcpPort();
        while (set.ProbePort > 65400 || set.ProbePort == set.MixedPort || set.ProbePort == set.ControllerPort)
            set.ProbePort = GetFreeTcpPort();
        c.Store.SaveSettings(set);
        return c;
    }

    private static string BuildTwoNodeYaml(int portA, int portB) =>
        $"proxies:\n  - {{name: A, type: http, server: 127.0.0.1, port: {portA}}}\n  - {{name: B, type: http, server: 127.0.0.1, port: {portB}}}\n" +
        "proxy-groups:\n  - {name: PROXY, type: select, proxies: [A, B, DIRECT]}\n" +
        "rules:\n  - IP-CIDR,127.0.0.0/8,PROXY,no-resolve\n  - MATCH,DIRECT\n";

    private static int PortOf(TcpListener s) => ((IPEndPoint)s.LocalEndpoint).Port;

    private static int _nextSafePort = 26100;

    private static int GetFreeTcpPort()
    {
        for (int attempt = 0; attempt < 200; attempt++)
        {
            int candidate = Interlocked.Increment(ref _nextSafePort);
            if (candidate > 58000)
            {
                Interlocked.Exchange(ref _nextSafePort, 26100);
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
        if (proxyPort is <= 0 or > 65535) return "INVALID_PORT";
        using var handler = new SocketsHttpHandler { UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{proxyPort}") };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            using var resp = await http.GetAsync($"http://127.0.0.1:{targetPort}/ping", ct);
            return resp.IsSuccessStatusCode ? await resp.Content.ReadAsStringAsync(ct) : $"HTTP_{(int)resp.StatusCode}";
        }
        catch (Exception ex)
        {
            return ex.GetType().Name;
        }
    }

    private static TcpListener StartEchoOrRelayServer(Func<string, string> answer, CancellationToken ct, int permitConnectPort = 0)
    {
        var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await server.AcceptTcpClientAsync(ct); }
                catch { break; }

                _ = Task.Run(async () =>
                {
                    using var cl = client;
                    try
                    {
                        var stream = cl.GetStream();
                        var rd = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                        var head = await rd.ReadLineAsync(ct) ?? "";
                        while (await rd.ReadLineAsync(ct) is { Length: > 0 } line)
                            head += "\n" + line;

                        if (permitConnectPort > 0 && head.StartsWith($"CONNECT 127.0.0.1:{permitConnectPort} ", StringComparison.Ordinal))
                        {
                            using var peer = new TcpClient();
                            await peer.ConnectAsync(IPAddress.Loopback, permitConnectPort, ct);
                            await stream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(), ct);
                            await Task.WhenAny(stream.CopyToAsync(peer.GetStream(), ct), peer.GetStream().CopyToAsync(stream, ct));
                            return;
                        }
                        if (head.StartsWith("CONNECT ", StringComparison.Ordinal))
                        {
                            await stream.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(), ct);
                            head = await rd.ReadLineAsync(ct) ?? "";
                            while (await rd.ReadLineAsync(ct) is { Length: > 0 } more)
                                head += "\n" + more;
                        }

                        var body = answer(head);
                        string status = body == "@denied" ? "403 Forbidden" : "200 OK";
                        var bytes = Encoding.UTF8.GetBytes(body);
                        var headerBytes = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {bytes.Length}\r\n\r\n");
                        await stream.WriteAsync(headerBytes, ct);
                        await stream.WriteAsync(bytes, ct);
                    }
                    catch { }
                }, ct);
            }
        }, ct);
        return server;
    }

    private static TcpListener StartRawBytesServer(int totalBytes, CancellationToken ct)
    {
        var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await server.AcceptTcpClientAsync(ct); }
                catch { break; }

                _ = Task.Run(async () =>
                {
                    using var cl = client;
                    try
                    {
                        var ns = cl.GetStream();
                        var buf = new byte[1024];
                        _ = await ns.ReadAsync(buf, ct);
                        var hdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {totalBytes}\r\n\r\n");
                        await ns.WriteAsync(hdr, ct);
                        var chunk = new byte[65536];
                        Array.Fill(chunk, (byte)'A');
                        int remain = totalBytes;
                        while (remain > 0)
                        {
                            int n = Math.Min(remain, chunk.Length);
                            await ns.WriteAsync(chunk.AsMemory(0, n), ct);
                            remain -= n;
                        }
                    }
                    catch { }
                }, ct);
            }
        }, ct);
        return server;
    }

    private sealed class InMemoryProxyRegistry : ISystemProxyRegistryBackend
    {
        private readonly Dictionary<string, object> _map = new(StringComparer.OrdinalIgnoreCase);
        public int WriteCount { get; private set; }

        public InMemoryProxyRegistry(int enable, string? server, string? overrideVal)
        {
            _map["ProxyEnable"] = enable;
            if (server != null) _map["ProxyServer"] = server;
            if (overrideVal != null) _map["ProxyOverride"] = overrideVal;
        }

        public void ResetWriteCount() => WriteCount = 0;
        public bool HasKey(string name) => _map.ContainsKey(name);

        public (bool Existed, int Value) ReadDword(string name) =>
            _map.TryGetValue(name, out var v) ? (true, Convert.ToInt32(v)) : (false, 0);

        public (bool Existed, string Value) ReadString(string name) =>
            _map.TryGetValue(name, out var v) ? (true, v?.ToString() ?? "") : (false, "");

        public void WriteDword(string name, int value)
        {
            WriteCount++;
            _map[name] = value;
        }

        public void WriteString(string name, string value)
        {
            WriteCount++;
            _map[name] = value;
        }

        public void DeleteValueIfExists(string name)
        {
            if (_map.Remove(name)) WriteCount++;
        }

        public void NotifySystemChanged() { }
    }
}
