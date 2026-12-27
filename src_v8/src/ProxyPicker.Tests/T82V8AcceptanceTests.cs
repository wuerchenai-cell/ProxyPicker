using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyPicker.Core;
using ProxyPicker.Core.Apps;
using ProxyPicker.Core.Compiler;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Network;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Service;
using Xunit;

namespace ProxyPicker.Tests;

/// <summary>
/// ProxyPicker 8.0 (T82) 全量真内核与端到端验收测试套件：
/// 1. 真 Windows MSIX 包发现 + 未见过陌生软件深层 resources 盲验 + 别名回定位 + 升级换目录延续；
/// 2. 跨软件路径冲突顺序无关前置阻断 + 旧重复软件同策略自动合并与冲突显式确认；
/// 3. 4 份自由多订阅并行 + 同源不同软件不同国家 + 批量保护冲突拦截 + 默认目标缺失严格 MATCH,REJECT；
/// 4. 生产常驻后台 LiveAutoSwitchMonitor 零人工喂数据真自动换线（真实关停上游触发硬件故障切换 + 旁观长流零中断 + 分通道时间序列 + 一键撤销）；
/// 5. 全机离线防误换 + 跨订阅固定节点强制重选；
/// 6. 服务独立受控系统目录解耦 + 卸载永不隐藏 + 便携目录退出即刻可改名/删除释放；
/// 7. 白名单联动快捷方式 (T67-L05) + 随开随关防循环冷却 (T67-L02)。
/// </summary>
[Collection("RealMihomoKernel")]
public sealed class T82V8AcceptanceTests : IDisposable
{
    private static int _nextPort = 38100;
    private readonly string _tempDir;
    private readonly string _runtimeDir;

    public T82V8AcceptanceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ProxyPickerT82Tests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
        _runtimeDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "runtime"));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    // ==================== 1. 真 MSIX + 未见过深层 resources 软件盲验 + 别名搜索 + 升级延续 ====================

    [Fact]
    public void T82_01_SinglePickSoftware_RealMsix_UnseenDeepResourcesBlindTest_AliasSearch_AndUpgradeContinuity()
    {
        // A. 真 Windows 只读 MSIX 包清单发现（零硬编码品牌，验证通用 AppModel + AppxManifest 能力）
        var realMsixApps = WindowsPackageCatalog.EnumerateInstalledPackageEntries();
        Assert.NotEmpty(realMsixApps);
        Assert.All(realMsixApps.Take(20), app =>
        {
            Assert.False(string.IsNullOrWhiteSpace(app.DisplayName));
            Assert.False(string.IsNullOrWhiteSpace(app.AppUserModelId));
            Assert.False(string.IsNullOrWhiteSpace(app.PackageFamilyName));
        });

        // 若本机恰好注册了任何包含深层后台组件的 MSIX 包（例如含 resources 或多 exe），验证只靠清单规则即可发现且无路径穿越
        var withCompanions = realMsixApps.Where(a => a.DeclaredMembers.Count > 0).ToList();
        foreach (var pkg in withCompanions.Take(5))
        {
            foreach (var cp in pkg.DeclaredMembers)
                Assert.StartsWith(pkg.InstallRoot, cp.FullPath, StringComparison.OrdinalIgnoreCase);
        }

        // B. 构造从未出现在代码中的陌生异名软件（含深层 app\resources\bin\nebula-daemon.exe，根治 7.0 跳过 resources 漏网）
        var appRoot = Path.Combine(_tempDir, "UnseenVendor", "NebulaWorkbench");
        var resBin = Path.Combine(appRoot, "app", "resources", "bin");
        var pluginDir = Path.Combine(appRoot, "plugins");
        var otherToolDir = Path.Combine(_tempDir, "IndependentCli");
        var sharedPyDir = Path.Combine(_tempDir, "Python312");
        Directory.CreateDirectory(resBin);
        Directory.CreateDirectory(pluginDir);
        Directory.CreateDirectory(otherToolDir);
        Directory.CreateDirectory(sharedPyDir);

        var mainExe = Path.Combine(appRoot, "NebulaUI.exe");
        var deepDaemon = Path.Combine(resBin, "nebula-daemon.exe");
        var syncHelper = Path.Combine(pluginDir, "sync-worker.exe");
        var independentSameName = Path.Combine(otherToolDir, "nebula-daemon.exe");
        var sharedPython = Path.Combine(sharedPyDir, "python.exe");
        foreach (var p in new[] { mainExe, deepDaemon, syncHelper, independentSameName, sharedPython })
            File.WriteAllBytes(p, [0x4D, 0x5A, 0x90, 0x00]); // 最小有效 PE 头标记

        var identity = new SoftwareIdentityService();
        var binding = identity.CreateOrRefreshBindingFromPath(mainExe, "Nebula Workbench", "rt_demo", "BlindTest");

        // 一次选择主入口，必须自动涵盖深层 resources 后台，且绝不误吞独立目录同名文件或共享 python.exe
        var memberPaths = binding.Members.Select(m => m.FullPath).ToList();
        Assert.Contains(mainExe, memberPaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(deepDaemon, memberPaths, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(syncHelper, memberPaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(independentSameName, memberPaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(sharedPython, memberPaths, StringComparer.OrdinalIgnoreCase);

        // 搜索别名（后台文件名 nebula-daemon）必须命中同一软件条目，绝不另起重复行
        Assert.Contains(binding.Aliases, a => a.Contains("nebula-daemon", StringComparison.OrdinalIgnoreCase));

        // C. 模拟版本升级换目录，旧进程仍在运行 -> 新路径自动加入，旧运行进程保留保护直至自然退出
        var oldRoot = Path.Combine(_tempDir, "Packages", "Acme.Studio_1.0.0_x64");
        var newRoot = Path.Combine(_tempDir, "Packages", "Acme.Studio_2.0.0_x64");
        Directory.CreateDirectory(Path.Combine(oldRoot, "app", "resources"));
        Directory.CreateDirectory(Path.Combine(newRoot, "app", "resources"));
        var oldMain = Path.Combine(oldRoot, "Studio.exe");
        var oldHelper = Path.Combine(oldRoot, "app", "resources", "studio-agent.exe");
        var newMain = Path.Combine(newRoot, "Studio.exe");
        var newHelper = Path.Combine(newRoot, "app", "resources", "studio-agent.exe");
        foreach (var p in new[] { oldMain, oldHelper, newMain, newHelper })
            File.WriteAllBytes(p, [0x4D, 0x5A, 0x90, 0x00]);

        var studioBinding = identity.CreateOrRefreshBindingFromPath(oldMain, "Acme Studio", "rt_work", "MsixTest");
        studioBinding.PackageFamilyName = "Acme.Studio_testfam";
        studioBinding.PackageEntryId = "App";
        var mockUpgradedEntry = new WindowsPackageCatalog.PackageEntryInfo
        {
            PackageFamilyName = "Acme.Studio_testfam",
            PackageFullName = "Acme.Studio_2.0.0_x64__testfam",
            EntryId = "App",
            DisplayName = "Acme Studio",
            InstallRoot = newRoot,
            PrimaryExePath = newMain,
            DeclaredMembers =
            [
                new WindowsPackageCatalog.DeclaredPackageMember
                {
                    FullPath = newHelper,
                    ExeName = "studio-agent.exe",
                    SourceKind = "ManifestFirewallRule",
                    IsSharedRuntime = false
                }
            ]
        };
        var stillRunning = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { oldMain, oldHelper };
        bool changed = identity.RefreshBindingForUpgradeIfNeeded(studioBinding, stillRunning, mockUpgradedEntry);
        Assert.True(changed);
        Assert.Equal(newMain, studioBinding.PrimaryExePath, ignoreCase: true);
        Assert.Contains(studioBinding.Members, m => string.Equals(m.FullPath, newMain, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(studioBinding.Members, m => string.Equals(m.FullPath, newHelper, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(studioBinding.Members, m => string.Equals(m.FullPath, oldHelper, StringComparison.OrdinalIgnoreCase)); // 运行中旧进程持续受护！
    }

    // ==================== 2. 跨软件路径冲突顺序无关前置阻断 & 旧重复合并/冲突 ====================

    [Fact]
    public void T82_02_CrossAppPathConflictBlocked_OrderIndependent_AndDuplicateMergeOrConflictPrompt()
    {
        const string sharedHelper = @"C:\MockApps\Shared\helper.exe";
        var state = new V7PersistedState();
        state.Sources.Add(new SourceRecord
        {
            Id = "src1", Name = "订阅一", Enabled = true,
            Nodes = [new SourceNodeRecord { NodeId = "n1", SourceId = "src1", DisplayName = "东京 1", RuntimeProxyName = "PP_S_src1_N1", Alive = true }]
        });
        state.Sources.Add(new SourceRecord
        {
            Id = "src2", Name = "订阅二", Enabled = true,
            Nodes = [new SourceNodeRecord { NodeId = "n2", SourceId = "src2", DisplayName = "新加坡 1", RuntimeProxyName = "PP_S_src2_N2", Alive = true }]
        });
        state.Routes.Add(new RouteProfile { Id = "rt1", Name = "线路1", Enabled = true, AllowedSourceIds = ["src1"], CurrentNodeId = "n1" });
        state.Routes.Add(new RouteProfile { Id = "rt2", Name = "线路2", Enabled = true, AllowedSourceIds = ["src2"], CurrentNodeId = "n2" });

        var appA = new AppBindingRecord
        {
            Id = "appA", DisplayName = "软件A", PrimaryExePath = @"C:\MockApps\A\a.exe", PrimaryExeName = "a.exe",
            RouteId = "rt1", Enabled = true,
            Members =
            [
                new AppMemberRecord { FullPath = @"C:\MockApps\A\a.exe", ExeName = "a.exe", Confidence = MemberConfidence.ConfirmedPrimary },
                new AppMemberRecord { FullPath = sharedHelper, ExeName = "helper.exe", Confidence = MemberConfidence.ConfirmedCompanion }
            ]
        };
        var appB = new AppBindingRecord
        {
            Id = "appB", DisplayName = "软件B", PrimaryExePath = @"C:\MockApps\B\b.exe", PrimaryExeName = "b.exe",
            RouteId = "rt2", Enabled = true,
            Members =
            [
                new AppMemberRecord { FullPath = @"C:\MockApps\B\b.exe", ExeName = "b.exe", Confidence = MemberConfidence.ConfirmedPrimary },
                new AppMemberRecord { FullPath = sharedHelper, ExeName = "helper.exe", Confidence = MemberConfidence.ConfirmedCompanion }
            ]
        };

        string YamlFor(string sid) => sid == "src1"
            ? "proxies:\n  - { name: '东京 1', type: http, server: 127.0.0.1, port: 41001 }\n"
            : "proxies:\n  - { name: '新加坡 1', type: http, server: 127.0.0.1, port: 41002 }\n";

        // 正序 [A, B] -> 必须前置阻断
        state.AppBindings = [appA, appB];
        var comp1 = MultiSourceCompiler.Compile(state, YamlFor, "sec", 42001, 42002, 42003, false);
        Assert.False(comp1.Ok);
        Assert.Single(comp1.PathConflicts);
        Assert.Equal(sharedHelper, comp1.PathConflicts[0].Path, ignoreCase: true);

        // 倒序 [B, A] -> 同样前置阻断，彻底杜绝列表顺序决定谁生效！
        state.AppBindings = [appB, appA];
        var comp2 = MultiSourceCompiler.Compile(state, YamlFor, "sec", 42001, 42002, 42003, false);
        Assert.False(comp2.Ok);
        Assert.Single(comp2.PathConflicts);
        Assert.Equal(sharedHelper, comp2.PathConflicts[0].Path, ignoreCase: true);

        // 旧配置重复项：同策略自动合并，异策略显式报冲突
        var dupState = new V7PersistedState();
        dupState.AppBindings =
        [
            new AppBindingRecord { Id = "d1", DisplayName = "SameApp", PrimaryExePath = @"C:\A\same.exe", PackageFamilyName = "Same.Pkg", PackageEntryId = "App", RouteId = "rt1", UseCount = 5, Enabled = true, Members = [new AppMemberRecord { FullPath = @"C:\A\same.exe", ExeName = "same.exe" }] },
            new AppBindingRecord { Id = "d2", DisplayName = "SameApp Helper", PrimaryExePath = @"C:\A\helper.exe", PackageFamilyName = "Same.Pkg", PackageEntryId = "App", RouteId = "rt1", UseCount = 9, Enabled = true, Members = [new AppMemberRecord { FullPath = @"C:\A\helper.exe", ExeName = "helper.exe" }] },
            new AppBindingRecord { Id = "c1", DisplayName = "ConflictApp", PrimaryExePath = @"C:\B\main.exe", PackageFamilyName = "Conf.Pkg", PackageEntryId = "App", RouteId = "rt1", Enabled = true },
            new AppBindingRecord { Id = "c2", DisplayName = "ConflictApp Daemon", PrimaryExePath = @"C:\B\daemon.exe", PackageFamilyName = "Conf.Pkg", PackageEntryId = "App", RouteId = "rt2", Enabled = true }
        ];
        var (mergedCount, conflicts) = SoftwareIdentityService.AnalyzeAndDeduplicateBindings(dupState);
        Assert.Equal(1, mergedCount);
        var keptSame = Assert.Single(dupState.AppBindings, x => x.PackageFamilyName == "Same.Pkg");
        Assert.Equal(14, keptSame.UseCount);
        Assert.Single(conflicts);
        Assert.Contains("conf.pkg", conflicts[0].StableIdentityKey, StringComparison.OrdinalIgnoreCase);
    }

    // ==================== 3. 自由多订阅并行 + 同源不同国家 + 批量保护拦截 + 默认目标严格 MATCH,REJECT ====================

    [Fact]
    public async Task T82_03_FreeMultiSource_4Sources_SameSourceDifferentRegions_BulkConflictGuard_AndStrictRejectFallback()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var ct = cts.Token;

        using var origin = StartHttpEchoOrProxyServer(_ => "ORIGIN", ct);
        using var s1Jp = StartHttpEchoOrProxyServer(_ => "S1_JP", ct);
        using var s1Sg = StartHttpEchoOrProxyServer(_ => "S1_SG", ct);
        using var s2Us = StartHttpEchoOrProxyServer(_ => "S2_US", ct);

        string yaml1 = $$"""
            proxies:
              - { name: "🇯🇵 东京 01", type: http, server: 127.0.0.1, port: {{PortOf(s1Jp)}} }
              - { name: "🇸🇬 新加坡 01", type: http, server: 127.0.0.1, port: {{PortOf(s1Sg)}} }
            """;
        string yaml2 = $$"""
            proxies:
              - { name: "🇯🇵 东京 01", type: http, server: 127.0.0.1, port: {{PortOf(s2Us)}} }
              - { name: "🇺🇸 洛杉矶 01", type: http, server: 127.0.0.1, port: {{PortOf(s2Us)}} }
            """;

        using var coord = CreateIsolatedCoordinator("free_multi");
        // 不传任何用途预设，8.0 必须零强建固定分类线路、零按首节点强猜国家！
        Assert.True((await coord.AddSourceFromTextAsync("订阅一", yaml1, ct: ct)).Ok);
        Assert.True((await coord.AddSourceFromTextAsync("订阅二", yaml2, ct: ct)).Ok);
        Assert.True((await coord.AddSourceFromTextAsync("订阅三", yaml1, ct: ct)).Ok);
        Assert.True((await coord.AddSourceFromTextAsync("订阅四", yaml2, ct: ct)).Ok);
        Assert.Equal(4, coord.GetSources().Count);
        Assert.Empty(coord.GetRoutes());

        var src1 = coord.GetSources()[0];
        var src2 = coord.GetSources()[1];

        // 同一订阅一：App1 选日本+自动换线，App2 选新加坡+锁定固定节点+全局保护；App3 用订阅二；App4 直连
        var sgNodeId = src1.Nodes.Single(n => n.DisplayName.Contains("新加坡")).NodeId;
        Assert.True((await coord.AssignAppToSourceAsync(@"C:\Mock\App1.exe", "App1", src1.Id, regionMode: RegionConstraintMode.SpecificRegions, allowedRegions: ["JP"], switchMode: AutoSwitchMode.FaultOnly, ct: ct)).Ok);
        Assert.True((await coord.AssignAppToSourceAsync(@"C:\Mock\App2.exe", "App2", src1.Id, regionMode: RegionConstraintMode.SpecificRegions, allowedRegions: ["SG"], switchMode: AutoSwitchMode.Locked, pinnedNodeId: sgNodeId, protectFromGlobal: true, ct: ct)).Ok);
        Assert.True((await coord.AssignAppToSourceAsync(@"C:\Mock\App3.exe", "App3", src2.Id, ct: ct)).Ok);
        Assert.True((await coord.AssignAppToSourceAsync(@"C:\Mock\App4.exe", "App4", null, ct: ct)).Ok);

        var apps = await coord.GetAppBindingsAsync(false, ct);
        Assert.Equal(4, apps.Count);
        var a1 = apps.Single(a => a.DisplayName == "App1");
        var a2 = apps.Single(a => a.DisplayName == "App2");
        var a3 = apps.Single(a => a.DisplayName == "App3");

        // 批量分配包含锁定/保护软件 App2 时必须整批拦截，绝不静默覆盖！
        var bulkBlocked = await coord.BulkAssignAppsToSourceAsync([a1.Id, a2.Id], src2.Id, ct);
        Assert.False(bulkBlocked.Ok);
        Assert.Contains("App2", bulkBlocked.Message);
        Assert.Equal(src1.Id, coord.GetRoutes().Single(r => r.Id == a1.RouteId).AllowedSourceIds.Single());

        // 不含受保护/锁定软件的批量分配成功，且保留原国家限制 JP！
        var bulkOk = await coord.BulkAssignAppsToSourceAsync([a1.Id, a3.Id], src2.Id, ct);
        Assert.True(bulkOk.Ok, bulkOk.Message);
        var r1After = coord.GetRoutes().Single(r => r.Id == a1.RouteId);
        Assert.Equal(src2.Id, r1After.AllowedSourceIds.Single());
        Assert.Equal(RegionConstraintMode.SpecificRegions, r1After.RegionMode);
        Assert.Contains("JP", r1After.AllowedRegions);

        // 根治默认代理目标丢失漏洞：ProxyAllRemaining 指向已删除订阅时必须编译为 MATCH,REJECT 绝不退回 MATCH,DIRECT！
        var st = coord.StateStore.Load();
        st.Preferences.ScopeMode = ScopeMode.ProxyAllRemaining;
        st.Preferences.GlobalProxySourceId = "src_deleted_missing";
        var compMissing = MultiSourceCompiler.Compile(st, id => coord.BaseStore.LoadProfileYaml(id), "sec", 42101, 42102, 42103, false);
        Assert.True(compMissing.Ok);
        Assert.True(compMissing.HasUnmetConstraints);
        Assert.Contains("- MATCH,REJECT", compMissing.Yaml);
        Assert.DoesNotContain("- MATCH,DIRECT", compMissing.Yaml);

        // 真内核实流验证：将当前测试进程绑定到订阅一日本节点，发流实测命中 S1_JP
        var selfExe = Environment.ProcessPath!;
        Assert.True((await coord.AssignAppToSourceAsync(selfExe, "SelfClient", src1.Id, regionMode: RegionConstraintMode.SpecificRegions, allowedRegions: ["JP"], switchMode: AutoSwitchMode.FaultOnly, protectFromGlobal: true, ct: ct)).Ok);
        Assert.True((await coord.SetScopeModeAndTargetAsync(ScopeMode.SelectedAppsOnly, "", "", "", ct)).Ok);
        Assert.True((await coord.ConnectAsync(TakeoverMode.LocalInboundOnly, ct)).Ok);
        Assert.Equal("S1_JP", await HitViaProxyAsync(coord.Kernel.ActiveMixedPort, PortOf(origin), ct));

        // 切到全局直连模式，开启了 ProtectFromGlobal 的 SelfClient 仍必须走 S1_JP 不受影响！
        Assert.True((await coord.SetScopeModeAndTargetAsync(ScopeMode.DirectAllRemaining, "", "", "", ct)).Ok);
        Assert.Equal("S1_JP", await HitViaProxyAsync(coord.Kernel.ActiveMixedPort, PortOf(origin), ct));

        await coord.DisconnectAsync(ct);
    }

    // ==================== 4. 生产常驻后台 LiveAutoSwitchMonitor 零人工喂数据真自动换线验收 ====================

    [Fact]
    public async Task T82_04_LiveAutoSwitchMonitor_RealAutonomousHardFaultSwitch_LongStreamIsolation_AndUndo()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        var ct = cts.Token;

        // 独立回环基础设施：204 延迟靶标、直连 ORIGIN、长连接回显、旁观通道 OBS_UP、故障通道主节点 NODE1_UP、同区备选 NODE2_UP、跨区 SG_UP
        using var target204 = Start204DelayServer(ct);
        using var longEcho = StartPersistentLineEchoServer(ct);
        int longPort = PortOf(longEcho);
        using var origin = StartHttpEchoOrProxyServer(_ => "ORIGIN", ct);
        using var obsUp = StartHttpEchoOrProxyServer(_ => "OBS_UP", ct, relayTargetPort: longPort);
        var node1Up = StartHttpEchoOrProxyServer(_ => "NODE1_UP", ct, relayTargetPort: longPort);
        using var node2Up = StartHttpEchoOrProxyServer(_ => "NODE2_UP", ct, relayTargetPort: longPort);
        using var sgUp = StartHttpEchoOrProxyServer(_ => "SG_UP", ct, relayTargetPort: longPort);

        string yamlAuto = $$"""
            proxies:
              - { name: "🇯🇵 东京主线 01", type: http, server: 127.0.0.1, port: {{PortOf(node1Up)}} }
              - { name: "🇯🇵 大阪备选 02", type: http, server: 127.0.0.1, port: {{PortOf(node2Up)}} }
              - { name: "🇸🇬 新加坡跨区 03", type: http, server: 127.0.0.1, port: {{PortOf(sgUp)}} }
            """;
        string yamlObs = $$"""
            proxies:
              - { name: "🇺🇸 旁观稳定线", type: http, server: 127.0.0.1, port: {{PortOf(obsUp)}} }
            """;

        using var coord = CreateIsolatedCoordinator("live_autoswitch");
        // 配置真实后台监测周期为 1 秒，并指向本地可控 204 探测靶标
        var pSt = coord.StateStore.Load();
        pSt.Preferences.AutoMonitorEnabled = true;
        pSt.Preferences.AutoMonitorIntervalSeconds = 1;
        pSt.Preferences.DelayTestUrl = $"http://127.0.0.1:{PortOf(target204)}/generate_204";
        pSt.Preferences.DelayTestTimeoutMs = 1200;
        coord.StateStore.Save(pSt);

        Assert.True((await coord.AddSourceFromTextAsync("主订阅", yamlAuto, ct: ct)).Ok);
        Assert.True((await coord.AddSourceFromTextAsync("旁观订阅", yamlObs, ct: ct)).Ok);

        var srcAuto = coord.GetSources().Single(s => s.Name == "主订阅");
        var srcObs = coord.GetSources().Single(s => s.Name == "旁观订阅");
        var node1 = srcAuto.Nodes[0];
        var node2 = srcAuto.Nodes[1];

        // 写明两日本节点均已实测归属 JP（确保节点地区可信）
        var stLearn = coord.StateStore.Load();
        stLearn.LearnedNodeRegions[node1.NodeId] = "JP";
        stLearn.LearnedNodeRegions[node2.NodeId] = "JP";
        coord.StateStore.Save(stLearn);

        // 将当前测试进程绑定到主订阅（仅限日本 + 故障自动换线），未指定流量走旁观订阅用于维持独立长连接对照组
        var selfExe = Environment.ProcessPath!;
        Assert.True((await coord.AssignAppToSourceAsync(selfExe, "AutoApp", srcAuto.Id, regionMode: RegionConstraintMode.SpecificRegions, allowedRegions: ["JP"], switchMode: AutoSwitchMode.FaultOnly, ct: ct)).Ok);
        Assert.True((await coord.AssignAppToSourceAsync(@"C:\Mock\Bystander.exe", "Bystander", srcObs.Id, switchMode: AutoSwitchMode.Locked, ct: ct)).Ok);

        // 连接并启动生产后台 LiveAutoSwitchMonitor
        var connRes = await coord.ConnectAsync(TakeoverMode.LocalInboundOnly, ct);
        Assert.True(connRes.Ok, connRes.Message + " | " + connRes.Detail);
        int mixedPort = coord.Kernel.ActiveMixedPort;

        // 建立通过旁观订阅探针端口的独立长连接（验证软件 A 自动换线期间另一路长流 0 中断！）
        var obsRoute = coord.GetRoutes().Single(r => r.AllowedSourceIds.Contains(srcObs.Id));
        var autoRoute = coord.GetRoutes().Single(r => r.AllowedSourceIds.Contains(srcAuto.Id));
        Assert.Equal(node1.NodeId, autoRoute.CurrentNodeId);
        Assert.True(obsRoute.AssignedProbePort > 0);

        using var longClient = new TcpClient();
        await longClient.ConnectAsync(IPAddress.Loopback, obsRoute.AssignedProbePort, ct);
        var longStream = longClient.GetStream();
        var connectReq = Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{longPort} HTTP/1.1\r\nHost: 127.0.0.1:{longPort}\r\n\r\n");
        await longStream.WriteAsync(connectReq, ct);
        var hdrBuf = new byte[512];
        int hn = await longStream.ReadAsync(hdrBuf, ct);
        Assert.Contains("200", Encoding.ASCII.GetString(hdrBuf, 0, hn));
        Assert.Equal("ECHO:BEFORE_FAULT", await SendLineAndReadAsync(longStream, "BEFORE_FAULT", ct));

        // 故障前实流必须命中 NODE1_UP
        Assert.Equal("NODE1_UP", await HitViaProxyAsync(mixedPort, PortOf(origin), ct));

        // 物理关停 NODE1_UP 上游监听器，制造真实硬故障！（完全不调用 EvaluateAndApplyAutoSwitchAsync！）
        node1Up.Stop();
        node1Up.Dispose();

        // 等待生产常驻后台 LiveAutoSwitchMonitor 自己连续两轮探测失败并自主完成 REST PUT 换线 + 回读校验
        RouteProfile? switchedRoute = null;
        V7StatusSnapshot? snap = null;
        for (int i = 0; i < 45; i++)
        {
            await Task.Delay(350, ct);
            snap = await coord.GetStatusSnapshotAsync(ct);
            switchedRoute = coord.GetRoutes().Single(r => r.Id == autoRoute.Id);
            if (string.Equals(switchedRoute.CurrentNodeId, node2.NodeId, StringComparison.OrdinalIgnoreCase))
                break;
        }

        Assert.NotNull(snap);
        Assert.True(snap!.AutoMonitorRunning, "生产后台自动换线监测器必须处于运行态");
        Assert.True(snap.AutoMonitorCycles >= 2, $"监测器应至少完成 2 轮自主采样，实际={snap.AutoMonitorCycles}");
        Assert.NotNull(switchedRoute);
        Assert.Equal(node2.NodeId, switchedRoute!.CurrentNodeId); // 必须自主切到同区大阪备选，绝不跨去新加坡！
        Assert.NotNull(switchedRoute.LastSwitch);
        Assert.True(switchedRoute.LastSwitch!.CanUndo);

        // 换线后无需重启内核，后续真实业务流必须自动落到 NODE2_UP！
        Assert.Equal("NODE2_UP", await HitViaProxyAsync(mixedPort, PortOf(origin), ct));

        // 旁观长连接在换线后必须零中断继续正常对话！
        Assert.Equal("ECHO:AFTER_AUTOSWITCH", await SendLineAndReadAsync(longStream, "AFTER_AUTOSWITCH", ct));

        // T67-A14 通道实时对照时间序列真实产生采样点
        var series = coord.GetChannelTimeSeries(30);
        Assert.NotEmpty(series);

        // 一键撤销自动换线，路线应准确回到原节点 Node1
        var undoRes = await coord.UndoLastRouteSwitchAsync(autoRoute.Id, ct);
        Assert.True(undoRes.Ok, undoRes.Message);
        Assert.Equal(node1.NodeId, coord.GetRoutes().Single(r => r.Id == autoRoute.Id).CurrentNodeId);

        await coord.DisconnectAsync(ct);
    }

    // ==================== 5. 全机断网防误换 + 跨订阅固定节点强制重选 ====================

    [Fact]
    public async Task T82_05_OfflineNoMisSwitch_AndCrossSourceLockedNodeRequiresExplicitReselect()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = cts.Token;

        // 故意指向关闭的 204 靶标且上游均关闭，模拟整机断网 -> 后台监测器必须识别为本机离线绝不瞎换线！
        int deadPort = GetSafePort();
        string yaml = $$"""
            proxies:
              - { name: "🇯🇵 东京 01", type: http, server: 127.0.0.1, port: {{GetSafePort()}} }
              - { name: "🇯🇵 大阪 02", type: http, server: 127.0.0.1, port: {{GetSafePort()}} }
            """;
        string yaml2 = $$"""
            proxies:
              - { name: "🇯🇵 东京 01", type: http, server: 127.0.0.1, port: {{GetSafePort()}} }
            """;

        using var coord = CreateIsolatedCoordinator("offline_guard");
        var pSt = coord.StateStore.Load();
        pSt.Preferences.AutoMonitorEnabled = true;
        pSt.Preferences.AutoMonitorIntervalSeconds = 1;
        pSt.Preferences.DelayTestUrl = $"http://127.0.0.1:{deadPort}/generate_204";
        pSt.Preferences.DelayTestTimeoutMs = 800;
        coord.StateStore.Save(pSt);

        Assert.True((await coord.AddSourceFromTextAsync("源1", yaml, ct: ct)).Ok);
        Assert.True((await coord.AddSourceFromTextAsync("源2", yaml2, ct: ct)).Ok);
        var s1 = coord.GetSources()[0];
        var s2 = coord.GetSources()[1];

        Assert.True((await coord.AssignAppToSourceAsync(@"C:\Mock\NetApp.exe", "NetApp", s1.Id, regionMode: RegionConstraintMode.SpecificRegions, allowedRegions: ["JP"], switchMode: AutoSwitchMode.FaultOnly, ct: ct)).Ok);
        var routeId = coord.GetRoutes()[0].Id;
        var origNodeId = coord.GetRoutes()[0].CurrentNodeId;

        Assert.True((await coord.ConnectAsync(TakeoverMode.LocalInboundOnly, ct)).Ok);
        // 等待后台跑完至少 3 轮全离线探测，确认绝不触发换线！
        for (int i = 0; i < 20; i++)
        {
            await Task.Delay(300, ct);
            var snap = await coord.GetStatusSnapshotAsync(ct);
            if (snap.AutoMonitorCycles >= 3) break;
        }
        var routeAfterOffline = coord.GetRoutes().Single(r => r.Id == routeId);
        Assert.Equal(origNodeId, routeAfterOffline.CurrentNodeId);
        Assert.Null(routeAfterOffline.LastSwitch);
        await coord.DisconnectAsync(ct);

        // 跨订阅更换且原策略为锁定固定节点：未显式传入新订阅节点时必须拒绝并要求重选！
        var app = (await coord.GetAppBindingsAsync(false, ct)).Single();
        Assert.True((await coord.UpdateAppFreePolicyAsync(app.Id, s1.Id, false, RegionConstraintMode.Any, null, AutoSwitchMode.Locked, s1.Nodes[0].NodeId, ct: ct)).Ok);
        var badCross = await coord.UpdateAppFreePolicyAsync(app.Id, s2.Id, false, RegionConstraintMode.Any, null, AutoSwitchMode.Locked, null, ct: ct);
        Assert.False(badCross.Ok);
        Assert.Contains("重新选择", badCross.Message);
        Assert.Equal(s1.Id, coord.GetRoutes().Single(r => r.Id == app.RouteId).AllowedSourceIds.Single());
    }

    // ==================== 6. 便携目录彻底解耦 & 服务受控目录与卸载入口常驻 ====================

    [Fact]
    public async Task T82_06_PortableDirectoryDecoupling_ManagedServiceDir_AndCleanFolderRemovalAfterExit()
    {
        // 1. 验证授权服务永远指向独立受控系统目录，绝不指向便携运行目录
        var svcClient = new ServiceBridgeClient(dryRunNoHostMutation: false);
        var detail = svcClient.QueryServiceRuntimeDetail();
        Assert.Contains("ProxyPicker", detail.ExpectedManagedDir, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Service", detail.ExpectedManagedDir, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(_tempDir, detail.ExpectedManagedDir, StringComparison.OrdinalIgnoreCase);
        // 若服务未安装则 CanUninstall=false 属于正常无残留；若服务已安装（无论运行或停止）则 CanUninstall 必须为 true
        if (detail.Installed) Assert.True(detail.CanUninstall);

        // 2. 在独立临时便携目录完整启动并关闭内核后，立即对整个便携目录改名并彻底删除（0 句柄占用）
        var portableDir = Path.Combine(_tempDir, "PortableRunFolder");
        var dataDir = Path.Combine(portableDir, "data");
        Directory.CreateDirectory(dataDir);
        const string yaml = "proxies:\n  - { name: P1, type: http, server: 127.0.0.1, port: 41999 }\n";

        using (var coord = new V7Coordinator(dataDir, _runtimeDir, dryRunNoHostMutation: true))
        {
            var st = coord.StateStore.Load();
            st.Preferences.MixedPort = GetSafePort();
            st.Preferences.ControllerPort = GetSafePort();
            st.Preferences.ProbePort = GetSafePort();
            coord.StateStore.Save(st);

            Assert.True((await coord.AddSourceFromTextAsync("P", yaml)).Ok);
            var sId = coord.GetSources()[0].Id;
            Assert.True((await coord.AssignAppToSourceAsync(@"C:\Mock\Demo.exe", "Demo", sId)).Ok);
            Assert.True((await coord.ConnectAsync(TakeoverMode.LocalInboundOnly)).Ok);
            Assert.True(coord.Kernel.IsRunning);
            await coord.DisconnectAsync();
            Assert.False(coord.Kernel.IsRunning);
        }

        // 退出释放后立刻重命名 + 删除整个便携目录，验证无任何文件锁或服务残留占用
        var renamedDir = Path.Combine(_tempDir, "PortableRunFolder_Renamed");
        Directory.Move(portableDir, renamedDir);
        Assert.True(Directory.Exists(renamedDir));
        Directory.Delete(renamedDir, recursive: true);
        Assert.False(Directory.Exists(renamedDir));
    }

    // ==================== 7. 白名单原生图标联动快捷方式 (T67-L05) + 随开随关防循环 (T67-L02) ====================

    [Fact]
    public async Task T82_07_WhitelistLaunchShortcut_AndFollowAppWatchAntiLoop()
    {
        using var coord = CreateIsolatedCoordinator("linkage");
        const string yaml = "proxies:\n  - { name: L1, type: http, server: 127.0.0.1, port: 41998 }\n";
        Assert.True((await coord.AddSourceFromTextAsync("L", yaml)).Ok);
        var sId = coord.GetSources()[0].Id;

        var fakeApp = Path.Combine(_tempDir, "MyTool.exe");
        var fakeHost = Path.Combine(_tempDir, "ProxyPicker.exe");
        File.WriteAllBytes(fakeApp, [0x4D, 0x5A]);
        File.WriteAllBytes(fakeHost, [0x4D, 0x5A]);

        Assert.True((await coord.AssignAppToSourceAsync(fakeApp, "MyTool", sId)).Ok);
        var app = (await coord.GetAppBindingsAsync(false)).Single();

        // 创建原生图标联动快捷方式，验证 .lnk 生成成功
        var lnkPath = Path.Combine(_tempDir, "MyTool-ProxyPicker.lnk");
        var scRes = coord.CreateAppLaunchShortcut(app.Id, lnkPath, fakeHost);
        Assert.True(scRes.Ok, scRes.Message + " | " + scRes.Detail);
        Assert.True(File.Exists(lnkPath));

        // 严格白名单验证：传入未知 appId 或任意路径注入必须直接拒绝
        var injectRes = await coord.LaunchAppAfterReadyAsync(@"C:\Windows\System32\calc.exe");
        Assert.False(injectRes.Ok);
        Assert.Contains("白名单中未找到", injectRes.Message);

        // 随开随关守望防循环：手动断开后的冷却期内，即使被守望软件正在运行也不自动重连
        Assert.True((await coord.UpdateAppFreePolicyAsync(app.Id, sId, false, RegionConstraintMode.Any, null, AutoSwitchMode.FaultOnly, null, followAppAutoConnect: true, followAppAutoDisconnect: true)).Ok);
        await coord.DisconnectAsync(); // 进入 2 分钟手动断开冷却期
        await coord.RunFollowWatchAndUpgradeCheckTickAsync(CancellationToken.None);
        Assert.False(coord.Kernel.IsRunning);
    }

    // ==================== 8. 真实故障根因回归 (8.0.1)：MSIX 历史路径升级 + 私有运行时 + sniffer + 公告假节点跳过 ====================

    [Fact]
    public async Task T82_08_RealWorldFixes_MsixLegacyUpgrade_SnifferConfig_BannerNodeSkip_AndServiceHotReload()
    {
        // 1) MSIX 历史 WindowsApps 路径零硬编码反推包家族名（含带下划线包名兼容）
        Assert.True(WindowsPackageCatalog.TryExtractPackageFamilyFromWindowsAppsPath(
            @"C:\Program Files\WindowsApps\OpenAI.Codex_26.1215.8310.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe",
            out var fam1, out var root1));
        Assert.Equal("OpenAI.Codex_2p2nqsd0c76g0", fam1);
        Assert.Equal(@"C:\Program Files\WindowsApps\OpenAI.Codex_26.1215.8310.0_x64__2p2nqsd0c76g0", root1);

        Assert.True(WindowsPackageCatalog.TryExtractPackageFamilyFromWindowsAppsPath(
            @"C:\Program Files\WindowsApps\Vendor_MyApp_2.3.4.5_x64_neutral_abcd1234efgh5\bin\app.exe",
            out var fam2, out _));
        Assert.Equal("Vendor_MyApp_abcd1234efgh5", fam2);

        // 2) 模拟旧记录升级至新版本目录：自动回填、纳入深层 codex.exe 与包内私有 cua_node\bin\node.exe，并清理失效旧路径
        var newPkgRoot = Path.Combine(_tempDir, "MockStorePkg_2.0");
        var appDir = Path.Combine(newPkgRoot, "app");
        var resDir = Path.Combine(appDir, "resources");
        var privateNodeDir = Path.Combine(resDir, "cua_node", "bin");
        Directory.CreateDirectory(privateNodeDir);
        var newPrimaryExe = Path.Combine(appDir, "DemoMain.exe");
        var newHelperExe = Path.Combine(resDir, "demo_helper.exe");
        var newPrivateNode = Path.Combine(privateNodeDir, "node.exe");
        File.WriteAllBytes(newPrimaryExe, [0x4D, 0x5A]);
        File.WriteAllBytes(newHelperExe, [0x4D, 0x5A]);
        File.WriteAllBytes(newPrivateNode, [0x4D, 0x5A]);

        var legacyBinding = new AppBindingRecord
        {
            Id = "app_legacy",
            DisplayName = "DemoApp",
            PrimaryExePath = @"C:\Program Files\WindowsApps\Demo.App_1.0.0.0_x64__1234abcd56789\app\DemoMain.exe",
            PrimaryExeName = "DemoMain.exe",
            PackageFamilyName = "Demo.App_1234abcd56789",
            PackageEntryId = "App",
            Members = new List<AppMemberRecord>
            {
                new()
                {
                    FullPath = @"C:\Program Files\WindowsApps\Demo.App_1.0.0.0_x64__1234abcd56789\app\DemoMain.exe",
                    ExeName = "DemoMain.exe",
                    Confidence = MemberConfidence.ConfirmedPrimary,
                    FileExists = false
                }
            }
        };
        var latestPkg = new WindowsPackageCatalog.PackageEntryInfo
        {
            PackageFamilyName = "Demo.App_1234abcd56789",
            PackageFullName = "Demo.App_2.0.0.0_x64__1234abcd56789",
            EntryId = "App",
            DisplayName = "DemoApp",
            InstallRoot = newPkgRoot,
            PrimaryExePath = newPrimaryExe,
            DeclaredMembers = new List<WindowsPackageCatalog.DeclaredPackageMember>
            {
                new() { FullPath = newHelperExe, ExeName = "demo_helper.exe", SourceKind = "ManifestFirewallRule", IsSharedRuntime = false },
                new() { FullPath = newPrivateNode, ExeName = "node.exe", SourceKind = "ManifestExtension", IsSharedRuntime = false }
            }
        };

        var idSvc = new SoftwareIdentityService();
        Assert.True(idSvc.RefreshBindingForUpgradeIfNeeded(legacyBinding, new HashSet<string>(StringComparer.OrdinalIgnoreCase), latestPkg));
        Assert.Equal(newPrimaryExe, legacyBinding.PrimaryExePath);
        Assert.Contains(legacyBinding.Members, m => string.Equals(m.FullPath, newHelperExe, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(legacyBinding.Members, m => string.Equals(m.FullPath, newPrivateNode, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(legacyBinding.Members, m => m.FullPath.Contains("1.0.0.0", StringComparison.OrdinalIgnoreCase));

        // 3) 公告/流量假节点识别与跳过（EnsureDedicatedRouteForApp + AutoSwitchEngine + MultiSourceCompiler）
        Assert.True(RegionClassifier.IsInformationalBannerNode("剩余流量：135.85 GB"));
        Assert.True(RegionClassifier.IsInformationalBannerNode("距离下次重置剩余：6 天"));
        Assert.True(RegionClassifier.IsInformationalBannerNode("套餐到期：2027-01-01"));
        Assert.True(RegionClassifier.IsInformationalBannerNode("节点超时请多更新订阅"));
        Assert.True(RegionClassifier.IsInformationalBannerNode("官网：www.example.com"));
        Assert.False(RegionClassifier.IsInformationalBannerNode("日本 01 | AnyTLS"));
        Assert.False(RegionClassifier.IsInformationalBannerNode("新加坡 02"));

        using var coord = CreateIsolatedCoordinator("realworld_801");
        const string bannerYaml = """
            proxies:
              - { name: "剩余流量：135.85 GB", type: http, server: 127.0.0.1, port: 41990 }
              - { name: "官网：www.example.com", type: http, server: 127.0.0.1, port: 41991 }
              - { name: "日本 01 | Real", type: http, server: 127.0.0.1, port: 41992 }
              - { name: "新加坡 01 | Real", type: http, server: 127.0.0.1, port: 41993 }
            """;
        Assert.True((await coord.AddSourceFromTextAsync("机场样本", bannerYaml)).Ok);
        var src = coord.GetSources().Single();
        Assert.True((await coord.AssignAppToSourceAsync(newPrimaryExe, "DemoApp", src.Id)).Ok);
        var rt = coord.GetRoutes().Single();
        var pickedNode = src.Nodes.Single(n => n.NodeId == rt.CurrentNodeId);
        Assert.Equal("日本 01 | Real", pickedNode.DisplayName);

        // AutoSwitchEngine 在硬故障换线时也不得选中流量/公告假节点
        var bannerNode = src.Nodes.First(n => n.DisplayName.StartsWith("剩余流量"));
        var swDecision = AutoSwitchEngine.Evaluate(rt, src.Nodes, new RouteObservation { ConsecutiveFailureRounds = 2 });
        Assert.Equal(SwitchDecisionKind.SwitchNode, swDecision.Kind);
        Assert.NotEqual(bannerNode.NodeId, swDecision.TargetNodeId);
        Assert.Equal("新加坡 01 | Real", src.Nodes.Single(n => n.NodeId == swDecision.TargetNodeId).DisplayName);

        // 4) 编译输出必须含 sniffer (enable: true, override-destination: true) 与 TUN proxy-server-nameserver 并通过真实 mihomo.exe -t
        var compiled = MultiSourceCompiler.Compile(
            coord.StateStore.Load(),
            id => coord.GetSourceRawYaml(id),
            "test-secret",
            GetSafePort(),
            GetSafePort(),
            GetSafePort(),
            tunActive: true);
        Assert.True(compiled.Ok, compiled.Error);
        Assert.Contains("sniffer:", compiled.Yaml);
        Assert.Contains("enable: true", compiled.Yaml);
        Assert.Contains("override-destination: true", compiled.Yaml);
        Assert.Contains("proxy-server-nameserver:", compiled.Yaml);
        Assert.Contains("localhost.ptlogin2.qq.com", compiled.Yaml);

        var validateRes = await coord.Kernel.ValidateConfigAsync(compiled.Yaml);
        Assert.True(validateRes.Ok, validateRes.Message + " | " + validateRes.Detail);
    }

    // ==================== 9. 系统性防返工回归 (8.1.0)：进程树自学习 + 外部死代理检测 + 启动极速验活 + 一键诊断 ====================

    [Fact]
    public async Task T82_09_SystemicSafeguards_ProcessTreeDiscovery_FastBootHeal_ExternalProxyGuard_AndAppDiagnosis()
    {
        // 1) 验证真实纯 Win32 进程树采集能读取当前进程
        var liveTree = SoftwareIdentityService.CaptureProcessTreeSnapshotSafe();
        Assert.NotEmpty(liveTree);
        Assert.True(liveTree.ContainsKey(Environment.ProcessId));

        // 2) 合成父子进程树 + 活跃 DIRECT 连接：同专属目录自动纳入、跨目录子进程进 PendingMembers、explorer/cmd 拉起的无关进程绝不误并
        var appRoot = Path.Combine(_tempDir, "SuiteApp");
        Directory.CreateDirectory(appRoot);
        var mainExe = Path.Combine(appRoot, "SuiteMain.exe");
        var sameDirSub = Path.Combine(appRoot, "auto_sub.exe");
        var crossDirHelper = Path.Combine(_tempDir, "SharedVendor", "cross_helper.exe");
        var unrelatedExe = Path.Combine(_tempDir, "OtherTool", "other.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(crossDirHelper)!);
        Directory.CreateDirectory(Path.GetDirectoryName(unrelatedExe)!);
        File.WriteAllBytes(mainExe, [0x4D, 0x5A]);
        File.WriteAllBytes(sameDirSub, [0x4D, 0x5A]);
        File.WriteAllBytes(crossDirHelper, [0x4D, 0x5A]);
        File.WriteAllBytes(unrelatedExe, [0x4D, 0x5A]);

        var state = new V7PersistedState
        {
            AppBindings = new List<AppBindingRecord>
            {
                new()
                {
                    Id = "app_suite",
                    DisplayName = "SuiteApp",
                    PrimaryExePath = mainExe,
                    PrimaryExeName = "SuiteMain.exe",
                    InstallRoot = appRoot,
                    RouteId = "rt_suite",
                    Enabled = true,
                    Members = new List<AppMemberRecord>
                    {
                        new() { FullPath = mainExe, ExeName = "SuiteMain.exe", Confidence = MemberConfidence.ConfirmedPrimary }
                    }
                }
            }
        };

        var synthTree = new Dictionary<int, SoftwareIdentityService.ProcessTreeNode>
        {
            [100] = new(100, 1, "explorer.exe", @"C:\Windows\explorer.exe"),
            [200] = new(200, 100, "SuiteMain.exe", mainExe),
            [201] = new(201, 200, "cross_helper.exe", crossDirHelper),
            [300] = new(300, 100, "other.exe", unrelatedExe)
        };
        var synthConns = new List<LiveConnectionItem>
        {
            new() { Id = "c1", ProcessPath = sameDirSub, Host = "api.suite.test", Chains = new() { "DIRECT" } },
            new() { Id = "c2", ProcessPath = crossDirHelper, Host = "auth.suite.test", Chains = new() { "DIRECT" } },
            new() { Id = "c3", ProcessPath = unrelatedExe, Host = "other.test", Chains = new() { "DIRECT" } }
        };

        var disc = SoftwareIdentityService.DiscoverRuntimeLinkedMembers(state, synthConns, synthTree);
        Assert.Equal(1, disc.AutoAddedCount);
        Assert.Equal(1, disc.NewPendingCount);
        var binding = state.AppBindings.Single();
        Assert.Contains(binding.Members, m => string.Equals(m.FullPath, sameDirSub, StringComparison.OrdinalIgnoreCase) && m.Confidence == MemberConfidence.ConfirmedCompanion);
        Assert.Contains(binding.PendingMembers, m => string.Equals(m.FullPath, crossDirHelper, StringComparison.OrdinalIgnoreCase) && m.Reason.Contains("SuiteMain.exe"));
        Assert.DoesNotContain(binding.PendingMembers, m => string.Equals(m.FullPath, unrelatedExe, StringComparison.OrdinalIgnoreCase));

        // 再次运行不重复提醒；拒绝后写入 RejectedMemberPaths 永不再扰
        var discAgain = SoftwareIdentityService.DiscoverRuntimeLinkedMembers(state, synthConns, synthTree);
        Assert.Equal(0, discAgain.AutoAddedCount);
        Assert.Equal(0, discAgain.NewPendingCount);

        // 3) 外部系统代理冲突判定（失效死代理 / 活跃外部代理 / 自身端口 / 关闭态）
        var staleCheck = WindowsTunElevationService.EvaluateExternalSystemProxyConflict(true, "127.0.0.1:17999", 7897, (_, _) => false);
        Assert.True(staleCheck.HasConflict);
        Assert.False(staleCheck.IsReachable);
        Assert.Contains("失效的残留系统代理", staleCheck.Summary);

        var activeCheck = WindowsTunElevationService.EvaluateExternalSystemProxyConflict(true, "http=127.0.0.1:7890;https=127.0.0.1:7890", 7897, (_, _) => true);
        Assert.True(activeCheck.HasConflict);
        Assert.True(activeCheck.IsReachable);
        Assert.Contains("运行中的外部系统代理", activeCheck.Summary);

        var ownCheck = WindowsTunElevationService.EvaluateExternalSystemProxyConflict(true, "127.0.0.1:7897", 7897, (_, _) => true);
        Assert.False(ownCheck.HasConflict);

        var offCheck = WindowsTunElevationService.EvaluateExternalSystemProxyConflict(false, "127.0.0.1:17999", 7897, (_, _) => false);
        Assert.False(offCheck.HasConflict);

        // 4) 真 Mihomo 连接启动极速验活：坏节点 + 好节点（非锁定自动 5s 内自愈切换；锁定绝不偷换）
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var delayTarget = Start204DelayServer(cts.Token);
        using var goodProxy = StartHttpEchoOrProxyServer(_ => "OK", cts.Token, relayTargetPort: PortOf(delayTarget));
        int badPort = GetSafePort();
        int goodPort = PortOf(goodProxy);

        using var coord = CreateIsolatedCoordinator("fastboot_810");
        var stPref = coord.StateStore.Load();
        stPref.Preferences.DelayTestUrl = $"http://127.0.0.1:{PortOf(delayTarget)}/generate_204";
        stPref.Preferences.DelayTestTimeoutMs = 2000;
        stPref.Preferences.AutoMonitorIntervalSeconds = 15;
        coord.StateStore.Save(stPref);

        string yaml = "proxies:\n" +
                      $"  - {{ name: \"坏节点-01\", type: http, server: 127.0.0.1, port: {badPort} }}\n" +
                      $"  - {{ name: \"好节点-02\", type: http, server: 127.0.0.1, port: {goodPort} }}\n";
        Assert.True((await coord.AddSourceFromTextAsync("验活测试源", yaml)).Ok);
        var src = coord.GetSources().Single();
        var badNode = src.Nodes.Single(n => n.DisplayName == "坏节点-01");
        var goodNode = src.Nodes.Single(n => n.DisplayName == "好节点-02");

        Assert.True((await coord.AssignAppToSourceAsync(mainExe, "SuiteApp", src.Id)).Ok);
        var app = (await coord.GetAppBindingsAsync(false)).Single();
        var route = coord.GetRoutes().Single();
        Assert.Equal(badNode.NodeId, route.CurrentNodeId);

        Assert.True((await coord.ConnectAsync(TakeoverMode.LocalInboundOnly, cts.Token)).Ok);

        // 等待启动极速验活在 8 秒内将线路从坏节点自动切换到好节点
        var healed = false;
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (sw.Elapsed.TotalSeconds < 8)
        {
            var curRoute = coord.GetRoutes().Single();
            if (curRoute.CurrentNodeId == goodNode.NodeId)
            {
                healed = true;
                break;
            }
            await Task.Delay(250, cts.Token);
        }
        Assert.True(healed, "启动极速验活未能将坏节点自动切换到健康节点");

        // 验证一键诊断返回真实检查项与节点延迟
        var diag = await coord.DiagnoseAppConnectivityAsync(app.Id, includeExitProbe: false, cts.Token);
        Assert.NotEmpty(diag.Checks);
        Assert.Equal("好节点-02", diag.CurrentNodeName);
        Assert.True(diag.CurrentNodeDelayMs > 0);
        Assert.Contains(diag.Checks, c => c.Title == "当前节点连通性" && c.Status == "ok");

        // 验证单软件刷新连接接口在无活跃连接时安全返回 ok=true 不抛异常
        var flushRes = await coord.CloseAppStaleConnectionsAsync(app.Id, false, cts.Token);
        Assert.True(flushRes.Ok);

        await coord.DisconnectAsync(cts.Token);

        // 验证锁定模式在启动验活时绝不偷换坏节点
        Assert.True((await coord.UpdateAppFreePolicyAsync(
            app.Id, src.Id, false, RegionConstraintMode.Any, null,
            AutoSwitchMode.Locked, badNode.NodeId)).Ok);
        Assert.True((await coord.ConnectAsync(TakeoverMode.LocalInboundOnly, cts.Token)).Ok);
        await Task.Delay(2800, cts.Token);
        Assert.Equal(badNode.NodeId, coord.GetRoutes().Single().CurrentNodeId);
        await coord.DisconnectAsync(cts.Token);
    }

    // ==================== 10. 全品类通用软件覆盖 (8.2.0)：整目录正则 + WebView2 共享宿主仲裁 + cmd 包装穿透 + MSIX 家族正则 ====================

    [Fact]
    public async Task T82_10_UniversalSoftwareCoverage_DirectoryRegex_WebView2Arbitration_CmdWrapperChain_AndDirectFlush()
    {
        // 1) 独占专属目录与 MSIX 家族跨版本正则校验（且严格拒绝 Downloads / AppData\Local\Programs 根 / 冲突共享目录）
        var exclusiveApp = new AppBindingRecord
        {
            Id = "app_tauri",
            DisplayName = "MyTauriApp",
            PrimaryExePath = @"C:\Users\demo\AppData\Local\Programs\MyTauriApp\my-tauri.exe",
            PrimaryExeName = "my-tauri.exe",
            InstallRoot = @"C:\Users\demo\AppData\Local\Programs\MyTauriApp",
            RouteId = "rt_tauri",
            Enabled = true
        };
        var msixApp = new AppBindingRecord
        {
            Id = "app_msix",
            DisplayName = "MyStoreApp",
            PrimaryExePath = @"C:\Program Files\WindowsApps\Acme.Desktop_1.2.3.4_x64__abcd1234efgh5\app\Main.exe",
            PrimaryExeName = "Main.exe",
            InstallRoot = @"C:\Program Files\WindowsApps\Acme.Desktop_1.2.3.4_x64__abcd1234efgh5",
            PackageFamilyName = "Acme.Desktop_abcd1234efgh5",
            PackageEntryId = "App",
            RouteId = "rt_msix",
            Enabled = true
        };
        var badDownloadsApp = new AppBindingRecord
        {
            Id = "app_dl",
            DisplayName = "PortableInDownloads",
            PrimaryExePath = @"C:\Users\demo\Downloads\tool.exe",
            InstallRoot = @"C:\Users\demo\Downloads",
            RouteId = "rt_dl",
            Enabled = true
        };
        var badProgramsRootApp = new AppBindingRecord
        {
            Id = "app_prog",
            DisplayName = "RootProg",
            PrimaryExePath = @"C:\Users\demo\AppData\Local\Programs\lone.exe",
            InstallRoot = @"C:\Users\demo\AppData\Local\Programs",
            RouteId = "rt_prog",
            Enabled = true
        };
        var otherBoundChildApp = new AppBindingRecord
        {
            Id = "app_other",
            DisplayName = "IndependentChild",
            PrimaryExePath = @"C:\Tools\ExternalBin\ext_tool.exe",
            PrimaryExeName = "ext_tool.exe",
            InstallRoot = @"C:\Tools\ExternalBin",
            DirectOverride = true,
            Enabled = true
        };

        var allBindings = new List<AppBindingRecord> { exclusiveApp, msixApp, badDownloadsApp, badProgramsRootApp, otherBoundChildApp };
        string TargetOf(AppBindingRecord a) => a.DirectOverride ? "DIRECT" : a.RouteId;

        var tauriPats = MultiSourceCompiler.BuildExclusiveDirectoryRegexPatterns(exclusiveApp, allBindings, TargetOf);
        Assert.Single(tauriPats);
        Assert.StartsWith(@"(?i)^C:\\Users\\demo\\AppData\\Local\\Programs\\MyTauriApp\\", tauriPats[0]);
        Assert.Matches(tauriPats[0], @"C:\Users\demo\AppData\Local\Programs\MyTauriApp\resources\node_modules\@scope\pkg\bin\deep\worker.exe");

        var msixPats = MultiSourceCompiler.BuildExclusiveDirectoryRegexPatterns(msixApp, allBindings, TargetOf);
        Assert.Equal(2, msixPats.Count);
        Assert.Matches(msixPats[1], @"C:\Program Files\WindowsApps\Acme.Desktop_9.9.9.0_x64__abcd1234efgh5\app\resources\helper.exe");
        Assert.DoesNotMatch(msixPats[1], @"C:\Program Files\WindowsApps\Acme.DesktopOther_9.9.9.0_x64__abcd1234efgh5\app\main.exe");

        Assert.Empty(MultiSourceCompiler.BuildExclusiveDirectoryRegexPatterns(badDownloadsApp, allBindings, TargetOf));
        Assert.Empty(MultiSourceCompiler.BuildExclusiveDirectoryRegexPatterns(badProgramsRootApp, allBindings, TargetOf));

        // 2) Tauri/WebView2 共享宿主 + cmd 包装穿透 + 独立软件防抢占 + explorer/wt 阻断 + 国内直连保护复合规则
        var wv2Path = @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.0.1\msedgewebview2.exe";
        var cmdHelperPath = @"C:\SharedSidecar\cli_helper.exe";
        var explorerUnrelatedPath = @"C:\Other\random.exe";

        var state = new V7PersistedState
        {
            Sources = new List<SourceRecord>
            {
                new()
                {
                    Id = "src_test",
                    Name = "TestSrc",
                    Enabled = true,
                    Nodes = new List<SourceNodeRecord>
                    {
                        new() { NodeId = "nd_1", SourceId = "src_test", DisplayName = "日本 01", Alive = true }
                    }
                }
            },
            Routes = new List<RouteProfile>
            {
                new() { Id = "rt_tauri", Name = "TauriRoute", Enabled = true, AllowedSourceIds = new() { "src_test" }, CurrentNodeId = "nd_1", AllowUdp = true },
                new() { Id = "rt_msix", Name = "MsixRoute", Enabled = true, AllowedSourceIds = new() { "src_test" }, CurrentNodeId = "nd_1", AllowUdp = true }
            },
            AppBindings = allBindings
        };

        var tree = new Dictionary<int, SoftwareIdentityService.ProcessTreeNode>
        {
            [10] = new(10, 1, "explorer.exe", @"C:\Windows\explorer.exe"),
            [20] = new(20, 10, "wt.exe", @"C:\Windows\wt.exe"),
            [100] = new(100, 10, "my-tauri.exe", exclusiveApp.PrimaryExePath),
            [101] = new(101, 100, "msedgewebview2.exe", wv2Path),
            [102] = new(102, 101, "msedgewebview2.exe", wv2Path),
            // 经 cmd.exe 包装层拉起的跨目录 CLI 子进程（必须穿透 cmd 追认到 my-tauri.exe！）
            [103] = new(103, 100, "cmd.exe", @"C:\Windows\System32\cmd.exe"),
            [104] = new(104, 103, "cli_helper.exe", cmdHelperPath),
            // 即使由 my-tauri.exe 拉起，但自身已是另一独立绑定软件 (otherBoundChildApp)，绝不允许被抢占！
            [105] = new(105, 100, "ext_tool.exe", otherBoundChildApp.PrimaryExePath),
            // explorer / wt 拉起的无关进程绝不能误入
            [200] = new(200, 20, "random.exe", explorerUnrelatedPath)
        };

        var arb = SoftwareIdentityService.ArbitrateRuntimeChildProcesses(state, tree);
        Assert.Single(arb.SharedHostRules);
        Assert.Equal(wv2Path, arb.SharedHostRules[0].FullPath);
        Assert.Equal("app_tauri", arb.SharedHostRules[0].WinnerAppId);
        Assert.True(arb.SharedHostRules[0].ProtectDomesticDirect);

        Assert.Single(arb.DedicatedChildRules);
        Assert.Equal(cmdHelperPath, arb.DedicatedChildRules[0].FullPath);
        Assert.Equal("app_tauri", arb.DedicatedChildRules[0].OwnerAppId);

        // 验证编译出的完整 YAML 含整目录正则 + 家族正则 + 共享宿主国内直连保护 + 派生子进程，并通过真实 mihomo.exe -t！
        using var coord = CreateIsolatedCoordinator("universal_820");
        const string yaml = "proxies:\n  - { name: \"日本 01\", type: http, server: 127.0.0.1, port: 41990 }\n";
        Assert.True((await coord.AddSourceFromTextAsync("TestSrc", yaml)).Ok);
        var realSrc = coord.GetSources().Single();
        state.Sources = new List<SourceRecord> { realSrc };
        state.Routes[0].AllowedSourceIds = new List<string> { realSrc.Id };
        state.Routes[0].CurrentNodeId = realSrc.Nodes[0].NodeId;
        state.Routes[1].AllowedSourceIds = new List<string> { realSrc.Id };
        state.Routes[1].CurrentNodeId = realSrc.Nodes[0].NodeId;

        var compiled = MultiSourceCompiler.Compile(
            state,
            id => coord.GetSourceRawYaml(id),
            "test-secret",
            GetSafePort(),
            GetSafePort(),
            GetSafePort(),
            tunActive: true,
            runtimeArbitration: arb);
        Assert.True(compiled.Ok, compiled.Error);
        Assert.Contains("PROCESS-PATH-REGEX,", compiled.Yaml);
        Assert.Contains($"AND,((PROCESS-PATH,{wv2Path}),(GEOSITE,cn)),DIRECT", compiled.Yaml);
        Assert.Contains($"AND,((PROCESS-PATH,{wv2Path}),(GEOIP,cn)),DIRECT", compiled.Yaml);
        Assert.Contains($"PROCESS-PATH,{wv2Path},PP_ROUTE_rt_tauri", compiled.Yaml);
        Assert.Contains($"PROCESS-PATH,{cmdHelperPath},PP_ROUTE_rt_tauri", compiled.Yaml);
        Assert.Contains($"PROCESS-PATH,{otherBoundChildApp.PrimaryExePath},DIRECT", compiled.Yaml);
        Assert.DoesNotContain(explorerUnrelatedPath, compiled.Yaml);

        var valRes = await coord.Kernel.ValidateConfigAsync(compiled.Yaml);
        Assert.True(valRes.Ok, valRes.Message + " | " + valRes.Detail);

        // 3) 历史 PendingMembers 中的共享宿主残留可被自动清理，且 DiscoverRuntimeLinkedMembers 不再塞入 msedgewebview2.exe
        exclusiveApp.PendingMembers.Add(new AppMemberRecord { FullPath = wv2Path, ExeName = "msedgewebview2.exe", Confidence = MemberConfidence.PendingReview });
        int cleaned = SoftwareIdentityService.CleanupSharedRuntimePendingMembers(state);
        Assert.Equal(1, cleaned);
        Assert.Empty(exclusiveApp.PendingMembers);

        var disc = SoftwareIdentityService.DiscoverRuntimeLinkedMembers(
            state,
            new List<LiveConnectionItem> { new() { Id = "cx", ProcessPath = wv2Path, Host = "example.com", Chains = new() { "DIRECT" } } },
            tree);
        Assert.Equal(0, disc.NewPendingCount);
        Assert.Empty(exclusiveApp.PendingMembers);

        // 4) 若所有绑定父软件退出，Signature 归零、动态规则自动回收
        var emptyTree = new Dictionary<int, SoftwareIdentityService.ProcessTreeNode>
        {
            [10] = new(10, 1, "explorer.exe", @"C:\Windows\explorer.exe"),
            [101] = new(101, 10, "msedgewebview2.exe", wv2Path)
        };
        var arbAfterExit = SoftwareIdentityService.ArbitrateRuntimeChildProcesses(state, emptyTree);
        Assert.Empty(arbAfterExit.SharedHostRules);
        Assert.Empty(arbAfterExit.DedicatedChildRules);
        Assert.Equal("", arbAfterExit.Signature);
    }

    // ==================== 11. 8.2.1 线上实锤修复回归：异目录 payload 热重载 + ShellExecute 独立软件拦截 + 跨地区轮询抽样 + 近期观测 ====================

    [Fact]
    public async Task T82_11_ServicePayloadHotReload_ThirdPartyShellExecuteGuard_DiverseRegionSampling_AndRecentObservation()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = cts.Token;

        // A. 真实 mihomo.exe 启动在彼此不嵌套的异目录（100% 复现 ProxyPicker.Service 的 -d runtime -f user\config.yaml 场景）
        var svcHomeDir = Path.Combine(_tempDir, "svc_runtime_home");
        var userCfgDir = Path.Combine(_tempDir, "user_kernel_cfg");
        Directory.CreateDirectory(svcHomeDir);
        Directory.CreateDirectory(userCfgDir);

        int ctrlPort = GetSafePort();
        int mixedPort = GetSafePort();
        const string secret = "sec_821_payload_test";
        string yamlInitial = $$"""
            mixed-port: {{mixedPort}}
            external-controller: 127.0.0.1:{{ctrlPort}}
            secret: {{secret}}
            mode: rule
            log-level: warning
            proxies: []
            proxy-groups:
              - name: G_INIT
                type: select
                proxies: [DIRECT]
            rules:
              - DOMAIN,initial-821.example.test,DIRECT
              - MATCH,DIRECT
            """;
        string yamlReloaded = $$"""
            mixed-port: {{mixedPort}}
            external-controller: 127.0.0.1:{{ctrlPort}}
            secret: {{secret}}
            mode: rule
            log-level: warning
            proxies: []
            proxy-groups:
              - name: G_RELOADED
                type: select
                proxies: [DIRECT]
            rules:
              - DOMAIN,reloaded-821.example.test,G_RELOADED
              - MATCH,DIRECT
            """;
        var cfgPath = Path.Combine(userCfgDir, "config.yaml");
        await File.WriteAllTextAsync(cfgPath, yamlInitial, new UTF8Encoding(false), ct);

        var mihomoExe = Path.Combine(_runtimeDir, "mihomo.exe");
        using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
        {
            FileName = mihomoExe,
            Arguments = $"-d \"{svcHomeDir}\" -f \"{cfgPath}\"",
            UseShellExecute = false,
            CreateNoWindow = true
        });
        Assert.NotNull(proc);

        try
        {
            var store = new ProxyPicker.Core.Storage.ConfigStore(Path.Combine(_tempDir, "store_821"));
            using var managed = new ProxyPicker.Core.Engine.ManagedMihomoService(store, _runtimeDir);
            using var client = new ProxyPicker.Core.Engine.MihomoClient();
            client.Configure(ctrlPort, secret);

            bool ready = false;
            for (int i = 0; i < 40; i++)
            {
                var (ok, _) = await client.GetVersionAsync(ct);
                if (ok) { ready = true; break; }
                await Task.Delay(150, ct);
            }
            Assert.True(ready, "测试 mihomo 进程未能按时就绪");

            // 先确认旧的 path 方式在异目录确实被 SAFE_PATHS 拒绝 (HTTP 400)，锁定问题真实复现
            var oldPathRes = await client.ReloadConfigFileAsync(cfgPath, ct);
            Assert.False(oldPathRes.Ok);
            Assert.Contains("400", oldPathRes.Message);

            // 再验证 8.2.1 HotReloadAsync（内部走 payload 直传）在服务模式下零 400 成功生效！
            managed.RecordAppliedYaml(yamlInitial);
            var payloadRes = await managed.HotReloadAsync(yamlReloaded, client, ct, allowExternalServiceKernel: true);
            Assert.True(payloadRes.Ok, payloadRes.Message + " | " + payloadRes.Detail);

            // 回读真实 GET /rules 验证新规则已在内核生效
            using var http = new HttpClient();
            http.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", secret);
            var rulesJson = await http.GetStringAsync($"http://127.0.0.1:{ctrlPort}/rules", ct);
            Assert.Contains("reloaded-821.example.test", rulesJson);
        }
        finally
        {
            try { if (proc != null && !proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
        }

        // B. 通用零硬编码 ShellExecute 独立第三方软件拦截 + 历史误报清理（同时保留私有跨目录 CLI 工具）
        var parentRoot = Path.Combine(_tempDir, "ParentSuite");
        var thirdPartyRoot = Path.Combine(_tempDir, "ExternalOfficeSuite");
        var sidecarRoot = Path.Combine(_tempDir, "PrivateSidecar");
        Directory.CreateDirectory(parentRoot);
        Directory.CreateDirectory(thirdPartyRoot);
        Directory.CreateDirectory(sidecarRoot);
        var parentExe = Path.Combine(parentRoot, "ParentMain.exe");
        var thirdPartyExe = Path.Combine(thirdPartyRoot, "ThirdPartyOffice.exe");
        var sidecarExe = Path.Combine(sidecarRoot, "sidecar_cli.exe");
        File.WriteAllBytes(parentExe, [0x4D, 0x5A]);
        File.WriteAllBytes(thirdPartyExe, [0x4D, 0x5A]);
        File.WriteAllBytes(sidecarExe, [0x4D, 0x5A]);

        bool MockIsThirdParty(string path, AppBindingRecord owner) =>
            string.Equals(WindowsAppDiscoveryService.NormalizeWinPath(path), WindowsAppDiscoveryService.NormalizeWinPath(thirdPartyExe), StringComparison.OrdinalIgnoreCase);

        var parentApp = new AppBindingRecord
        {
            Id = "app_parent",
            DisplayName = "ParentSuite",
            PrimaryExePath = parentExe,
            PrimaryExeName = "ParentMain.exe",
            InstallRoot = parentRoot,
            RouteId = "rt_parent",
            Enabled = true,
            Members = [new AppMemberRecord { FullPath = parentExe, ExeName = "ParentMain.exe", Confidence = MemberConfidence.ConfirmedPrimary }],
            PendingMembers = [new AppMemberRecord { FullPath = thirdPartyExe, ExeName = "ThirdPartyOffice.exe", Confidence = MemberConfidence.PendingReview }]
        };
        var state = new V7PersistedState
        {
            Routes = [new RouteProfile { Id = "rt_parent", Name = "ParentRoute", Enabled = true }],
            AppBindings = [parentApp]
        };
        var tree = new Dictionary<int, SoftwareIdentityService.ProcessTreeNode>
        {
            [10] = new(10, 1, "explorer.exe", @"C:\Windows\explorer.exe"),
            [100] = new(100, 10, "ParentMain.exe", parentExe),
            [101] = new(101, 100, "ThirdPartyOffice.exe", thirdPartyExe),
            [102] = new(102, 100, "sidecar_cli.exe", sidecarExe)
        };

        var arb = SoftwareIdentityService.ArbitrateRuntimeChildProcesses(state, tree, MockIsThirdParty);
        Assert.DoesNotContain(arb.DedicatedChildRules, r => string.Equals(r.FullPath, thirdPartyExe, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(arb.DedicatedChildRules, r => string.Equals(r.FullPath, sidecarExe, StringComparison.OrdinalIgnoreCase));

        var disc = SoftwareIdentityService.DiscoverRuntimeLinkedMembers(
            state,
            [
                new LiveConnectionItem { Id = "c1", ProcessPath = thirdPartyExe, Host = "doc.office.test", Chains = ["DIRECT"] },
                new LiveConnectionItem { Id = "c2", ProcessPath = sidecarExe, Host = "rpc.parent.test", Chains = ["DIRECT"] }
            ],
            tree,
            MockIsThirdParty);
        Assert.Equal(1, disc.NewPendingCount);
        Assert.Contains(parentApp.PendingMembers, m => string.Equals(m.FullPath, sidecarExe, StringComparison.OrdinalIgnoreCase));

        // 历史误报清理必须移除 ThirdPartyOffice.exe，保留私有 sidecar_cli.exe
        int cleanedInvalid = SoftwareIdentityService.CleanupInvalidPendingMembers(state, MockIsThirdParty);
        Assert.Equal(1, cleanedInvalid);
        Assert.DoesNotContain(parentApp.PendingMembers, m => string.Equals(m.FullPath, thirdPartyExe, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(parentApp.PendingMembers, m => string.Equals(m.FullPath, sidecarExe, StringComparison.OrdinalIgnoreCase));

        // C. 跨地区轮询均衡抽样（避免前 12 个全在 HK 时漏采 KR/JP/SG/US）
        var sampleNodes = new List<SourceNodeRecord>();
        for (int i = 1; i <= 12; i++) sampleNodes.Add(new SourceNodeRecord { NodeId = $"hk_{i}", DisplayName = $"HK {i}", InferredRegionCode = "HK" });
        for (int i = 1; i <= 6; i++) sampleNodes.Add(new SourceNodeRecord { NodeId = $"kr_{i}", DisplayName = $"KR {i}", InferredRegionCode = "KR" });
        for (int i = 1; i <= 3; i++) sampleNodes.Add(new SourceNodeRecord { NodeId = $"jp_{i}", DisplayName = $"JP {i}", InferredRegionCode = "JP" });
        for (int i = 1; i <= 2; i++) sampleNodes.Add(new SourceNodeRecord { NodeId = $"sg_{i}", DisplayName = $"SG {i}", InferredRegionCode = "SG" });
        sampleNodes.Add(new SourceNodeRecord { NodeId = "us_1", DisplayName = "US 1", InferredRegionCode = "US" });

        var diverse = LiveAutoSwitchMonitor.SelectRegionDiverseCandidates(sampleNodes, n => n.EffectiveRegionCode, maxCount: 14);
        Assert.Equal(14, diverse.Count);
        var coveredRegions = diverse.Select(n => n.EffectiveRegionCode).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.Contains("HK", coveredRegions);
        Assert.Contains("KR", coveredRegions);
        Assert.Contains("JP", coveredRegions);
        Assert.Contains("SG", coveredRegions);
        Assert.Contains("US", coveredRegions);

        // D. 动态子进程策略组归属 + 短连接近期观测记忆
        var wv2Exe = @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.0.1\msedgewebview2.exe";
        var demoApp = new AppBindingRecord
        {
            Id = "app_demo",
            DisplayName = "DemoShell",
            PrimaryExePath = sidecarExe,
            PrimaryExeName = "sidecar_cli.exe",
            InstallRoot = sidecarRoot,
            RouteId = "rt_demo",
            Enabled = true,
            Members = [new AppMemberRecord { FullPath = sidecarExe, ExeName = "sidecar_cli.exe", Confidence = MemberConfidence.ConfirmedPrimary }]
        };
        var untouchedApp = new AppBindingRecord
        {
            Id = "app_idle",
            DisplayName = "IdleApp",
            PrimaryExePath = thirdPartyExe,
            PrimaryExeName = "ThirdPartyOffice.exe",
            InstallRoot = thirdPartyRoot,
            RouteId = "rt_idle",
            Enabled = true,
            Members = [new AppMemberRecord { FullPath = thirdPartyExe, ExeName = "ThirdPartyOffice.exe", Confidence = MemberConfidence.ConfirmedPrimary }]
        };
        var idSvc = new SoftwareIdentityService();
        var exGroups = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["app_demo"] = "PP_ROUTE_rt_demo" };
        var rMap = new Dictionary<string, RouteProfile>(StringComparer.OrdinalIgnoreCase)
        {
            ["rt_demo"] = new() { Id = "rt_demo", Name = "DemoRoute", CurrentNodeId = "n1", RuntimeHealthState = "Healthy" },
            ["rt_idle"] = new() { Id = "rt_idle", Name = "IdleRoute", CurrentNodeId = "n1", RuntimeHealthState = "Healthy" }
        };

        // 仅传入动态托管子进程 msedgewebview2.exe 命中 PP_ROUTE_rt_demo 的连接
        idSvc.EnrichBindingsWithLiveState(
            [demoApp, untouchedApp],
            [new LiveConnectionItem { Id = "c_wv2", ProcessPath = wv2Exe, Chains = ["PP_S_NODE1", "PP_ROUTE_rt_demo"] }],
            rMap, connected: true, limitedCoverage: false, exclusiveGroupByAppId: exGroups);
        Assert.Equal(1, demoApp.ActiveConnectionCount);
        Assert.Equal("已观测到连接", demoApp.ObservedStatusLabel);
        Assert.Equal(0, untouchedApp.ActiveConnectionCount);

        // 短连接结束后，有近期观测记录的如实显示「近期已观测」，无记录的保持「待新连接/待联网」
        var recentObs = new Dictionary<string, (string RouteChain, DateTime ObservedAtUtc)>(StringComparer.OrdinalIgnoreCase)
        {
            ["app_demo"] = ("PP_S_NODE1", DateTime.UtcNow.AddMinutes(-1))
        };
        idSvc.EnrichBindingsWithLiveState(
            [demoApp, untouchedApp],
            [],
            rMap, connected: true, limitedCoverage: false, exclusiveGroupByAppId: exGroups, recentObservations: recentObs);
        Assert.StartsWith("近期已观测", demoApp.ObservedStatusLabel);
        Assert.DoesNotContain("已观测", untouchedApp.ObservedStatusLabel);
    }

    // ==================== 辅助回环工具 ====================

    private V7Coordinator CreateIsolatedCoordinator(string suffix)
    {
        var dir = Path.Combine(_tempDir, suffix);
        var c = new V7Coordinator(dir, _runtimeDir, dryRunNoHostMutation: true);
        var st = c.StateStore.Load();
        st.Preferences.MixedPort = GetSafePort();
        st.Preferences.ControllerPort = GetSafePort();
        st.Preferences.ProbePort = GetSafePort();
        c.StateStore.Save(st);
        return c;
    }

    private static int GetSafePort()
    {
        for (int i = 0; i < 200; i++)
        {
            int p = Interlocked.Increment(ref _nextPort);
            if (p > 58000) { Interlocked.Exchange(ref _nextPort, 38100); p = Interlocked.Increment(ref _nextPort); }
            try
            {
                using var l = new TcpListener(IPAddress.Loopback, p);
                l.Start();
                l.Stop();
                return p;
            }
            catch { }
        }
        throw new InvalidOperationException("无法分配测试端口");
    }

    private static int PortOf(TcpListener s) => ((IPEndPoint)s.LocalEndpoint).Port;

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
        await ns.WriteAsync(Encoding.ASCII.GetBytes(line + "\n"), ct);
        await ns.FlushAsync(ct);
        var buf = new byte[256];
        int n = await ns.ReadAsync(buf, ct);
        return Encoding.ASCII.GetString(buf, 0, n).Trim();
    }

    private static TcpListener Start204DelayServer(CancellationToken ct)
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
                        while (await rd.ReadLineAsync(ct) is { Length: > 0 }) { }
                        await ns.WriteAsync("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray(), ct);
                    }
                    catch { }
                }, ct);
            }
        }, ct);
        return srv;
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
                    try
                    {
                        using var rd = new StreamReader(c.GetStream(), Encoding.ASCII);
                        using var wr = new StreamWriter(c.GetStream(), Encoding.ASCII) { AutoFlush = true };
                        while (await rd.ReadLineAsync(ct) is { } line)
                            await wr.WriteLineAsync("ECHO:" + line);
                    }
                    catch { }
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
