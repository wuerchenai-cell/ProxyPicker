using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Security;
using ProxyPicker.Core.Yaml;
using ProxyPicker.Engine;
using ProxyPicker.Platform.Storage;
using ProxyPicker.Platform.Windows;

namespace ProxyPicker.Tests
{
    /// <summary>
    /// 架构级加固与真机契约测试（HIL Contract Tests）：
    /// 直接检验五大架构支柱：YamlAst（含 Anchor/Merge/Flow/真实 mihomo -t）、OS 原生 Session/SID/MSIX 边界、
    /// 本机真实 Win32 进程树采集与耗时、AppCatalog/Traffic 单源观测一致性、以及 RuntimeScheduler 单循环状态机与异常可观测。
    /// </summary>
    public sealed class ArchitectureHardeningTests
    {
        [TestFact]
        public void Arch01_YamlAst_AnchorsMergeKeys_MultilineFlow_QuotedHashes_AndRealMihomoContract()
        {
            string complexYaml =
                "\uFEFF---\n" +
                "port: 7897\n" +
                "mode: rule\n" +
                "x-templates:\n" +
                "  base-real: &base_real\n" +
                "    type: trojan\n" +
                "    server: real-edge.example.net\n" +
                "    port: 443\n" +
                "    password: dummy-trojan-pass\n" +
                "  base-bogus: &base_bogus\n" +
                "    type: ss\n" +
                "    server: 127.0.0.1\n" +
                "    port: 1080\n" +
                "    cipher: aes-128-gcm\n" +
                "    password: dummy-ss-pass\n" +
                "  note: |\n" +
                "    multiline block scalar\n" +
                "    # not a comment inside block\n" +
                "proxies:\n" +
                "- <<: *base_bogus\n" +
                "  name: \"Info #1: Status, Notice\"\n" +
                "- <<: *base_real\n" +
                "  name: \"Tokyo #01: Edge, Fast\"\n" +
                "- { name: \"Osaka-Flow\",\n" +
                "    type: vmess,\n" +
                "    server: osaka.example.net,\n" +
                "    port: 8443,\n" +
                "    uuid: 11111111-2222-3333-4444-555555555555,\n" +
                "    alterId: 0,\n" +
                "    cipher: auto }\n" +
                "proxy-groups:\n" +
                "- name: AlphaMain\n" +
                "  type: select\n" +
                "  proxies:\n" +
                "  - \"Tokyo #01: Edge, Fast\"\n" +
                "  - \"Osaka-Flow\"\n" +
                "  - \"Info #1: Status, Notice\"\n" +
                "  - DIRECT\n" +
                "- name: OuterFallback\n" +
                "  type: select\n" +
                "  proxies: [AlphaMain, DIRECT]\n" +
                "rules:\n" +
                "- DOMAIN,example.org,DIRECT # trailing comment\n" +
                "- MATCH,OuterFallback\n" +
                "...\n";

            // 1. AST 精确展开 Anchor / Merge Key / 跨行 Flow / 引号内 # 与逗号
            var doc = YamlAst.Parse(complexYaml);
            AssertEx.False(doc.HasErrors, "复杂合法 YAML 解析不应报错：" + string.Join("; ", doc.ParseErrors));

            var usable = MihomoConfigPatcher.ExtractUsablePhysicalProxyNames(complexYaml);
            AssertEx.True(usable.Contains("Tokyo #01: Edge, Fast"), "通过 <<: *base_real 继承 server/port 的节点必须识别为可用物理节点");
            AssertEx.True(usable.Contains("Osaka-Flow"), "跨行 Flow 映射节点必须识别为可用物理节点");
            AssertEx.False(usable.Contains("Info #1: Status, Notice"), "通过 <<: *base_bogus 继承 127.0.0.1 的假节点必须被过滤");

            // 2. 零中文关键词的纯外语拓扑穿透：OuterFallback -> AlphaMain
            AssertEx.Equal("AlphaMain", MihomoConfigPatcher.ExtractPrimaryPolicyGroup(complexYaml), "应按策略组有向图穿透到真正主选组 AlphaMain");

            // 3. 合成带固定 IP + UDP 守卫的运行态配置，并用 AST 做 Round-Trip 校验
            var vault = new StaticChannelVault
            {
                Channels = new List<StaticChannelProfile>
                {
                    new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = true, Protocol = "socks5", Host = "198.51.100.88", Port = 1080, AllowUdp = false, HopMode = StaticHopMode.Auto }
                }
            };
            var rules = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "cursor.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" },
                new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.PrimaryProxy }
            };
            string patched = MihomoConfigPatcher.BuildRuntimePayload(complexYaml, rules, SplitMode.Whitelist, vault, "rule");
            var roundTrip = YamlAst.Parse(patched);
            AssertEx.False(roundTrip.HasErrors, "补丁输出经 YamlAst Round-Trip 检验不应有任何语法错误：" + string.Join("; ", roundTrip.ParseErrors));
            AssertEx.True(MihomoConfigPatcher.ExtractPhysicalProxyNames(patched).Count >= 3);

            // 4. HIL 契约检验：若验收机存在真实 verge-mihomo.exe，直接跑 -t 核验退出码为 0！
            string mihomoExe = @"D:\Clash Verge\verge-mihomo.exe";
            if (File.Exists(mihomoExe))
            {
                string tmpDir = Path.Combine(Path.GetTempPath(), "pp_hil_yaml_" + Guid.NewGuid().ToString("N").Substring(0, 8));
                Directory.CreateDirectory(tmpDir);
                try
                {
                    string cfgFile = Path.Combine(tmpDir, "test.yaml");
                    File.WriteAllText(cfgFile, patched, new UTF8Encoding(false));
                    var psi = new ProcessStartInfo
                    {
                        FileName = mihomoExe,
                        Arguments = "-d \"" + tmpDir + "\" -f \"" + cfgFile + "\" -t",
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true
                    };
                    using (var p = Process.Start(psi))
                    {
                        string stdout = p.StandardOutput.ReadToEnd();
                        string stderr = p.StandardError.ReadToEnd();
                        AssertEx.True(p.WaitForExit(15000), "真实 verge-mihomo -t 超时");
                        AssertEx.Equal(0, p.ExitCode, "真实 verge-mihomo -t 拒绝了含 Anchor/Merge/Flow 的补丁配置：" + stdout + " " + stderr);
                    }
                }
                finally { try { Directory.Delete(tmpDir, true); } catch (IOException) { } }
            }
        }

        [TestFact]
        public void Arch02_OsNativeProcessBoundary_SessionZeroAndForeignSid_NoNameBlacklistNeeded()
        {
            // 故意使用从未出现在任何黑名单里的全新虚构进程名，证明边界由 OS SessionId / Token SID / PackageFamilyName 决定！
            const string customAppExe = @"E:\CustomStore\AppA\my-agent.exe";
            const string customCrossRuntime = @"E:\CustomStore\RuntimePkg\node.exe"; // 故意不叫 \windowsapps\ 且不叫 \nodejs\，验证原生 PackageFamilyName！

            var procs = new List<ProcessSnapshot>
            {
                // 虚构未来系统服务：SessionId = 0 + IsOsSystemProcess = true + IsCurrentUserSession = false
                new ProcessSnapshot { Pid = 500, ParentPid = 4, Exe = "future-win-broker-2029.exe", FullPath = "", SessionId = 0, IsCurrentUserSession = false, IsOsSystemProcess = true },
                // 虚构不同用户/提权宿主进程：IsCurrentUserSession = false
                new ProcessSnapshot { Pid = 501, ParentPid = 500, Exe = "future-session-launcher-2029.exe", FullPath = @"E:\CustomOS\launcher.exe", SessionId = 1, IsCurrentUserSession = false, IsOsSystemProcess = true },
                // 当前交互用户 MSIX 主应用
                new ProcessSnapshot { Pid = 600, ParentPid = 501, Exe = "my-agent.exe", FullPath = customAppExe, SessionId = 1, IsCurrentUserSession = true, IsOsSystemProcess = false, PackageFamilyName = "Vendor.MyAgent_abc123" },
                // 由 Win32 GetPackageFamilyName 标记为专属 MSIX 包的子运行时
                new ProcessSnapshot { Pid = 601, ParentPid = 600, Exe = "node.exe", FullPath = customCrossRuntime, SessionId = 1, IsCurrentUserSession = true, IsOsSystemProcess = false, PackageFamilyName = "Vendor.MyAgentRuntime_xyz789" }
            };

            var rules = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "my-agent.exe", Channel = RouteChannel.PrimaryProxy }
            };

            var graph = ProcessAttributionEngine.BuildGraph(procs, new Dictionary<string, RouteChannel>(StringComparer.OrdinalIgnoreCase) { ["my-agent.exe"] = RouteChannel.PrimaryProxy });
            AssertEx.Equal("my-agent.exe", graph.OwnerExeByPid[601], "OS Session 0 / 非当前用户边界必须自动停步，不依赖任何黑名单");
            AssertEx.True(graph.ExclusiveChildrenByOwnerExe.ContainsKey("my-agent.exe") && graph.ExclusiveChildrenByOwnerExe["my-agent.exe"].Contains("node.exe"),
                "具备原生 PackageFamilyName 的专属运行时必须归属主应用专属子组件");

            var exp = ProcessTreeRouter.ExpandRulesWithProcessTree(rules, procs, null, null);
            AssertEx.Equal(0, exp.SharedRuntimeWarnings.Count, "OS 边界停步且具备 PackageFamilyName 时不得产生任何冲突误报");
            AssertEx.True(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("RuntimePkg", StringComparison.OrdinalIgnoreCase) >= 0),
                "专属包运行时必须自动纳入代理规则");
        }

        [TestFact]
        public void Arch03_RealLocalWin32ProcessTree_OsMetadataPopulated_AndNoSystemHostPollution()
        {
            var scanner = new Win32ProcessTreeScanner();
            var timings = new List<double>();
            List<ProcessSnapshot> lastSnap = null;
            for (int i = 0; i < 5; i++)
            {
                var sw = Stopwatch.StartNew();
                lastSnap = scanner.CaptureProcessTree();
                sw.Stop();
                timings.Add(sw.Elapsed.TotalMilliseconds);
            }
            timings.Sort();
            double medianMs = timings[timings.Count / 2];

            AssertEx.True(lastSnap != null && lastSnap.Count > 20, "本机真实进程快照不应为空");
            AssertEx.True(lastSnap.Any(p => p.IsOsSystemProcess && p.SessionId == 0), "应通过 Win32 ProcessIdToSessionId 真实识别出 Session 0 系统服务进程");
            AssertEx.True(lastSnap.Any(p => p.IsCurrentUserSession && p.SessionId >= 1 && !p.IsOsSystemProcess), "应通过 TokenUser SID 真实识别出当前用户会话进程");
            AssertEx.True(medianMs < 80, "本机 300+ 进程树采集耗时偏高：" + medianMs.ToString("F1") + " ms");

            var graph = ProcessAttributionEngine.BuildGraph(lastSnap);
            foreach (var kv in graph.OwnersByFullPath)
            {
                AssertEx.False(kv.Value.Contains("wininit.exe"), "OS 边界进程 wininit.exe 绝不可出现在任何路径归属表中");
                AssertEx.False(kv.Value.Contains("services.exe"), "OS 边界进程 services.exe 绝不可出现在任何路径归属表中");
            }
        }

        [TestFact]
        public async Task Arch04_SingleSourceConsistency_AppCatalogAndTrafficPollExactMatch()
        {
            string root = Path.Combine(Path.GetTempPath(), "pp_arch04_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(root);
            string dataDir = Path.Combine(root, "data");
            Directory.CreateDirectory(dataDir);
            string cfgPath = Path.Combine(root, "clash.yaml");
            File.WriteAllText(cfgPath,
                "mode: rule\n" +
                "proxies:\n" +
                "  - { name: JP-A, type: ss, server: 198.51.100.1, port: 443, cipher: aes-128-gcm, password: x }\n" +
                "proxy-groups:\n" +
                "  - { name: MainGroup, type: select, proxies: [JP-A, DIRECT] }\n" +
                "rules:\n" +
                "  - MATCH,MainGroup\n",
                new UTF8Encoding(false));

            try
            {
                const string appA = @"C:\Apps\Anti\antigravity.exe";
                const string appALang = @"C:\Apps\Anti\bin\language_server.exe";
                const string globalNode = @"D:\nodejs\node.exe";
                const string dual1 = @"D:\Dir1\tool.exe";
                const string dual2 = @"D:\Dir2\tool.exe";

                var scanner = new FakeArchScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "antigravity.exe", FullPath = appA },
                        new ProcessSnapshot { Pid = 101, ParentPid = 100, Exe = "language_server.exe", FullPath = appALang },
                        new ProcessSnapshot { Pid = 102, ParentPid = 101, Exe = "node.exe", FullPath = globalNode },
                        new ProcessSnapshot { Pid = 200, ParentPid = 1, Exe = "tool.exe", FullPath = dual1 },
                        new ProcessSnapshot { Pid = 201, ParentPid = 1, Exe = "tool.exe", FullPath = dual2 }
                    }
                };
                var kernel = new FakeArchKernel(cfgPath, "MainGroup");
                kernel.Connections.Add(new LiveConnectionItem { Id = "c-local", Process = "antigravity.exe", ProcessPath = appA, Host = "127.0.0.1", Chains = new List<string> { "DIRECT" } });
                kernel.Connections.Add(new LiveConnectionItem { Id = "c-node", Process = "node.exe", ProcessPath = globalNode, Host = "registry.npmjs.org", Chains = new List<string> { "DIRECT" } });
                kernel.Connections.Add(new LiveConnectionItem { Id = "c-legacy", Process = "antigravity.exe", ProcessPath = appA, Host = "api.googleapis.com", Chains = new List<string> { "MainGroup", "JP-A" } });
                kernel.Connections.Add(new LiveConnectionItem { Id = "c-dual1", Process = "tool.exe", ProcessPath = dual1, Host = "api.openai.com", Chains = new List<string> { "MainGroup", "JP-A" } });
                kernel.Connections.Add(new LiveConnectionItem { Id = "c-dual2", Process = "tool.exe", ProcessPath = dual2, Host = "internal.local", Chains = new List<string> { "DIRECT" } });

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile> { new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = true, Host = "198.51.100.9", Port = 1080 } }
                }, out err);
                store.SaveRules(new List<AppRouteRule>
                {
                    new AppRouteRule { Exe = "antigravity.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" },
                    new AppRouteRule { PathRegex = ProcessTreeRouter.ExactFileRegexFor(dual1), Channel = RouteChannel.PrimaryProxy }
                }, out err);

                using (var rt = new ProxyPickerRuntime(kernel, store, scanner, new NoopArchActivator(), new NoopArchAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    await rt.RefreshAllAsync(false);
                    var afterRefresh = rt.State.GetSnapshot().Apps.ToDictionary(a => a.IdentityKey, StringComparer.OrdinalIgnoreCase);

                    rt.Traffic.PollOnce();
                    var afterPoll = rt.State.GetSnapshot().Apps.ToDictionary(a => a.IdentityKey, StringComparer.OrdinalIgnoreCase);

                    AssertEx.Equal(afterRefresh.Count, afterPoll.Count);
                    foreach (var kv in afterRefresh)
                    {
                        var r = kv.Value;
                        var p = afterPoll[kv.Key];
                        AssertEx.Equal(r.ActiveConnections, p.ActiveConnections, "ActiveConnections 在 Refresh 与 PollOnce 间必须 100% 一致：" + kv.Key);
                        AssertEx.Equal(r.IsMismatched, p.IsMismatched, "IsMismatched 在 Refresh 与 PollOnce 间必须 100% 一致：" + kv.Key);
                        AssertEx.Equal(r.HasLegacyRouteConnection, p.HasLegacyRouteConnection, "HasLegacyRouteConnection 在 Refresh 与 PollOnce 间必须 100% 一致：" + kv.Key);
                        AssertEx.Equal(r.HasObservedConnection, p.HasObservedConnection, "HasObservedConnection 在 Refresh 与 PollOnce 间必须 100% 一致：" + kv.Key);
                        AssertEx.Equal(r.ObservedRouteText, p.ObservedRouteText, "ObservedRouteText 在 Refresh 与 PollOnce 间必须 100% 一致：" + kv.Key);
                    }
                }
            }
            finally { try { Directory.Delete(root, true); } catch (IOException) { } }
        }

        [TestFact]
        public async Task Arch05_RuntimeScheduler_SingleLoopLifecycle_ErrorObservableAndBoundedStop()
        {
            var audit = new MemoryAuditSink();
            using (var sched = new RuntimeScheduler(audit, tickMs: 25))
            {
                AssertEx.Equal(SchedulerLifecyclePhase.Idle, sched.Phase);
                int attempts = 0;
                sched.RegisterJob(
                    "FlakyJob",
                    initialDelay: TimeSpan.Zero,
                    interval: TimeSpan.FromMilliseconds(50),
                    action: ct =>
                    {
                        int n = Interlocked.Increment(ref attempts);
                        if (n <= 2) throw new InvalidOperationException("injected failure #" + n);
                        return Task.CompletedTask;
                    },
                    maxBackoff: TimeSpan.FromMilliseconds(80));

                sched.Start();
                AssertEx.Equal(SchedulerLifecyclePhase.Running, sched.Phase);

                // 等待至少 3 次执行（2 次失败记录审计 + 第 3 次自动恢复）
                var sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < 2000)
                {
                    var tel = sched.GetTelemetrySnapshot().First();
                    if (tel.LastSuccessUtc.HasValue && tel.ConsecutiveFailures == 0 && attempts >= 3) break;
                    await Task.Delay(30);
                }

                var finalTel = sched.GetTelemetrySnapshot().First();
                AssertEx.True(attempts >= 3, "调度器应在异常退避后继续执行并恢复");
                AssertEx.Equal(0, finalTel.ConsecutiveFailures, "恢复成功后连续失败计数必须归零");
                AssertEx.True(finalTel.LastSuccessUtc.HasValue && finalTel.LastFailureUtc.HasValue, "成功与失败时间戳均必须可观测");
                AssertEx.True(audit.Entries.Any(e => e.Category == "SCHED_ERR" && e.Message.Contains("injected failure")), "后台任务异常绝不可静默吞掉，必须写入审计日志");
                AssertEx.True(audit.Entries.Any(e => e.Category == "SCHED" && e.Message.Contains("恢复正常")), "任务从异常恢复时应记录恢复事件");

                await sched.StopAsync(1000);
                AssertEx.Equal(SchedulerLifecyclePhase.Stopped, sched.Phase);
                int snapAfterStop = Volatile.Read(ref attempts);
                await Task.Delay(150);
                AssertEx.Equal(snapAfterStop, Volatile.Read(ref attempts), "StopAsync 后后台循环必须彻底停止，零残留执行");
            }
        }

        [TestFact]
        public void Arch06_EmbeddedUiRendererAndCarrierPeer_NotElevatedToBannerConflict_WhileRealDualAgentCliStillAlerts()
        {
            const string webView2 = @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\142.0\msedgewebview2.exe";
            const string sharedNode = @"C:\Program Files\nodejs\node.exe";

            var procs = new List<ProcessSnapshot>
            {
                // 场景 A：Tauri 软件 cc-switch.exe 与代理载体 clash-verge.exe、孤儿 msedgewebview2.exe 同用系统 WebView2
                new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "cc-switch.exe", FullPath = @"D:\Apps\CCSwitch\cc-switch.exe" },
                new ProcessSnapshot { Pid = 11, ParentPid = 10, Exe = "msedgewebview2.exe", FullPath = webView2 },
                new ProcessSnapshot { Pid = 20, ParentPid = 1, Exe = "clash-verge.exe", FullPath = @"D:\Clash Verge\clash-verge.exe" },
                new ProcessSnapshot { Pid = 21, ParentPid = 20, Exe = "msedgewebview2.exe", FullPath = webView2 },
                new ProcessSnapshot { Pid = 30, ParentPid = 9999, Exe = "msedgewebview2.exe", FullPath = webView2 }, // 父进程已退出的孤儿 WebView2

                // 场景 B 对照：两个真实业务 Agent（agent-a 代理、agent-b 直连）共用公共 node.exe
                new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "agent-a.exe", FullPath = @"D:\Agents\A\agent-a.exe" },
                new ProcessSnapshot { Pid = 101, ParentPid = 100, Exe = "node.exe", FullPath = sharedNode },
                new ProcessSnapshot { Pid = 200, ParentPid = 1, Exe = "agent-b.exe", FullPath = @"D:\Agents\B\agent-b.exe" },
                new ProcessSnapshot { Pid = 201, ParentPid = 200, Exe = "node.exe", FullPath = sharedNode }
            };
            var rules = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "cc-switch.exe", Channel = RouteChannel.PrimaryProxy },
                new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy }
            };

            var exp = ProcessTreeRouter.ExpandRulesWithProcessTree(rules, procs, null, null);

            // 1. 安全红线不变：WebView2 与公共 node.exe 均不被抢占写入规则
            AssertEx.False(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("msedgewebview2", StringComparison.OrdinalIgnoreCase) >= 0));
            AssertEx.False(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("nodejs", StringComparison.OrdinalIgnoreCase) >= 0));

            // 2. WebView2 归类为 EmbeddedUiRenderer，冲突方排除自指 msedgewebview2.exe 与代理载体 clash-verge.exe，不升格为首页黄框且不生成荒谬的 CLI 启动命令
            var wvWarn = exp.SharedRuntimeWarnings.FirstOrDefault(w => w.OwnerExe.Equals("cc-switch.exe", StringComparison.OrdinalIgnoreCase));
            AssertEx.True(wvWarn != null);
            AssertEx.Equal(SharedRuntimeKind.EmbeddedUiRenderer, wvWarn.Kind);
            AssertEx.Equal(0, wvWarn.ConflictingApps.Count, "代理载体 clash-verge.exe 与孤儿自指 msedgewebview2.exe 绝不可被算为冲突业务应用");
            AssertEx.Equal("", wvWarn.StandaloneLaunchHint, "嵌入式 UI 渲染组件绝不可生成命令行独立启动命令");
            AssertEx.False(wvWarn.RequiresBannerAlert, "纯系统共享 UI 渲染组件绝不可在首页弹出大黄框");

            // 3. 真实双业务 Agent 共用公共 node.exe 依然精确告警（绝不漏报！）
            var nodeWarn = exp.SharedRuntimeWarnings.FirstOrDefault(w => w.OwnerExe.Equals("agent-a.exe", StringComparison.OrdinalIgnoreCase));
            AssertEx.True(nodeWarn != null);
            AssertEx.Equal(SharedRuntimeKind.CliOrServiceRuntime, nodeWarn.Kind);
            AssertEx.True(nodeWarn.ConflictingApps.Contains("agent-b.exe", StringComparer.OrdinalIgnoreCase));
            AssertEx.True(nodeWarn.RequiresBannerAlert, "真实双业务 Agent 共用公共 node.exe 必须在首页明确提醒");
        }

        [TestFact]
        public async Task Arch07_UniversalAppDiscovery_VersionRootMerging_DaemonFiltering_AndLiveHotDiscovery()
        {
            // 1. 纯二进制 [MS-SHLLINK] .lnk 解析：跨盘符 Unicode 路径 + 命令行参数提取（零 COM 依赖）
            byte[] syntheticLnk = BuildSyntheticUnicodeLnk(@"E:\CustomApps\MyBrowser\browser.exe", "--processStart RealApp.exe");
            string parsedTarget, parsedArgs;
            AssertEx.True(WindowsAppDiscovery.TryParseShortcutBytes(syntheticLnk, @"C:\StartMenu", out parsedTarget, out parsedArgs), "纯二进制 .lnk 解析器必须成功解析标准 MS-SHLLINK");
            AssertEx.Equal(@"E:\CustomApps\MyBrowser\browser.exe", parsedTarget);
            AssertEx.Equal("--processStart RealApp.exe", parsedArgs);

            // 2. 同安装根多版本启动器合并 vs 异目录同名工具独立拆分
            AssertEx.Equal(@"D:\Quark", ProcessTreeRouter.ResolveLogicalInstallRoot(@"D:\Quark\quark.exe"));
            AssertEx.Equal(@"D:\Quark", ProcessTreeRouter.ResolveLogicalInstallRoot(@"D:\Quark\7.2.2.1003\quark.exe"));
            AssertEx.Equal(@"D:\WPS Office", ProcessTreeRouter.ResolveLogicalInstallRoot(@"D:\WPS Office\12.1.0.19302\office6\wps.exe"));
            AssertEx.True(
                !string.Equals(
                    ProcessTreeRouter.ResolveLogicalInstallRoot(@"D:\DirA\tool.exe"),
                    ProcessTreeRouter.ResolveLogicalInstallRoot(@"D:\DirB\tool.exe"),
                    StringComparison.OrdinalIgnoreCase),
                "不同独立安装根下的同名程序必须保持独立逻辑根");

            string resolvedRoot;
            bool okRoot = ProcessTreeRouter.TryResolveExclusiveRoot(
                @"D:\AnyApp\7.2.2.1003\anyapp.exe", "anyapp.exe", RouteChannel.PrimaryProxy,
                null, dir => new[] { "anyapp.exe", "new_anyapp.exe", "new_anyapp_proxy.exe", "anyapp_helper.exe", "unins000.exe" }, null, out resolvedRoot);
            AssertEx.True(okRoot, "版本号子目录主进程（即使根目录含 Chromium 热更新占位文件 new_*.exe）应能向上覆盖到软件逻辑安装根");
            AssertEx.Equal(@"D:\AnyApp", resolvedRoot);

            // 3. AppCatalog 通用展示名、别名、同安装根启动器映射、多版本不拆行、OS 后台守护去噪
            var descriptors = new Dictionary<string, InstalledAppDescriptor>(StringComparer.OrdinalIgnoreCase)
            {
                ["anyapp.exe"] = new InstalledAppDescriptor
                {
                    Exe = "anyapp.exe",
                    FullPath = @"D:\AnyApp\anyapp.exe",
                    DisplayName = "示例中文浏览器",
                    Aliases = new List<string> { "示例中文浏览器", "AnyBrowser" }
                },
                ["suitelauncher.exe"] = new InstalledAppDescriptor
                {
                    Exe = "suitelauncher.exe",
                    FullPath = @"E:\MySuite\suitelauncher.exe",
                    DisplayName = "中文客户端套件",
                    Aliases = new List<string> { "中文客户端套件" }
                }
            };
            var initialProcs = new List<ProcessSnapshot>
            {
                // 同安装根双版本（启动器 + 版本子目录）
                new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "anyapp.exe", FullPath = @"D:\AnyApp\anyapp.exe", SessionId = 1, IsCurrentUserSession = true },
                new ProcessSnapshot { Pid = 101, ParentPid = 100, Exe = "anyapp.exe", FullPath = @"D:\AnyApp\7.2.2.1003\anyapp.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true, WindowTitle = "示例中文浏览器 - 主页" },
                // 启动器退出后由同安装根下的真实业务进程弹窗
                new ProcessSnapshot { Pid = 110, ParentPid = 1, Exe = "suiteclient.exe", FullPath = @"E:\MySuite\bin\suiteclient.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true, WindowTitle = "套件主界面" },
                // 异目录同名工具（应拆 2 行）
                new ProcessSnapshot { Pid = 120, ParentPid = 1, Exe = "tool.exe", FullPath = @"D:\DirA\tool.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true, WindowTitle = "Tool A" },
                new ProcessSnapshot { Pid = 121, ParentPid = 1, Exe = "tool.exe", FullPath = @"D:\DirB\tool.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true, WindowTitle = "Tool B" },
                // 无窗口、未注册、无活跃连接的各品牌/系统后台守护进程（应自动过滤，零品牌硬编码）
                new ProcessSnapshot { Pid = 200, ParentPid = 1, Exe = "oemcommandbackground.exe", FullPath = @"C:\Program Files\WindowsApps\SomeVendor.App_1.0\oemcommandbackground.exe", SessionId = 1, IsCurrentUserSession = true },
                new ProcessSnapshot { Pid = 201, ParentPid = 1, Exe = "vendorhardwaremonitor.exe", FullPath = @"C:\ProgramData\Vendor\vendorhardwaremonitor.exe", SessionId = 1, IsCurrentUserSession = true },
                new ProcessSnapshot { Pid = 202, ParentPid = 1, Exe = "someupdateservice.exe", FullPath = @"C:\Program Files\SomeVendor\someupdateservice.exe", SessionId = 1, IsCurrentUserSession = true },
                // 零快捷方式零注册表的全新绿色软件，只要打开了可见窗口，必须 100% 出现！
                new ProcessSnapshot { Pid = 300, ParentPid = 1, Exe = "greenapp.exe", FullPath = @"F:\Portable\GreenApp\greenapp.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true, WindowTitle = "绿色工具窗口" }
            };

            var view = AppCatalog.BuildAppViewList(
                new List<AppRouteRule>(), initialProcs, null, null, new List<LiveConnectionItem>(), null, null,
                descriptors, path => path.IndexOf("greenapp.exe", StringComparison.OrdinalIgnoreCase) >= 0 ? "绿色便携工具" : "");

            var anyRows = view.Where(a => a.Exe.Equals("anyapp.exe", StringComparison.OrdinalIgnoreCase)).ToList();
            AssertEx.Equal(1, anyRows.Count, "同安装根多版本启动器绝不能拆成两行");
            AssertEx.Equal("示例中文浏览器", anyRows[0].DisplayName);
            AssertEx.True(anyRows[0].Running && anyRows[0].HasVisibleWindow);
            AssertEx.True(anyRows[0].SearchAliases.Any(x => x.Contains("AnyBrowser")), "搜索别名必须包含注册别名");

            var suiteClientRow = view.FirstOrDefault(a => a.Exe.Equals("suiteclient.exe", StringComparison.OrdinalIgnoreCase));
            AssertEx.True(suiteClientRow != null, "同安装根下运行中的真实业务进程必须出现");
            AssertEx.Equal("中文客户端套件", suiteClientRow.DisplayName, "当安装根唯一对应一款已注册软件时，应自动承接软件中文名");

            var toolRows = view.Where(a => a.Exe.Equals("tool.exe", StringComparison.OrdinalIgnoreCase)).ToList();
            AssertEx.Equal(2, toolRows.Count, "不同独立安装根的同名工具必须拆成 2 行独立控制");

            var greenRow = view.FirstOrDefault(a => a.Exe.Equals("greenapp.exe", StringComparison.OrdinalIgnoreCase));
            AssertEx.True(greenRow != null && greenRow.HasVisibleWindow, "零快捷方式绿色软件只要有可见窗口必须出现");
            AssertEx.Equal("绿色便携工具", greenRow.DisplayName, "无注册记录的绿色软件应自动回退到 PE 产品名");
            AssertEx.True(greenRow.SearchAliases.Contains("绿色工具窗口"), "可见窗口标题应汇入搜索别名");

            AssertEx.False(view.Any(a => a.Exe.Equals("oemcommandbackground.exe", StringComparison.OrdinalIgnoreCase)), "无窗口未注册的 WindowsApps 后台代理应被自动滤除");
            AssertEx.False(view.Any(a => a.Exe.Equals("vendorhardwaremonitor.exe", StringComparison.OrdinalIgnoreCase)), "无窗口未注册的 ProgramData 后台守护应被自动滤除");
            AssertEx.False(view.Any(a => a.Exe.Equals("someupdateservice.exe", StringComparison.OrdinalIgnoreCase)), "无窗口未注册的服务后缀守护进程应被自动滤除");

            // 4. 运行时实时热发现：面板打开后用户再启动任意新软件，无需重开/手动刷新即可自动出现且稳态 0 重复更新
            string root = Path.Combine(Path.GetTempPath(), "pp_arch07_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                string cfgPath = Path.Combine(root, "clash-config.yaml");
                File.WriteAllText(cfgPath, "mode: rule\nproxies:\n  - { name: JP-01, type: ss, server: 1.1.1.1, port: 443 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [JP-01] }\nrules:\n  - MATCH,Proxy\n", new UTF8Encoding(false));
                var red = new LogRedactor();
                var audit = new MemoryAuditSink();
                var store = new FileConfigStore(root, red, audit);
                var scanner = new FakeArchScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "existing.exe", FullPath = @"D:\Existing\existing.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true, WindowTitle = "Existing" }
                    },
                    Descriptors = new Dictionary<string, InstalledAppDescriptor>(StringComparer.OrdinalIgnoreCase)
                };
                var kernel = new FakeArchKernel(cfgPath, "Proxy");

                using (var rt = new ProxyPickerRuntime(kernel, store, scanner, new NoopArchActivator(), new NoopArchAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    AssertEx.False(rt.State.GetSnapshot().Apps.Any(a => a.Exe.Equals("newopened.exe", StringComparison.OrdinalIgnoreCase)));
                    AssertEx.False(rt.SyncLiveAppsIfProcessesChanged(), "进程未变化时应 0 更新（避免无谓 UI 重绘）");

                    // 模拟用户中途打开了一个全新的任意盘软件
                    scanner.Processes.Add(new ProcessSnapshot
                    {
                        Pid = 888,
                        ParentPid = 1,
                        Exe = "newopened.exe",
                        FullPath = @"G:\FreshApps\NewOpened\newopened.exe",
                        SessionId = 1,
                        IsCurrentUserSession = true,
                        HasVisibleWindow = true,
                        WindowTitle = "新打开的软件"
                    });

                    AssertEx.True(rt.SyncLiveAppsIfProcessesChanged(), "新打开桌面软件后必须立即感知并刷新列表");
                    var newlyFound = rt.State.GetSnapshot().Apps.FirstOrDefault(a => a.Exe.Equals("newopened.exe", StringComparison.OrdinalIgnoreCase));
                    AssertEx.True(newlyFound != null && newlyFound.Running && newlyFound.HasVisibleWindow, "新打开的软件必须立即出现在 s.Apps 中且标记正在运行");
                    AssertEx.False(rt.SyncLiveAppsIfProcessesChanged(), "刷新后再次检查若无变化必须保持稳态返回 false");
                }
            }
            finally { try { Directory.Delete(root, true); } catch (IOException) { } }
        }

        [TestFact]
        public async Task Arch08_RedTeamHardening_ZeroReloadStorm_NoTerminalHijack_Hysteresis_AndPathHygiene()
        {
            // 1. 跨终端子进程隔离：IDE 终端里跑测试/临时工具/启动独立浏览器绝不被劫持进 IDE 规则或污染 LearnedRuntimePaths
            var procs = new List<ProcessSnapshot>
            {
                new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "antigravity.exe", FullPath = @"C:\Apps\antigravity\Antigravity.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true },
                new ProcessSnapshot { Pid = 101, ParentPid = 100, Exe = "language_server.exe", FullPath = @"C:\Apps\antigravity\resources\bin\language_server.exe", SessionId = 1, IsCurrentUserSession = true },
                new ProcessSnapshot { Pid = 102, ParentPid = 100, Exe = "powershell.exe", FullPath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", SessionId = 1, IsCurrentUserSession = true },
                // (a) 终端编译/单元测试产物 -> 绝不劫持
                new ProcessSnapshot { Pid = 103, ParentPid = 102, Exe = "ProxyPicker.Tests.exe", FullPath = @"I:\Proj\bin\Release\net48\ProxyPicker.Tests.exe", SessionId = 1, IsCurrentUserSession = true },
                // (b) 终端中拉起的独立可见窗口软件 -> 绝不劫持
                new ProcessSnapshot { Pid = 104, ParentPid = 102, Exe = "quark.exe", FullPath = @"D:\Quark\quark.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true, WindowTitle = "夸克" },
                // (c) 终端中运行的无关外部 CLI 烧录工具 -> 绝不劫持
                new ProcessSnapshot { Pid = 105, ParentPid = 102, Exe = "flash_mcu.exe", FullPath = @"E:\EmbedTools\flash_mcu.exe", SessionId = 1, IsCurrentUserSession = true },
                // (d) 合法跨包 MSIX 专属运行时（即便经过命令壳）-> 必须精准覆盖！
                new ProcessSnapshot { Pid = 106, ParentPid = 102, Exe = "node.exe", FullPath = @"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime_2.0_x64__abc\node.exe", SessionId = 1, IsCurrentUserSession = true, PackageFamilyName = "OpenAI.CodexPrimaryRuntime_abc" }
            };
            var rules = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "antigravity.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" }
            };
            // 故意注入一条历史残留污染项，验证不会再生成僵尸规则
            var dirtyLearned = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["antigravity.exe"] = new List<string> { @"I:\Old\bin\Release\net48\ProxyPicker.Tests.exe" }
            };

            var exp = ProcessTreeRouter.ExpandRulesWithProcessTree(rules, procs, null, dirtyLearned);
            AssertEx.False(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("ProxyPicker", StringComparison.OrdinalIgnoreCase) >= 0), "测试运行器绝不可生成规则");
            AssertEx.False(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("Quark", StringComparison.OrdinalIgnoreCase) >= 0), "终端拉起的独立桌面软件绝不可被父 IDE 劫持");
            AssertEx.False(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("flash_mcu", StringComparison.OrdinalIgnoreCase) >= 0), "终端运行的外部工具绝不可被永久固化为 IDE 组件");
            AssertEx.True(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("CodexPrimaryRuntime", StringComparison.OrdinalIgnoreCase) >= 0), "合法 MSIX 专属运行时包必须继续精准覆盖");

            // 2. 彻底根除每 2 秒无限重推风暴 + 自动清理历史污染项 + KnownAppPaths 防膨胀
            string root = Path.Combine(Path.GetTempPath(), "pp_arch08_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                string cfgPath = Path.Combine(root, "clash-config.yaml");
                File.WriteAllText(cfgPath,
                    "mode: rule\nproxies:\n  - { name: JP-01, type: ss, server: 1.1.1.1, port: 443 }\n  - { name: JP-02, type: ss, server: 1.1.1.2, port: 443 }\nproxy-groups:\n  - { name: Proxy, type: select, proxies: [JP-01, JP-02] }\nrules:\n  - MATCH,Proxy\n",
                    new UTF8Encoding(false));
                var red = new LogRedactor();
                var audit = new MemoryAuditSink();
                var store = new FileConfigStore(root, red, audit);
                string err;
                var initSettings = new AppSettingsData { Mode = SplitMode.Whitelist };
                initSettings.KnownAppPaths["un_a.exe"] = @"C:\Users\demo\AppData\Local\Temp\~nsu.tmp\Un_A.exe";
                initSettings.LearnedRuntimePaths["chatgpt.exe"] = new List<string> { @"I:\Old\bin\Release\net48\Legacy.Tests.exe" };
                store.SaveSettings(initSettings, out err);
                store.SaveRules(new List<AppRouteRule> { new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.PrimaryProxy } }, out err);
                store.SaveVault(new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = true, Host = "198.51.100.9", Port = 1080, HopMode = StaticHopMode.Auto, AutoBestHopNode = "JP-01" }
                    }
                }, out err);

                var scanner = new FakeArchScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "chatgpt.exe", FullPath = @"C:\Program Files\WindowsApps\OpenAI.Codex_1.0\app\ChatGPT.exe", SessionId = 1, IsCurrentUserSession = true, HasVisibleWindow = true },
                        new ProcessSnapshot { Pid = 11, ParentPid = 1, Exe = "un_b.exe", FullPath = @"C:\Users\demo\AppData\Local\Temp\~nsu.tmp\Un_B.exe", SessionId = 1, IsCurrentUserSession = true },
                        new ProcessSnapshot { Pid = 12, ParentPid = 1, Exe = "bgdaemon.exe", FullPath = @"C:\Program Files\Vendor\bgdaemon.exe", SessionId = 1, IsCurrentUserSession = true }
                    }
                };
                var kernel = new FakeArchKernel(cfgPath, "Proxy");
                kernel.ProxyDelayOverrides["JP-01"] = 55;
                kernel.ProxyDelayOverrides["JP-02"] = 52; // 仅比当前跳板快 3ms，不应抖动切跳板！

                using (var rt = new ProxyPickerRuntime(kernel, store, scanner, new NoopArchActivator(), new NoopArchAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    int putsAfterBoot = kernel.PutConfigCount;

                    // 历史临时路径与僵尸测试路径必须被自动清理，无窗口临时进程绝不污染 KnownAppPaths
                    var cleaned = store.LoadSettings();
                    AssertEx.False(cleaned.KnownAppPaths.ContainsKey("un_a.exe"), "历史 Temp 临时卸载器应自动瘦身清理");
                    AssertEx.False(cleaned.KnownAppPaths.ContainsKey("un_b.exe"), "新出现的 Temp 临时卸载器绝不可写入 KnownAppPaths");
                    AssertEx.False(cleaned.KnownAppPaths.ContainsKey("bgdaemon.exe"), "未配置且无窗口的后台进程绝不可污染 KnownAppPaths");
                    AssertEx.False(cleaned.LearnedRuntimePaths.ContainsKey("chatgpt.exe"), "历史僵尸 *.Tests.exe 必须被自动清理");

                    // 模拟 ChatGPT 新启动了专属 MSIX 运行时包：首次巡检应补推 1 次，随后 5 轮巡检必须 0 次重推（彻底终结每 2 秒重推风暴！）
                    scanner.Processes.Add(new ProcessSnapshot
                    {
                        Pid = 20,
                        ParentPid = 10,
                        Exe = "node.exe",
                        FullPath = @"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime_2.0\node.exe",
                        SessionId = 1,
                        IsCurrentUserSession = true,
                        PackageFamilyName = "OpenAI.CodexPrimaryRuntime_abc"
                    });
                    bool expandedOnce = await rt.Routing.CheckAndRecoverOrExpandAsync();
                    AssertEx.True(expandedOnce, "新专属运行时出现时应准确补推一次");
                    AssertEx.Equal(putsAfterBoot + 1, kernel.PutConfigCount);

                    // 关键回归验证：连续 5 轮巡检 + 即使该进程退出，均必须是 0 次额外重推！
                    for (int i = 0; i < 3; i++)
                        AssertEx.False(await rt.Routing.CheckAndRecoverOrExpandAsync(), "已补齐且内存与磁盘同步后绝不可反复重推（第 " + (i + 1) + " 轮）");
                    scanner.Processes.RemoveAll(p => p.Pid == 20);
                    for (int i = 0; i < 2; i++)
                        AssertEx.False(await rt.Routing.CheckAndRecoverOrExpandAsync(), "专属运行时退出后历史记忆与当前快照一致，绝不可触发重推风暴");
                    AssertEx.Equal(putsAfterBoot + 1, kernel.PutConfigCount, "全过程除真正增量那 1 次外必须严格 0 次冗余 PUT");

                    // 3. 固定 IP 自动跳板滞回防抖：JP-01(55ms) vs JP-02(52ms) 仅差 3ms，自动巡检应保持稳态 0 切换；
                    // 当 JP-02 变成 15ms（快 >=35ms 且降幅 >=25%）时才真正切换！
                    rt.UpdateSettings(s => s.AutoFailoverEnabled = true);
                    int swBefore = kernel.SwitchGroupCount;
                    bool jitterSwitched = await rt.StaticTunnel.OptimizeAutoHopAsync("default", default, isAutomatic: true, onlyOnDeadHop: false);
                    AssertEx.False(jitterSwitched, "当前跳板健康(55ms)且新节点仅快 3ms 时，滞回防抖必须阻止无谓切换与写盘");
                    AssertEx.Equal(swBefore, kernel.SwitchGroupCount);

                    kernel.ProxyDelayOverrides["JP-02"] = 15;
                    bool realBetterSwitched = await rt.StaticTunnel.OptimizeAutoHopAsync("default", default, isAutomatic: true, onlyOnDeadHop: false);
                    AssertEx.True(realBetterSwitched, "新节点显著更快(55ms -> 15ms)时应平滑切换至更优跳板");
                    AssertEx.Equal("JP-02", store.LoadVault().FindById("default").AutoBestHopNode);
                }
            }
            finally { try { Directory.Delete(root, true); } catch (IOException) { } }
        }

        static byte[] BuildSyntheticUnicodeLnk(string targetUnicodePath, string arguments)
        {
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.Unicode))
            {
                // ShellLinkHeader (76 bytes = 0x4C)
                bw.Write((uint)0x4C);                 // HeaderSize
                bw.Write(new byte[16]);               // LinkCLSID
                uint flags = 0x02 | 0x20 | 0x80;      // HasLinkInfo | HasArguments | IsUnicode
                bw.Write(flags);                      // LinkFlags (offset 0x14)
                bw.Write(new byte[0x4C - 0x18]);      // Rest of header

                // LinkInfo with Unicode LocalBasePath
                byte[] uniPathBytes = Encoding.Unicode.GetBytes(targetUnicodePath + "\0");
                byte[] emptyUni = new byte[] { 0, 0 };
                uint linkInfoHeaderSize = 0x24;
                uint localBasePathOffUni = linkInfoHeaderSize;
                uint commonSuffixOffUni = linkInfoHeaderSize + (uint)uniPathBytes.Length;
                uint linkInfoSize = commonSuffixOffUni + (uint)emptyUni.Length;

                bw.Write(linkInfoSize);               // +0x00 LinkInfoSize
                bw.Write(linkInfoHeaderSize);         // +0x04 LinkInfoHeaderSize (>= 0x24)
                bw.Write((uint)0x01);                 // +0x08 LinkInfoFlags (VolumeIDAndLocalBasePath)
                bw.Write((uint)0);                    // +0x0C VolumeIDOffset
                bw.Write((uint)0);                    // +0x10 LocalBasePathOffset (ANSI)
                bw.Write((uint)0);                    // +0x14 CommonNetworkRelativeLinkOffset
                bw.Write((uint)0);                    // +0x18 CommonPathSuffixOffset (ANSI)
                bw.Write(localBasePathOffUni);        // +0x1C LocalBasePathOffsetUnicode
                bw.Write(commonSuffixOffUni);         // +0x20 CommonPathSuffixOffsetUnicode
                bw.Write(uniPathBytes);
                bw.Write(emptyUni);

                // StringData: COMMAND_LINE_ARGUMENTS (Counted Unicode String)
                bw.Write((ushort)arguments.Length);
                bw.Write(Encoding.Unicode.GetBytes(arguments));
                return ms.ToArray();
            }
        }

        sealed class MemoryAuditSink : IAuditSink
        {
            public List<AuditEntry> Entries { get; } = new List<AuditEntry>();
            public void Record(string category, string message) { lock (Entries) Entries.Add(new AuditEntry { Category = category, Message = message }); }
            public void RecordError(Exception ex, string context) { Record("ERROR", context + ": " + ex.Message); }
            public List<AuditEntry> ReadRecent(int maxCount = 200) { lock (Entries) return Entries.ToList(); }
        }

        sealed class FakeArchScanner : IProcessTreeScanner, IInstalledAppMetadataProvider
        {
            public List<ProcessSnapshot> Processes { get; set; } = new List<ProcessSnapshot>();
            public Dictionary<string, InstalledAppDescriptor> Descriptors { get; set; } = new Dictionary<string, InstalledAppDescriptor>(StringComparer.OrdinalIgnoreCase);
            public List<ProcessSnapshot> CaptureProcessTree() => Processes.ToList();
            public Dictionary<string, string> ScanInstalledApps() => Descriptors.ToDictionary(kv => kv.Key, kv => kv.Value.FullPath, StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, InstalledAppDescriptor> ScanInstalledAppDescriptors(bool forceRefresh = false) => new Dictionary<string, InstalledAppDescriptor>(Descriptors, StringComparer.OrdinalIgnoreCase);
            public string TryGetPeFriendlyName(string exeFullPath) => "";
            public bool IsProcessRunning(string exeName) => false;
            public List<int> GetProcessIdsByName(string exeName) => new List<int>();
        }

        sealed class NoopArchActivator : IWindowActivator
        {
            public bool ActivateRunningProcessWindow(string exeName, string exePath = "") => true;
            public bool LaunchProcess(string exePath, string args = "", string workingDir = "") => true;
        }

        sealed class NoopArchAutostart : IAutostartStore
        {
            public bool IsMainAutostartEnabled() => false;
            public bool SetMainAutostart(bool enable, string exePath) => true;
            public bool IsCompanionWatcherEnabled() => false;
            public bool SetCompanionWatcher(bool enable, string exePath) => true;
            public bool IsCompanionWatcherRunning() => false;
            public bool EnsureCompanionWatcherRunning(string exePath) => true;
            public void StopCompanionWatcher() { }
        }

        sealed class FakeArchKernel : IMihomoClient
        {
            readonly string _cfgPath;
            readonly string _group;
            readonly Dictionary<string, string> _groupNow = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            List<object> _dynamicRules;

            public int PutConfigCount { get; private set; }
            public int SwitchGroupCount { get; private set; }
            public Dictionary<string, int> ProxyDelayOverrides { get; } = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            public List<LiveConnectionItem> Connections { get; } = new List<LiveConnectionItem>();
            public ClientEnvironment CurrentEnvironment { get; }

            public FakeArchKernel(string cfgPath, string group)
            {
                _cfgPath = cfgPath;
                _group = group;
                _groupNow[group] = "JP-A";
                _groupNow[StaticChannelProfile.DefaultHopGroupName] = "JP-01";
                CurrentEnvironment = new ClientEnvironment { ClientName = "FakeArch", ConfigPath = cfgPath, ControllerUrl = "http://127.0.0.1:19097" };
            }

            public ClientEnvironment RefreshEnvironment(bool force = false) => CurrentEnvironment;

            public MihomoWriteResult PutConfigPayload(string yamlPayload, int timeoutMs = 8000, CancellationToken ct = default)
            {
                PutConfigCount++;
                var parsed = new List<object>();
                var doc = YamlAst.Parse(yamlPayload ?? "");
                var rulesSeq = doc.Root?.GetSequence("rules");
                if (rulesSeq != null)
                {
                    foreach (var item in rulesSeq.Items)
                    {
                        var sc = item as YamlScalarNode;
                        string raw = (sc?.Value ?? "").Trim();
                        if (raw.Length == 0) continue;
                        int firstComma = raw.IndexOf(',');
                        if (firstComma <= 0) continue;
                        string type = raw.Substring(0, firstComma).Trim();
                        string rest = raw.Substring(firstComma + 1).Trim();
                        if (type.Equals("MATCH", StringComparison.OrdinalIgnoreCase))
                        {
                            parsed.Add(new Dictionary<string, object> { ["type"] = "Match", ["payload"] = "", ["proxy"] = rest });
                            continue;
                        }
                        int lastComma = rest.LastIndexOf(',');
                        if (lastComma <= 0) continue;
                        string payload = rest.Substring(0, lastComma).Trim();
                        string proxy = rest.Substring(lastComma + 1).Trim();
                        if (proxy.Equals("no-resolve", StringComparison.OrdinalIgnoreCase))
                        {
                            int prevComma = payload.LastIndexOf(',');
                            if (prevComma > 0)
                            {
                                proxy = payload.Substring(prevComma + 1).Trim();
                                payload = payload.Substring(0, prevComma).Trim();
                            }
                        }
                        parsed.Add(new Dictionary<string, object> { ["type"] = type, ["payload"] = payload, ["proxy"] = proxy });
                    }
                }
                if (parsed.Count > 0) _dynamicRules = parsed;
                return new MihomoWriteResult { Ok = true, StatusCode = 204 };
            }

            public MihomoWriteResult SwitchProxyGroup(string groupName, string targetName, int timeoutMs = 4000, CancellationToken ct = default)
            {
                SwitchGroupCount++;
                if (!string.IsNullOrWhiteSpace(groupName)) _groupNow[groupName] = targetName ?? "";
                return new MihomoWriteResult { Ok = true, StatusCode = 204 };
            }

            public MihomoWriteResult UnfixProxyGroup(string groupName, int timeoutMs = 4000, CancellationToken ct = default) => new MihomoWriteResult { Ok = true, StatusCode = 204 };
            public MihomoWriteResult PatchMode(string mode, int timeoutMs = 4000, CancellationToken ct = default) => new MihomoWriteResult { Ok = true, StatusCode = 204 };
            public MihomoWriteResult CloseConnection(string connectionId, int timeoutMs = 2500, CancellationToken ct = default) => new MihomoWriteResult { Ok = true, StatusCode = 204 };

            public ServiceProbeResult ProbeProxyDelay(string proxyName, ConnectivityProbeTarget target, int timeoutMs = 5000, CancellationToken ct = default)
            {
                int ms;
                if (!string.IsNullOrEmpty(proxyName) && ProxyDelayOverrides.TryGetValue(proxyName, out ms))
                    return new ServiceProbeResult { Reachable = ms > 0, Status = ms > 0 ? ServiceProbeStatus.Reachable : ServiceProbeStatus.TimeoutOrUnreachable, DelayMs = ms };
                return new ServiceProbeResult { Reachable = true, Status = ServiceProbeStatus.Reachable, DelayMs = 80 };
            }

            public MihomoJsonResult GetJson(string path, int timeoutMs = 3500, CancellationToken ct = default)
            {
                if (path == "/version") return new MihomoJsonResult { Ok = true, StatusCode = 200, Data = new Dictionary<string, object> { ["version"] = "v1.19.33" } };
                if (path == "/configs") return new MihomoJsonResult { Ok = true, StatusCode = 200, Data = new Dictionary<string, object> { ["mode"] = "rule", ["find-process-mode"] = "always" } };
                if (path == "/proxies")
                {
                    string mainNow = _groupNow.ContainsKey(_group) ? _groupNow[_group] : "JP-A";
                    string hopNow = _groupNow.ContainsKey(StaticChannelProfile.DefaultHopGroupName) ? _groupNow[StaticChannelProfile.DefaultHopGroupName] : "JP-01";
                    var proxies = new Dictionary<string, object>
                    {
                        [_group] = new Dictionary<string, object> { ["type"] = "Selector", ["now"] = mainNow, ["all"] = new object[] { "JP-A", "JP-01", "JP-02", "DIRECT" } },
                        ["JP-A"] = new Dictionary<string, object> { ["type"] = "Shadowsocks" },
                        ["JP-01"] = new Dictionary<string, object> { ["type"] = "Shadowsocks" },
                        ["JP-02"] = new Dictionary<string, object> { ["type"] = "Shadowsocks" },
                        [StaticChannelProfile.DefaultProxyName] = new Dictionary<string, object> { ["type"] = "Socks5" },
                        [StaticChannelProfile.DefaultHopGroupName] = new Dictionary<string, object> { ["type"] = "Selector", ["now"] = hopNow, ["all"] = new object[] { "JP-01", "JP-02" } }
                    };
                    return new MihomoJsonResult { Ok = true, StatusCode = 200, Data = new Dictionary<string, object> { ["proxies"] = proxies } };
                }
                if (path == "/rules")
                {
                    var rulesArr = _dynamicRules != null ? _dynamicRules.ToArray() : new object[]
                    {
                        new Dictionary<string, object> { ["type"] = "Domain", ["payload"] = MihomoConfigPatcher.MemorySentinelDomain, ["proxy"] = "DIRECT" },
                        new Dictionary<string, object> { ["type"] = "AND", ["payload"] = "((Network,udp) && (ProcessName,antigravity.exe))", ["proxy"] = "REJECT" },
                        new Dictionary<string, object> { ["type"] = "ProcessName", ["payload"] = "antigravity.exe", ["proxy"] = StaticChannelProfile.DefaultProxyName },
                        new Dictionary<string, object> { ["type"] = "ProcessPathRegex", ["payload"] = ProcessTreeRouter.ExactFileRegexFor(@"D:\Dir1\tool.exe"), ["proxy"] = _group },
                        new Dictionary<string, object> { ["type"] = "Match", ["payload"] = "", ["proxy"] = "DIRECT" }
                    };
                    return new MihomoJsonResult { Ok = true, StatusCode = 200, Data = new Dictionary<string, object> { ["rules"] = rulesArr } };
                }
                if (path == "/connections")
                {
                    var arr = Connections.Select(c => (object)new Dictionary<string, object>
                    {
                        ["id"] = c.Id,
                        ["upload"] = c.UploadBytes,
                        ["download"] = c.DownloadBytes,
                        ["rule"] = c.Rule,
                        ["rulePayload"] = c.RulePayload,
                        ["chains"] = c.Chains.Cast<object>().ToArray(),
                        ["metadata"] = new Dictionary<string, object> { ["process"] = c.Process, ["processPath"] = c.ProcessPath, ["host"] = c.Host, ["network"] = c.Network }
                    }).ToArray();
                    return new MihomoJsonResult { Ok = true, StatusCode = 200, Data = new Dictionary<string, object> { ["connections"] = arr } };
                }
                return new MihomoJsonResult { Ok = false, StatusCode = 404 };
            }
        }
    }
}
