using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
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
using static ProxyPicker.Tests.DualAgentLongConnectionHarnessTests;

namespace ProxyPicker.Tests
{
    /// <summary>
    /// T59 固定验收矩阵（G01–G11）与用户一日流程（J01–J08）全项自动化验证套件。
    /// 全程在独立临时目录与模拟内核内隔离执行，零碰本机真实 Clash 与配置。
    /// </summary>
    public sealed class T59MatrixVerificationTests
    {
        /// <summary>包装 IConfigStore 用于注入本地磁盘写入失败或双重回滚失败。</summary>
        sealed class FaultInjectConfigStore : IConfigStore
        {
            readonly IConfigStore _inner;
            public bool FailNextSaveRules { get; set; }
            public bool FailAllSaveRules { get; set; }
            public bool FailNextSaveSettings { get; set; }
            public int SaveRulesCalls { get; private set; }

            public FaultInjectConfigStore(IConfigStore inner) { _inner = inner; }

            public string DataDir => _inner.DataDir;
            public bool HasActiveRoutingIntent => _inner.HasActiveRoutingIntent;
            public bool HasSavedRulesFile => _inner.HasSavedRulesFile;
            public IntentLoadState LastRulesLoadState => _inner.LastRulesLoadState;
            public string LastRulesError => _inner.LastRulesError;
            public SettingsLoadState LastSettingsLoadState => _inner.LastSettingsLoadState;
            public string LastSettingsError => _inner.LastSettingsError;
            public bool LastVaultCorrupted => _inner.LastVaultCorrupted;
            public string LastVaultError => _inner.LastVaultError;
            public AppSettingsData LoadSettings() => _inner.LoadSettings();
            public List<AppRouteRule> LoadRules() => _inner.LoadRules();
            public bool DeleteRules(out string error) => _inner.DeleteRules(out error);
            public StaticChannelVault LoadVault() => _inner.LoadVault();
            public bool SaveVault(StaticChannelVault vault, out string error) => _inner.SaveVault(vault, out error);
            public bool UpdateStaticChannelAtomic(string channelId, Func<StaticChannelProfile, StaticChannelProfile> transform, out string error)
                => _inner.UpdateStaticChannelAtomic(channelId, transform, out error);
            public bool ExportPortableVault(string passphrase, out byte[] encryptedBlob, out string error)
                => _inner.ExportPortableVault(passphrase, out encryptedBlob, out error);
            public bool ImportPortableVault(byte[] encryptedBlob, string passphrase, out string error)
                => _inner.ImportPortableVault(encryptedBlob, passphrase, out error);

            public bool SaveRules(IList<AppRouteRule> rules, out string error)
            {
                SaveRulesCalls++;
                if (FailAllSaveRules || FailNextSaveRules)
                {
                    FailNextSaveRules = false;
                    error = "injected disk write denied (rules)";
                    return false;
                }
                return _inner.SaveRules(rules, out error);
            }

            public bool SaveSettings(AppSettingsData settings, out string error)
            {
                if (FailNextSaveSettings)
                {
                    FailNextSaveSettings = false;
                    error = "injected disk write denied (settings)";
                    return false;
                }
                return _inner.SaveSettings(settings, out error);
            }
        }

        /// <summary>G01 + J01：白名单零勾选重载恢复全直连 + 兼容模式保留原订阅规则 + 暂停态严格边界。</summary>
        [TestFact]
        public async Task G01_J01_WhitelistZeroListReload_CompatibleModePreservesSubRules_AndPauseBoundary()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                // 在原始订阅中加入特定域名走代理与兜底直连，供验证兼容模式
                File.WriteAllText(cfgPath,
                    "mode: rule\n" +
                    "proxies:\n" +
                    "  - { name: \"🇯🇵日本-A(流量)\", type: vless, server: 198.51.100.1, port: 443 }\n" +
                    "proxy-groups:\n" +
                    "  - name: \"🚀 节点选择\"\n    type: select\n    proxies:\n      - \"🇯🇵日本-A(流量)\"\n" +
                    "rules:\n" +
                    "  - \"DOMAIN-SUFFIX,github.com,🚀 节点选择\"\n" +
                    "  - \"MATCH,DIRECT\"\n",
                    new UTF8Encoding(false));

                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 0. T59 R08：全新用户首次打开未点击开启前必须 0 写、不创建账本、保持原订阅规则
                    AssertEx.Equal(0, mihomo.PutCount, "新用户首次打开未操作时内核写入必须为 0");
                    AssertEx.False(store.HasSavedRulesFile, "新用户首次打开未启用前不可自动落盘名单");
                    AssertEx.Equal(RoutingSyncState.Idle, rt.State.GetSnapshot().Kernel.SyncState);

                    // 1. 显式开启空白名单接管后，未选软件连访问 github.com 也必须按白名单兜底直连
                    AssertEx.True((await rt.EnableRoutingNowAsync()).Ok);
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, rt.State.GetSnapshot().Kernel.SyncState);
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("wechat.exe", @"C:\WeChat\wechat.exe", "tcp", "github.com"));

                    // 2. Clash 重载后空白名单自动恢复全直连
                    mihomo.SimulateClashReloadOrRestart();
                    AssertEx.True(await rt.Routing.CheckAndRecoverOrExpandAsync());
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("wechat.exe", @"C:\WeChat\wechat.exe", "tcp", "github.com"));

                    // 3. 切到兼容模式并仅勾 agent-a：agent-a 走代理，未选软件仍服从原订阅规则（github.com 走代理，其余直连）
                    var compRes = await rt.Routing.SaveAndApplyAsync(
                        new List<AppRouteRule> { new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy } },
                        SplitMode.Compat);
                    AssertEx.True(compRes.Ok, compRes.Message);
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("agent-a.exe", @"D:\A\agent-a.exe", "tcp", "api.openai.com"));
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("browser.exe", @"C:\B\browser.exe", "tcp", "github.com"), "兼容模式必须保留原订阅对未选软件的域名代理规则");
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("wechat.exe", @"C:\WeChat\wechat.exe", "tcp", "wx.qq.com"));

                    // 4. 兼容模式经统一核验与 RefreshAllAsync 均不得误报失步
                    await rt.RefreshAllAsync(false);
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, rt.State.GetSnapshot().Kernel.SyncState);
                    var auditRep = rt.Routing.AuditCurrentKernel();
                    AssertEx.True(auditRep.AllHealthy, auditRep.Summary);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>G02 + §3.1-#5：同目录双 EXE、中文/空格路径、同名双路径拆行独立控制与独立连接观测。</summary>
        [TestFact]
        public async Task G02_J02_SameDirTwoExes_ChineseSpacePath_AndSameExeDualPathSplitAndObservation()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                const string sharedDirA = @"D:\绿色 工具\双代理 目录\AgentA.exe";
                const string sharedDirB = @"D:\绿色 工具\双代理 目录\AgentB.exe";
                const string codexPathA = @"D:\工作区 A\codex.exe";
                const string codexPathB = @"D:\工作区 B\codex.exe";

                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "AgentA.exe", FullPath = sharedDirA },
                        new ProcessSnapshot { Pid = 11, ParentPid = 1, Exe = "AgentB.exe", FullPath = sharedDirB },
                        new ProcessSnapshot { Pid = 20, ParentPid = 1, Exe = "codex.exe", FullPath = codexPathA },
                        new ProcessSnapshot { Pid = 21, ParentPid = 1, Exe = "codex.exe", FullPath = codexPathB }
                    }
                };

                var mihomo = new SimulatedMihomoKernel(cfgPath);
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-codex-a", Process = "codex.exe", ProcessPath = codexPathA, Host = "api.openai.com", Chains = new List<string> { "🚀 节点选择", "🇯🇵日本-A(流量)" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-codex-b", Process = "codex.exe", ProcessPath = codexPathB, Host = "internal.local", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-codex-nopath", Process = "codex.exe", ProcessPath = "", Host = "unknown.example", Chains = new List<string> { "DIRECT" } });

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 1. 仅勾选 AgentA（中文空格同目录）与工作区 A 的 codex.exe（精准 PathRegex）
                    string regexA = ProcessTreeRouter.ExactFileRegexFor(codexPathA);
                    var res = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agenta.exe", Channel = RouteChannel.PrimaryProxy },
                        new AppRouteRule { PathRegex = regexA, Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.True(res.Ok, res.Message);

                    // 同目录双 EXE 与中文空格路径精确隔离
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("AgentA.exe", sharedDirA));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("AgentB.exe", sharedDirB), "同目录兄弟程序 AgentB 绝不可受 AgentA 影响");

                    // 同名 codex.exe 双路径精确隔离
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("codex.exe", codexPathA));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("codex.exe", codexPathB), "同名异路径的 codex B 绝不可被误代理");

                    // 2. 刷新视图：codex.exe 必须拆分为 2 个独立行，且观测各归各路（绝不把 B 贴到 A 名下！）
                    await rt.RefreshAllAsync(false);
                    var codexRows = rt.State.GetSnapshot().Apps.Where(a => string.Equals(a.Exe, "codex.exe", StringComparison.OrdinalIgnoreCase)).ToList();
                    AssertEx.Equal(2, codexRows.Count, "同名两路径必须拆成 2 个独立软件行");
                    var rowA = codexRows.First(r => string.Equals(r.FullPath, codexPathA, StringComparison.OrdinalIgnoreCase));
                    var rowB = codexRows.First(r => string.Equals(r.FullPath, codexPathB, StringComparison.OrdinalIgnoreCase));
                    AssertEx.Equal(RouteChannel.PrimaryProxy, rowA.Channel);
                    AssertEx.Equal(RouteChannel.Direct, rowB.Channel);
                    AssertEx.Contains("普通代理", rowA.ObservedRouteText);
                    AssertEx.Contains("直连", rowB.ObservedRouteText);
                    AssertEx.True(rowA.IdentityKey != rowB.IdentityKey, "两行必须拥有独立 IdentityKey");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>G03：共享运行时（python/webview2/node）不越权、孤儿进程不误认、显式重连拒关空路径与共享连接。</summary>
        [TestFact]
        public async Task G03_SharedPythonWebView2_OrphanProcess_AndExplicitReconnectRefusesUnverifiedConnections()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                const string sharedPy = @"C:\Python311\python.exe";
                const string webView2 = @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\120.0\msedgewebview2.exe";
                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "agent-a.exe", FullPath = @"D:\A\agent-a.exe" },
                        new ProcessSnapshot { Pid = 11, ParentPid = 10, Exe = "python.exe", FullPath = sharedPy },
                        new ProcessSnapshot { Pid = 12, ParentPid = 10, Exe = "msedgewebview2.exe", FullPath = webView2 },
                        new ProcessSnapshot { Pid = 20, ParentPid = 1, Exe = "agent-b.exe", FullPath = @"D:\B\agent-b.exe" },
                        new ProcessSnapshot { Pid = 21, ParentPid = 20, Exe = "python.exe", FullPath = sharedPy },
                        // 父进程 999 已退出（孤儿进程）
                        new ProcessSnapshot { Pid = 30, ParentPid = 999, Exe = "orphan-worker.exe", FullPath = @"D:\Orphan\orphan-worker.exe" }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-a-ok", Process = "agent-a.exe", ProcessPath = @"D:\A\agent-a.exe", Host = "api.openai.com", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-a-empty-path", Process = "agent-a.exe", ProcessPath = "", Host = "api.openai.com", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-shared-py", Process = "python.exe", ProcessPath = sharedPy, Host = "pypi.org", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-webview2", Process = "msedgewebview2.exe", ProcessPath = webView2, Host = "edge.microsoft.com", Chains = new List<string> { "DIRECT" } });

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    var res = await rt.Routing.SaveAndApplyAsync(
                        new List<AppRouteRule> { new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy } },
                        SplitMode.Whitelist);
                    AssertEx.True(res.Ok, res.Message);

                    // 公共 python.exe、WebView2 与孤儿进程全部保持直连
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("python.exe", sharedPy));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("msedgewebview2.exe", webView2));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("orphan-worker.exe", @"D:\Orphan\orphan-worker.exe"));

                    // 告警必须明确给出共享路径与冲突双方
                    var warns = rt.State.GetSnapshot().SharedRuntimeWarnings;
                    AssertEx.True(warns.Any(w => w.SharedExePath.Equals(sharedPy, StringComparison.OrdinalIgnoreCase)));
                    AssertEx.True(warns.Any(w => w.ConflictingApps.Contains("agent-b.exe", StringComparer.OrdinalIgnoreCase)));

                    // 显式重连 A：只断 c-a-ok；缺路径 c-a-empty-path、共享 python、WebView2 一律拒关！
                    int closed = await rt.Routing.ExplicitReconnectAppsAsync(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "agent-a.exe" });
                    AssertEx.Equal(1, closed);
                    AssertEx.True(mihomo.ClosedConnectionIds.Contains("c-a-ok"));
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("c-a-empty-path"));
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("c-shared-py"));
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("c-webview2"));
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>G04 + J04 + §3.1-#1：删固定 IP 保绑定阻断（多通道也不串到另一通道）、同名重建新 ID 不解封、坏保险箱不回退旧版、拒 AND 不撤 UDP。</summary>
        [TestFact]
        public async Task G04_J04_StaticFailClosed_MultiChannelNoCrossLeak_RecreateNewIdBlocked_CorruptedVault_AndNoUdpDowngrade()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                // 配置 2 个固定 IP：default 与 ch_jp2
                string err;
                AssertEx.True(store.SaveVault(new StaticChannelVault
                {
                    ActiveDefaultChannelId = "default",
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "通道一", Enabled = true, Host = "198.51.100.11", Port = 1080 },
                        new StaticChannelProfile { Id = "ch_jp2", Name = "独立固定IP", Enabled = true, Host = "198.51.100.22", Port = 1080 }
                    }
                }, out err));

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 绑定 chatgpt.exe 到 ch_jp2
                    var applyRes = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "ch_jp2" }
                    }, SplitMode.Whitelist);
                    AssertEx.True(applyRes.Ok, applyRes.Message);
                    AssertEx.Equal("PP-STATIC-OUT-CH_JP2", mihomo.EvaluateNewConnectionRoute("chatgpt.exe", @"C:\Apps\ChatGPT.exe"));

                    // 1. 删除 ch_jp2（即使 default 仍活着！）：必须保留原绑定且立即 REJECT，绝不改走 default 也不改走普通代理！
                    var delRes = await rt.StaticTunnel.DeleteChannelAsync("ch_jp2");
                    AssertEx.True(delRes.Ok, delRes.Message);
                    var ruleAfterDel = store.LoadRules().First(r => r.Exe == "chatgpt.exe");
                    AssertEx.Equal(RouteChannel.StaticChannel, ruleAfterDel.Channel, "删除固定 IP 通道严禁把已绑软件改回普通代理");
                    AssertEx.Equal("ch_jp2", ruleAfterDel.StaticChannelId, "原通道绑定 ID 必须保留");
                    AssertEx.Equal("REJECT", mihomo.EvaluateNewConnectionRoute("chatgpt.exe", @"C:\Apps\ChatGPT.exe"), "删通道后新连接必须 REJECT 阻断，绝不串走到其他通道或普通代理");

                    // 2. 用 QuickAddFromPasteAsync 重建新通道：必须分配全新 ID，旧绑应用继续 REJECT 不自动解封！
                    var addRes = await rt.StaticTunnel.QuickAddFromPasteAsync("socks5://u:p@198.51.100.22:1080#独立固定IP");
                    AssertEx.True(addRes.Ok, addRes.Message);
                    var created = store.LoadVault().Channels.Last();
                    AssertEx.True(!string.Equals(created.Id, "ch_jp2", StringComparison.OrdinalIgnoreCase), "新建固定 IP 必须使用全新唯一 ID");
                    AssertEx.Equal("REJECT", mihomo.EvaluateNewConnectionRoute("chatgpt.exe", @"C:\Apps\ChatGPT.exe"), "同名重建新通道绝不可自动替已删旧绑应用解封");

                    // 3. 模拟内核拒绝 AND (UDP 防护) 规则：严禁撤掉 UDP 防护重试报绿！
                    mihomo.RejectAndRules = true;
                    var udpRej = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" }
                    }, SplitMode.Whitelist);
                    AssertEx.False(udpRej.Ok, "内核拒绝 UDP 防护 AND 规则时必须诚实报错，严禁撤掉 UDP 防护后报绿");
                    AssertEx.Contains("UDP", udpRej.Message);
                    mihomo.RejectAndRules = false;
                }

                // 4. 损坏 static_vault_v3.dat 且同目录存在旧 static_proxy.dat：绝不回退复活旧凭据！
                File.WriteAllBytes(Path.Combine(dataDir, "static_proxy.dat"),
                    DpapiCryptoVault.ProtectForCurrentUser(Encoding.UTF8.GetBytes("{\"enabled\":true,\"protocol\":\"socks5\",\"host\":\"203.0.113.99\",\"port\":1080}")));
                File.WriteAllBytes(Path.Combine(dataDir, "static_vault_v3.dat"), new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 });

                var store2 = new FileConfigStore(dataDir, red, audit);
                var vaultLoaded = store2.LoadVault();
                AssertEx.True(store2.LastVaultCorrupted, "损坏的 v3 保险箱必须标记 LastVaultCorrupted=true");
                AssertEx.Equal(0, vaultLoaded.GetActiveChannels().Count, "保险箱损坏后绝不可回退读取旧 static_proxy.dat 复活旧通道");
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>G05 + J03：连续 10 次勾选切换 + 5 次手动切主组 = 0 断连 0 解固定，切固定 IP 后残留普通代理连接标 HasLegacyRouteConnection。</summary>
        [TestFact]
        public async Task G05_J03_TenConsecutiveTogglesAndSwitches_ZeroDisconnects_ZeroUnfix_AndLegacyConnectionBadge()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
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
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "b-live", Process = "agent-b.exe", ProcessPath = @"D:\B\agent-b.exe", Host = "api.anthropic.com", Chains = new List<string> { "🚀 节点选择", "🇯🇵日本-A(流量)" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "w-live", Process = "wechat.exe", ProcessPath = @"C:\WeChat\wechat.exe", Host = "wx.qq.com", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "a-legacy-primary", Process = "agent-a.exe", ProcessPath = @"D:\A\agent-a.exe", Host = "api.openai.com", Chains = new List<string> { "🚀 节点选择", "🇯🇵日本-A(流量)" } });

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile> { new StaticChannelProfile { Id = "default", Name = "固定1", Enabled = true, Host = "198.51.100.33", Port = 1080 } }
                }, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    for (int i = 0; i < 10; i++)
                    {
                        var rules = new List<AppRouteRule> { new AppRouteRule { Exe = "agent-b.exe", Channel = RouteChannel.PrimaryProxy } };
                        if (i % 3 == 0) rules.Add(new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy });
                        else if (i % 3 == 1) rules.Add(new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" });
                        var r = await rt.Routing.SaveAndApplyAsync(rules, SplitMode.Whitelist);
                        AssertEx.True(r.Ok, "第 " + i + " 次切换失败: " + r.Message);
                    }

                    string[] nodes = { "🇯🇵日本-S(流量)", "🇯🇵日本-Y(流量)", "🇯🇵日本-A(流量)", "🇸🇬新加坡-01(流量)", "🇯🇵日本-Y(流量)" };
                    foreach (var n in nodes)
                    {
                        var sw = await rt.Connectivity.SwitchPrimaryNodeAsync(n);
                        AssertEx.True(sw.Ok, sw.Message);
                    }

                    // 10 次勾选切换 + 5 次手动切节点：主动断连数 = 0，解固定数 = 0！
                    AssertEx.Equal(0, mihomo.ClosedConnectionIds.Count, "常规切换期间主动断连数必须严格为 0");
                    AssertEx.Equal(0, mihomo.UnfixedGroups.Count, "任何操作解固定计数必须严格为 0");
                    AssertEx.Equal(0, rt.Gateway.TotalCloseConnectionCalls);

                    // 将 A 切到固定 IP 后刷新视图：A 仍有一条旧普通代理连接 a-legacy-primary，必须精确标出 HasLegacyRouteConnection=true！
                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" }
                    }, SplitMode.Whitelist);
                    await rt.RefreshAllAsync(false);
                    var appA = rt.State.GetSnapshot().Apps.First(a => string.Equals(a.Exe, "agent-a.exe", StringComparison.OrdinalIgnoreCase));
                    AssertEx.True(appA.HasLegacyRouteConnection, "切到固定 IP 后残留走旧出口的连接必须清晰提示");
                    AssertEx.Contains("旧连接", appA.ObservedRouteText);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>G06 + J05 + J06：重载恢复 + 主组改名回退有效组 + 崩溃后重开进程实例无缝恢复同一份磁盘名单。</summary>
        [TestFact]
        public async Task G06_J05_J06_PrimaryGroupRenamed_ReloadAndProcessReopenRecovery()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("OldGroup", out dataDir, out cfgPath);
            try
            {
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                // 实例 1：保存规则并模拟崩溃（不调用 ShutdownAsync 直接 Dispose）
                var mihomo1 = new SimulatedMihomoKernel(cfgPath, primaryGroup: "OldGroup");
                using (var rt1 = new ProxyPickerRuntime(mihomo1, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt1.InitializeAsync(startBackgroundTimers: false);
                    await rt1.SelectPrimaryPolicyGroupAsync("OldGroup");
                    var r = await rt1.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.True(r.Ok, r.Message);
                }

                // 订阅更新把主策略组改名为 RenamedSelect，且 Clash 已重载清空内存规则
                File.WriteAllText(cfgPath,
                    File.ReadAllText(cfgPath, Encoding.UTF8).Replace("OldGroup", "RenamedSelect"),
                    new UTF8Encoding(false));
                var mihomo2 = new SimulatedMihomoKernel(cfgPath, primaryGroup: "RenamedSelect");

                // 实例 2（模拟崩溃/过夜重开）：自动识别改名后的主策略组并恢复原名单！
                using (var rt2 = new ProxyPickerRuntime(mihomo2, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt2.InitializeAsync(startBackgroundTimers: false);
                    var snap = rt2.State.GetSnapshot();
                    AssertEx.Equal("RenamedSelect", snap.Kernel.PrimaryPolicyGroup, "旧主组改名后必须自动回落至可用 Selector 组");
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, snap.Kernel.SyncState);
                    AssertEx.Contains("RenamedSelect", mihomo2.EvaluateNewConnectionRoute("agent-a.exe", @"D:\A\agent-a.exe"));
                    AssertEx.Equal("DIRECT", mihomo2.EvaluateNewConnectionRoute("wechat.exe", @"C:\WeChat\wechat.exe"));
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>G07：网关计数 1:1 对齐 + PUT 超时响应丢失先回读确认不盲回滚 + 磁盘拒写 + 双重回滚失败 + 暂停 0 内核写。</summary>
        [TestFact]
        public async Task G07_GatewayCountAlignment_PutTimeoutReadbackConfirm_DiskDeny_DoubleRollbackFail_AndPauseZeroWrite()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var rawStore = new FileConfigStore(dataDir, red, audit);
                var store = new FaultInjectConfigStore(rawStore);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 1. PUT 超时响应丢失但内核实际已生效 → 回读核验成功，不回滚磁盘！
                    mihomo.SimulatePutTimeoutButApplied = true;
                    var timeoutRes = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-timeout.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.True(timeoutRes.Ok, "PUT 超时但内核回读已生效时，应确认生效而非误回滚: " + timeoutRes.Message);
                    AssertEx.True(store.LoadRules().Any(r => r.Exe == "agent-timeout.exe"), "磁盘名单必须保留，不可误回滚造成永久失步");

                    // 2. 磁盘拒写 → 0 次新增内核写，诚实报错
                    int putsBeforeDeny = mihomo.PutCount;
                    store.FailNextSaveRules = true;
                    var denyRes = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-deny.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.False(denyRes.Ok);
                    AssertEx.Equal("写入本地名单文件", denyRes.FailedStep);
                    AssertEx.Equal(putsBeforeDeny, mihomo.PutCount, "本地写盘失败绝不可继续写内核");

                    // 2b. 写设置失败自动回滚名单且 0 内核写
                    store.FailNextSaveSettings = true;
                    var denySetRes = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-deny-settings.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.False(denySetRes.Ok);
                    AssertEx.Equal("写入本地设置文件", denySetRes.FailedStep);
                    AssertEx.Equal(putsBeforeDeny, mihomo.PutCount, "本地写设置失败绝不可继续写内核");
                    AssertEx.False(store.LoadRules().Any(r => r.Exe == "agent-deny-settings.exe"), "写设置失败后磁盘名单必须自动回滚");

                    // 3. 内核拒绝 PUT 且磁盘回滚也失败 → 必须明确报告 RollbackFailed=true！
                    var doubleStore = new DoubleRollbackStore(rawStore);
                    var mihomoDouble = new SimulatedMihomoKernel(cfgPath);
                    using (var rtDouble = new ProxyPickerRuntime(mihomoDouble, doubleStore, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                    {
                        await rtDouble.InitializeAsync(startBackgroundTimers: false);
                        mihomoDouble.FailNextPut = true;
                        doubleStore.FailOnSecondSaveRules = true;
                        var dbl = await rtDouble.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                        {
                            new AppRouteRule { Exe = "agent-double-fail.exe", Channel = RouteChannel.PrimaryProxy }
                        }, SplitMode.Whitelist);
                        AssertEx.False(dbl.Ok);
                        AssertEx.True(dbl.RollbackFailed, "推送失败且磁盘回滚亦失败时必须明确标记 RollbackFailed=true");
                    }

                    // 4. 暂停态：改名单、清空名单、删固定 IP、巡检 → 全程 0 次内核写，且仍保持暂停态！
                    var pauseOk = await rt.Routing.RestoreCleanKernelAsync(markSuspended: true);
                    AssertEx.True(pauseOk.Ok, pauseOk.Message);
                    int putsPaused = mihomo.PutCount;
                    var pEdit = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule> { new AppRouteRule { Exe = "draft.exe", Channel = RouteChannel.PrimaryProxy } }, SplitMode.Whitelist);
                    AssertEx.True(pEdit.Ok);
                    var pClear = await rt.Routing.ClearSavedListAsync();
                    AssertEx.True(pClear.Ok);
                    AssertEx.False(await rt.Routing.CheckAndRecoverOrExpandAsync());
                    AssertEx.Equal(putsPaused, mihomo.PutCount, "暂停态任何编辑/清空/巡检对内核的写入次数必须严格为 0");
                    AssertEx.True(store.LoadSettings().RepairSuspended, "暂停态不可被编辑或清空静默解除");

                    // 5. 单一写入口审计计数与模拟内核实际写入计数 1:1 严格一致！
                    AssertEx.Equal(mihomo.PutCount, rt.Gateway.TotalPutConfigCalls, "网关 PUT 计数必须与模拟内核实际收到次数 1:1 严格一致");
                    AssertEx.True(rt.Gateway.TotalPutConfigCalls > 0);
                    AssertEx.Equal(mihomo.SwitchGroupCount, rt.Gateway.TotalSwitchGroupCalls);
                    AssertEx.Equal(mihomo.PatchModeCount, rt.Gateway.TotalPatchModeCalls);
                    AssertEx.Equal(mihomo.ClosedConnectionIds.Count, rt.Gateway.TotalCloseConnectionCalls);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        sealed class DoubleRollbackStore : IConfigStore
        {
            readonly IConfigStore _inner;
            int _saveCount;
            public bool FailOnSecondSaveRules { get; set; }
            public DoubleRollbackStore(IConfigStore inner) { _inner = inner; }
            public string DataDir => _inner.DataDir;
            public bool HasActiveRoutingIntent => _inner.HasActiveRoutingIntent;
            public bool HasSavedRulesFile => _inner.HasSavedRulesFile;
            public IntentLoadState LastRulesLoadState => _inner.LastRulesLoadState;
            public string LastRulesError => _inner.LastRulesError;
            public SettingsLoadState LastSettingsLoadState => _inner.LastSettingsLoadState;
            public string LastSettingsError => _inner.LastSettingsError;
            public bool LastVaultCorrupted => _inner.LastVaultCorrupted;
            public string LastVaultError => _inner.LastVaultError;
            public AppSettingsData LoadSettings() => _inner.LoadSettings();
            public bool SaveSettings(AppSettingsData settings, out string error) => _inner.SaveSettings(settings, out error);
            public List<AppRouteRule> LoadRules() => _inner.LoadRules();
            public bool DeleteRules(out string error) => _inner.DeleteRules(out error);
            public StaticChannelVault LoadVault() => _inner.LoadVault();
            public bool SaveVault(StaticChannelVault vault, out string error) => _inner.SaveVault(vault, out error);
            public bool UpdateStaticChannelAtomic(string channelId, Func<StaticChannelProfile, StaticChannelProfile> transform, out string error) => _inner.UpdateStaticChannelAtomic(channelId, transform, out error);
            public bool ExportPortableVault(string passphrase, out byte[] encryptedBlob, out string error) => _inner.ExportPortableVault(passphrase, out encryptedBlob, out error);
            public bool ImportPortableVault(byte[] encryptedBlob, string passphrase, out string error) => _inner.ImportPortableVault(encryptedBlob, passphrase, out error);
            public bool SaveRules(IList<AppRouteRule> rules, out string error)
            {
                _saveCount++;
                if (FailOnSecondSaveRules && _saveCount >= 2)
                {
                    error = "injected rollback disk failure";
                    return false;
                }
                return _inner.SaveRules(rules, out error);
            }
        }

        /// <summary>G08：原订阅含同名用户节点避让不覆写、未闭合标记保护拒写、幂等应用、Clash 磁盘 0 修改 0 新增文件。</summary>
        [TestFact]
        public async Task G08_ZeroDiskIntrusion_SameNameUserProxyAvoided_UnclosedMarkerProtected_AndIdempotent()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                // 1. 原订阅自带名为 PP-STATIC-OUT 的用户自定义节点！
                string origYaml =
                    "mode: rule\n" +
                    "proxies:\n" +
                    "  - { name: \"PP-STATIC-OUT\", type: vless, server: 198.51.100.200, port: 443 }\n" +
                    "  - { name: \"🇯🇵日本-A(流量)\", type: vless, server: 198.51.100.1, port: 443 }\n" +
                    "proxy-groups:\n" +
                    "  - name: \"🚀 节点选择\"\n    type: select\n    proxies:\n      - \"🇯🇵日本-A(流量)\"\n" +
                    "      - \"PP-STATIC-OUT\"\n" +
                    "rules:\n" +
                    "  - \"MATCH,🚀 节点选择\"\n";
                File.WriteAllText(cfgPath, origYaml, new UTF8Encoding(false));
                string origHash = ComputeSha256(cfgPath);
                var filesBefore = Directory.GetFiles(root).OrderBy(x => x).ToArray();

                var vault = new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = true, Host = "198.51.100.55", Port = 1080 }
                    }
                };
                var rules = new List<AppRouteRule>
                {
                    new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" }
                };

                var blocked1 = new List<string>();
                var blocked2 = new List<string>();
                string p1 = MihomoConfigPatcher.BuildRuntimePayload(origYaml, rules, SplitMode.Whitelist, vault, "rule", true, "🚀 节点选择", true, blocked1);
                string p2 = MihomoConfigPatcher.BuildRuntimePayload(origYaml, rules, SplitMode.Whitelist, vault, "rule", true, "🚀 节点选择", true, blocked2);
                AssertEx.Equal(p1, p2, "同一意图重复应用两次必须严格幂等");
                // 用户原 PP-STATIC-OUT 节点必须完整保留且绝不被覆盖，冲突的托管通道则避让并阻断防误用！
                AssertEx.Contains("server: 198.51.100.200", p1, "用户原同名节点绝不可被覆盖或删除");
                AssertEx.False(p1.Contains("198.51.100.55"), "与原订阅非托管对象同名时必须避让，绝不注入冲突节点覆写用户配置");
                AssertEx.True(blocked1.Contains("chatgpt.exe"), "因同名避让未注入的固定通道必须按 Fail-Closed 阻断，绝不借用用户同名节点");

                // 2. 未闭合托管标记：必须检测并拒绝覆写！
                string brokenMarkerYaml =
                    "mode: rule\n" +
                    "rules:\n" +
                    "  # PP-V4-RULES-BEGIN\n" +
                    "  - \"DOMAIN,stale.local,DIRECT\"\n" +
                    "  - \"MATCH,🚀 节点选择\"\n";
                bool hadUnclosed;
                string restoredBroken = MihomoConfigPatcher.BuildCleanRestorePayload(brokenMarkerYaml, "rule", out hadUnclosed);
                AssertEx.True(hadUnclosed, "含未闭合托管标记时必须检出 HadUnclosedMarker=true");
                AssertEx.Contains("stale.local", restoredBroken, "含未闭合标记时必须保留原文不可删改");

                // 验证运行时遇到含未闭合标记的配置文件拒绝推送（0 次覆写）
                string brokenDir = Path.Combine(root, "broken_case");
                Directory.CreateDirectory(brokenDir);
                string brokenCfgPath = Path.Combine(brokenDir, "broken.yaml");
                File.WriteAllText(brokenCfgPath, brokenMarkerYaml, new UTF8Encoding(false));
                var brokenKernel = new SimulatedMihomoKernel(brokenCfgPath);
                var red0 = new LogRedactor();
                var audit0 = new FileAuditSink(dataDir, red0, suppressDisk: true);
                var store0 = new FileConfigStore(dataDir, red0, audit0);
                using (var rtBroken = new ProxyPickerRuntime(brokenKernel, store0, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit0, red0, ""))
                {
                    await rtBroken.InitializeAsync(startBackgroundTimers: false);
                    var pushBroken = await rtBroken.Routing.SaveAndApplyAsync(rules, SplitMode.Whitelist);
                    AssertEx.False(pushBroken.Ok, "含未闭合托管标记时运行时必须拒绝推送");
                    AssertEx.Equal(0, brokenKernel.PutCount, "未闭合标记保护必须做到 0 次内核覆写");
                }
                Directory.Delete(brokenDir, true);

                // 3. 通过运行时完整跑完推送 + 还原，校验 Clash 原文件与目录 0 修改 0 新增
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(vault, out err);
                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    await rt.Routing.SaveAndApplyAsync(rules, SplitMode.Whitelist);
                    await rt.ShutdownAsync(false);
                }

                AssertEx.Equal(origHash, ComputeSha256(cfgPath), "Clash 配置文件 SHA-256 必须零变化");
                var filesAfter = Directory.GetFiles(root).OrderBy(x => x).ToArray();
                AssertEx.Equal(filesBefore.Length, filesAfter.Length, "Clash 配置目录严禁新增任何残留文件");
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>G09：统一内核真实核验——5 类保留哨兵的定向篡改全部被 RefreshAllAsync / AuditCurrentKernel / 一键体检同步抓出，0 假绿！</summary>
        [TestFact]
        public async Task G09_UnifiedAudit_CatchesAllFiveFalseGreenTamperings_AcrossSaveRefreshAndCheck()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                const string chatgptExe = @"C:\Program Files\WindowsApps\OpenAI.Codex_26.1120.6357.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe";
                const string chatgptHelper = @"C:\Program Files\WindowsApps\OpenAI.Codex_26.1120.6357.0_x64__2p2nqsd0c76g0\app\resources\codex.exe";

                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "ChatGPT.exe", FullPath = chatgptExe },
                        new ProcessSnapshot { Pid = 11, ParentPid = 10, Exe = "codex.exe", FullPath = chatgptHelper }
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
                        new StaticChannelProfile { Id = "default", Name = "固定1", Enabled = true, Host = "198.51.100.66", Port = 1080 },
                        new StaticChannelProfile { Id = "dead", Name = "失效固定", Enabled = false, Host = "", Port = 0 }
                    }
                }, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    var res = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" },
                        new AppRouteRule { Exe = "blocked-app.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "dead" }
                    }, SplitMode.Whitelist);
                    AssertEx.True(res.Ok, res.Message);
                    AssertEx.True(rt.Routing.AuditCurrentKernel().AllHealthy, "健康基线必须通过");

                    var baselineRules = mihomo.LiveRules.Select(r => new KernelHealthAuditor.LiveRuleRecord { Type = r.Type, Payload = r.Payload, Proxy = r.Proxy }).ToList();

                    // 篡改 1：保留哨兵，但删掉选中主应用 chatgpt.exe 规则
                    mihomo.LiveRules.RemoveAll(r => r.Type == "ProcessName" && r.Payload.Equals("chatgpt.exe", StringComparison.OrdinalIgnoreCase));
                    await AssertAllThreeCatchDesync(rt, "篡改1(删主应用规则)");
                    RestoreRules(mihomo, baselineRules);

                    // 篡改 2：保留哨兵，但删掉派生专属 helper (codex.exe) 规则
                    mihomo.LiveRules.RemoveAll(r => r.Type == "ProcessPathRegex" && r.Payload.IndexOf("codex", StringComparison.OrdinalIgnoreCase) >= 0);
                    await AssertAllThreeCatchDesync(rt, "篡改2(删派生helper规则)");
                    RestoreRules(mihomo, baselineRules);

                    // 篡改 3：保留哨兵，但把失效固定 IP 应用的 REJECT 改成了 DIRECT
                    foreach (var r in mihomo.LiveRules.Where(x => x.Payload.Equals("blocked-app.exe", StringComparison.OrdinalIgnoreCase)))
                        r.Proxy = "DIRECT";
                    await AssertAllThreeCatchDesync(rt, "篡改3(固定IP失效REJECT被改成DIRECT)");
                    RestoreRules(mihomo, baselineRules);

                    // 篡改 4：保留哨兵，但在白名单 MATCH,DIRECT 前混入未选软件代理规则
                    int matchIdx = mihomo.LiveRules.FindIndex(r => r.Type == "Match");
                    mihomo.LiveRules.Insert(matchIdx, new KernelHealthAuditor.LiveRuleRecord { Type = "ProcessName", Payload = "rogue-unselected.exe", Proxy = "🚀 节点选择" });
                    await AssertAllThreeCatchDesync(rt, "篡改4(兜底前混入未选软件代理规则)");
                    RestoreRules(mihomo, baselineRules);

                    // 篡改 5：保留哨兵，但撤掉固定 IP 的 UDP 防护 AND 规则
                    mihomo.LiveRules.RemoveAll(r => r.Type == "AND");
                    await AssertAllThreeCatchDesync(rt, "篡改5(撤掉固定IP的UDP防护AND规则)");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        static void RestoreRules(SimulatedMihomoKernel mihomo, List<KernelHealthAuditor.LiveRuleRecord> src)
        {
            mihomo.LiveRules.Clear();
            foreach (var r in src)
                mihomo.LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord { Type = r.Type, Payload = r.Payload, Proxy = r.Proxy });
        }

        static async Task AssertAllThreeCatchDesync(ProxyPickerRuntime rt, string label)
        {
            // 1. 直接统一审计必须抓出
            var rep1 = rt.Routing.AuditCurrentKernel();
            AssertEx.False(rep1.AllHealthy, label + " -> AuditCurrentKernel 严禁假绿");
            // 2. 后台 RefreshAllAsync 必须标失步（非 KernelConfirmed）
            await rt.RefreshAllAsync(false);
            var snap = rt.State.GetSnapshot();
            AssertEx.True(snap.Kernel.SyncState != RoutingSyncState.KernelConfirmed, label + " -> RefreshAllAsync 严禁只看哨兵报 KernelConfirmed");
            AssertEx.False(snap.Kernel.RulesApplied, label + " -> RefreshAllAsync 必须标 RulesApplied=false");
            // 3. 一键全外网体检同样必须标异常
            var rep3 = await rt.Connectivity.RunFullConnectivityCheckAsync();
            AssertEx.False(rep3.AllHealthy, label + " -> RunFullConnectivityCheckAsync 严禁假绿");
        }

        /// <summary>G10：默认关闭后台换线 + 单站 401/429 不切整线 + 锁国无候选不跨区 + 固定通道择优中途停用丢弃过期结果。</summary>
        [TestFact]
        public async Task G10_AutoFailoverOff_Single401Or429NoSwitch_LockedRegionNoCross_AndStaleHopDiscarded()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "自动择优固定IP", Enabled = true, Host = "198.51.100.77", Port = 1080, HopMode = StaticHopMode.Auto }
                    }
                }, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 1. 默认关闭后台换线：连续 5 轮全部超时，0 切组、0 解固定！
                    mihomo.DelayMatrix["🇯🇵日本-A(流量)"] = new Dictionary<string, int> { ["google"] = -1, ["chatgpt"] = -1 };
                    mihomo.DelayMatrix["🇯🇵日本-Y(流量)"] = new Dictionary<string, int> { ["google"] = 60, ["chatgpt"] = 120 };
                    int swBefore = mihomo.SwitchGroupCount;
                    for (int i = 0; i < 5; i++) await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    AssertEx.Equal(swBefore, mihomo.SwitchGroupCount, "默认关闭自动换线时，连续测速超时必须 0 切换");
                    AssertEx.Equal(0, mihomo.UnfixedGroups.Count);

                    // 2. 开启自动换线 + 锁定 US（但当前节点池只有 JP/SG）：绝不跨区切到 SG 或 JP！
                    rt.UpdateSettings(s => { s.AutoFailoverEnabled = true; s.AutoFailoverRegion = "US"; });
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    AssertEx.Equal("🇯🇵日本-A(流量)", mihomo.PrimaryNow, "锁区 US 无可用候选时严禁跨区切换到其他国家");

                    // 3. 切回锁定 JP，模拟单站 401/429（Google 80ms 正常，ChatGPT 429 限流）：绝不误切整条线路！
                    rt.UpdateSettings(s => { s.AutoFailoverRegion = "JP"; });
                    mihomo.DelayMatrix["🇯🇵日本-A(流量)"] = new Dictionary<string, int> { ["google"] = 80, ["chatgpt"] = -429 };
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    AssertEx.Equal("🇯🇵日本-A(流量)", mihomo.PrimaryNow, "单站 429 限流绝不可误切整条线路");

                    mihomo.DelayMatrix["🇯🇵日本-A(流量)"] = new Dictionary<string, int> { ["google"] = 80, ["chatgpt"] = -401 };
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    AssertEx.Equal("🇯🇵日本-A(流量)", mihomo.PrimaryNow, "单站 401 鉴权返回绝不可误切整条线路");

                    // 4. 固定通道择优中途停用该通道：过期的探测结果必须被丢弃，绝不复活/覆写禁用后的通道！
                    bool mutated = false;
                    mihomo.DelayMatrix["🇯🇵日本-Y(流量)"] = new Dictionary<string, int> { ["google"] = 50, ["chatgpt"] = 100 };
                    mihomo.OnBeforeProbe = _ =>
                    {
                        if (!mutated)
                        {
                            mutated = true;
                            store.UpdateStaticChannelAtomic("default", c => { c.Enabled = false; return c; }, out string _);
                        }
                    };
                    bool optApplied = await rt.StaticTunnel.OptimizeAutoHopAsync("default", default, isAutomatic: true);
                    AssertEx.False(optApplied, "择优中途配置被停用/修改时必须丢弃过期探测结果");
                    AssertEx.False(store.LoadVault().FindById("default").Enabled, "通道停用状态必须保留，不可被过期择优覆盖");
                    mihomo.OnBeforeProbe = null;
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>G11：随机高熵凭据 + URL/Base64 变体 + 本机用户路径脱敏全 0 泄漏 + 跨机加密迁移包导入/防篡改验证。</summary>
        [TestFact]
        public async Task G11_PrivacyRedactionVariants_AndPortableVaultExportImportTamperProtection()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                // 生成随机测试凭据（非硬编码）
                byte[] rnd = new byte[12];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(rnd);
                string randPass = "P$" + Convert.ToBase64String(rnd).Replace("+", "a").Replace("/", "b").Replace("=", "x") + "!9";
                string randUser = "usr_" + BitConverter.ToString(rnd, 0, 4).Replace("-", "").ToLowerInvariant();
                string randHost = "198.51.100.142";
                string urlEncodedPass = Uri.EscapeDataString(randPass);
                string base64Pass = Convert.ToBase64String(Encoding.UTF8.GetBytes(randPass));
                string base64Cred = Convert.ToBase64String(Encoding.UTF8.GetBytes(randUser + ":" + randPass));

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: false);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                AssertEx.True(store.SaveVault(new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "测试固定", Enabled = true, Protocol = "socks5", Host = randHost, Port = 1080, Username = randUser, Password = randPass }
                    }
                }, out err));

                // 1. 强脱敏检验：原始凭据、URL 编码变体、Base64 变体、本机用户路径全部被彻底抹除！
                string rawLeakLine =
                    "socks5://" + randUser + ":" + urlEncodedPass + "@" + randHost + ":1080 " +
                    "Authorization: Basic " + base64Cred + " " +
                    "raw=" + randPass + " b64=" + base64Pass + " " +
                    @"path=C:\Users\alice_secret\AppData\Local\secret.txt";
                string cleaned = red.Apply(rawLeakLine);
                AssertEx.False(cleaned.Contains(randPass), "原始密码泄漏");
                AssertEx.False(cleaned.Contains(urlEncodedPass), "URL 编码密码变体泄漏");
                AssertEx.False(cleaned.Contains(base64Pass), "Base64 密码变体泄漏");
                AssertEx.False(cleaned.Contains(base64Cred), "Base64 user:pass 变体泄漏");
                AssertEx.False(cleaned.Contains(randHost), "固定 IP 地址泄漏");
                AssertEx.False(cleaned.Contains("alice_secret"), "本机用户名目录泄漏");

                // 写入磁盘日志与故障快照检验 0 泄漏
                audit.Record("TEST", rawLeakLine);
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    var inc = rt.CaptureIncidentReport("备注含敏感测试 " + rawLeakLine);
                    string md = File.ReadAllText(inc.SavedFilePath, Encoding.UTF8);
                    string diag = rt.BuildDiagnosticSummary();
                    foreach (var blob in new[] { md, diag })
                    {
                        AssertEx.False(blob.Contains(randPass), "输出文件含原始密码");
                        AssertEx.False(blob.Contains(urlEncodedPass), "输出文件含 URL 编码密码");
                        AssertEx.False(blob.Contains(base64Pass), "输出文件含 Base64 密码");
                        AssertEx.False(blob.Contains(randHost), "输出文件含固定 IP");
                        AssertEx.False(blob.Contains("alice_secret"), "输出文件含本机用户路径");
                    }

                    // 2. 跨机加密迁移包导出 → 异目录正确口令导入成功；错口令/篡改包拒绝且原保险箱字节零改变！
                    string exportPath = Path.Combine(root, "portable.ppvault");
                    var expRes = rt.ExportPortableVaultToFile(exportPath, "MigrationPass#2026");
                    AssertEx.True(expRes.Ok, expRes.Message);
                    byte[] exportedBytes = File.ReadAllBytes(exportPath);
                    AssertEx.False(Encoding.UTF8.GetString(exportedBytes).Contains(randPass), "导出迁移包内绝不可出现明文密码");

                    // 模拟第二台机器目录（预置一个原保险箱用于校验导入失败时不覆盖原件）
                    string dataDir2 = Path.Combine(root, "data_machine2");
                    var store2 = new FileConfigStore(dataDir2, new LogRedactor(), new FileAuditSink(dataDir2, new LogRedactor(), suppressDisk: true));
                    AssertEx.True(store2.SaveVault(new StaticChannelVault
                    {
                        Channels = new List<StaticChannelProfile> { new StaticChannelProfile { Id = "orig", Name = "原有通道", Enabled = true, Host = "198.51.100.1", Port = 1080 } }
                    }, out err));
                    byte[] origVaultBytes = File.ReadAllBytes(Path.Combine(dataDir2, "static_vault_v3.dat"));

                    // 2a. 错口令导入：必须失败且原保险箱字节一字未改
                    AssertEx.False(store2.ImportPortableVault(exportedBytes, "WrongPassword!", out err));
                    AssertEx.True(origVaultBytes.SequenceEqual(File.ReadAllBytes(Path.Combine(dataDir2, "static_vault_v3.dat"))), "错口令绝不可覆写本机原保险箱");

                    // 2b. 篡改 1 字节密文/签名：必须验签失败且原保险箱字节一字未改
                    byte[] tampered = (byte[])exportedBytes.Clone();
                    tampered[tampered.Length - 1] ^= 0xFF;
                    AssertEx.False(store2.ImportPortableVault(tampered, "MigrationPass#2026", out err));
                    AssertEx.True(origVaultBytes.SequenceEqual(File.ReadAllBytes(Path.Combine(dataDir2, "static_vault_v3.dat"))), "篡改包绝不可覆写本机原保险箱");

                    // 2c. 正确口令导入：完整还原原始主机、端口与密码
                    AssertEx.True(store2.ImportPortableVault(exportedBytes, "MigrationPass#2026", out err), err);
                    var restored = store2.LoadVault().FindById("default");
                    AssertEx.True(restored != null);
                    AssertEx.Equal(randHost, restored.Host);
                    AssertEx.Equal(randPass, restored.Password);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>真机反馈专项回归：换订阅后过滤「剩余流量」公告假节点并置顶当前活跃主节点 + 切换固定 IP→普通代理不回弹 + 未入内核不假报超时。</summary>
        [TestFact]
        public async Task LiveFeedbackRegression_FilterInfoProxiesForStaticHop_NoButtonSnapBack_AndNotInKernelNoFakeTimeout()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("阿伟云", out dataDir, out cfgPath);
            try
            {
                // 模拟真实机场订阅：前 5 个全是信息公告假节点，后接真实节点！
                File.WriteAllText(cfgPath,
                    "mode: rule\n" +
                    "proxies:\n" +
                    "  - { name: \"剩余流量：219.34 GB\", type: vless, server: 198.51.100.1, port: 443 }\n" +
                    "  - { name: \"距离下次重置剩余：30 天\", type: vless, server: 198.51.100.2, port: 443 }\n" +
                    "  - { name: \"套餐到期：2027-01-01\", type: vless, server: 198.51.100.3, port: 443 }\n" +
                    "  - { name: \"节点超时请多更新订阅\", type: vless, server: 198.51.100.4, port: 443 }\n" +
                    "  - { name: \"官网：www.example.com\", type: vless, server: 198.51.100.5, port: 443 }\n" +
                    "  - { name: \"香港 01 | AnyTLS\", type: vless, server: 198.51.100.6, port: 443 }\n" +
                    "  - { name: \"日本 02 | AnyTLS\", type: vless, server: 198.51.100.7, port: 443 }\n" +
                    "proxy-groups:\n" +
                    "  - name: \"阿伟云\"\n    type: select\n    proxies:\n      - \"日本 02 | AnyTLS\"\n      - \"香港 01 | AnyTLS\"\n" +
                    "rules:\n" +
                    "  - \"MATCH,阿伟云\"\n",
                    new UTF8Encoding(false));

                // 1. 校验 BuildRuntimePayload 绝不把公告假节点放进 PP-STATIC-HOP，且将当前活跃主节点「日本 02 | AnyTLS」置顶！
                var vault = new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile
                        {
                            Id = "default", Name = "独立固定IP", Enabled = true, Protocol = "socks5",
                            Host = "198.51.100.99", Port = 1080, HopMode = StaticHopMode.Auto,
                            AutoBestHopNode = "🇲🇾旧机场已失效节点"
                        }
                    }
                };
                string built = MihomoConfigPatcher.BuildRuntimePayload(
                    File.ReadAllText(cfgPath, Encoding.UTF8),
                    new List<AppRouteRule> { new AppRouteRule { Exe = "cursor.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" } },
                    SplitMode.Whitelist, vault, "rule", true, "阿伟云", true, null, null, "日本 02 | AnyTLS");

                int hopIdx = built.IndexOf("name: \"PP-STATIC-HOP\"", StringComparison.Ordinal);
                AssertEx.True(hopIdx >= 0, "必须生成 PP-STATIC-HOP");
                string hopBlock = built.Substring(hopIdx, Math.Min(350, built.Length - hopIdx));
                AssertEx.False(hopBlock.Contains("剩余流量"), "PP-STATIC-HOP 绝不可包含「剩余流量」公告假节点");
                AssertEx.False(hopBlock.Contains("套餐到期"), "PP-STATIC-HOP 绝不可包含「套餐到期」公告假节点");
                AssertEx.False(hopBlock.Contains("官网"), "PP-STATIC-HOP 绝不可包含「官网」公告假节点");
                int jpPos = hopBlock.IndexOf("日本 02 | AnyTLS", StringComparison.Ordinal);
                int hkPos = hopBlock.IndexOf("香港 01 | AnyTLS", StringComparison.Ordinal);
                AssertEx.True(jpPos > 0 && hkPos > jpPos, "旧机场跳板失效时必须把当前主节点「日本 02 | AnyTLS」置顶到 PP-STATIC-HOP 首位");

                // 2. 校验 SaveAndApplyAsync（含暂停态和正常态）同步更新 State.Apps，避免 1.5s 轮询把「固定 IP -> 走代理」弹回原样！
                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "cursor.exe", FullPath = @"D:\Cursor\cursor.exe" }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath, primaryGroup: "阿伟云") { PrimaryNow = "日本 02 | AnyTLS" };
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(vault, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "cursor.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" }
                    }, SplitMode.Whitelist);
                    await rt.RefreshAllAsync(false);
                    AssertEx.Equal(RouteChannel.StaticChannel, rt.State.GetSnapshot().Apps.First(a => a.Exe == "cursor.exe").Channel);

                    // 暂停后模拟用户把 cursor.exe 从固定 IP 切到走代理，随后立刻跑 Traffic.PollOnce() 广播快照！
                    await rt.Routing.RestoreCleanKernelAsync(markSuspended: true);
                    await rt.RefreshAllAsync(false);
                    // 暂停态下 PP-STATIC-OUT 不在内核：调用测速绝不可乱标 TimedOut=true！
                    await rt.StaticTunnel.MeasureAllActiveStaticAsync();
                    var stRt = rt.State.GetSnapshot().StaticRuntimes.First(x => x.ChannelId == "default");
                    AssertEx.False(stRt.InKernel);
                    AssertEx.False(stRt.TimedOut, "固定 IP 尚未推入内核时绝不可假报红字超时");

                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "cursor.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    rt.Traffic.PollOnce();
                    AssertEx.Equal(RouteChannel.PrimaryProxy, rt.State.GetSnapshot().Apps.First(a => a.Exe == "cursor.exe").Channel,
                        "把固定 IP 切回走代理后，State.Apps 必须同步更新，绝不可在网速轮询后回弹回固定 IP");

                    // 3. 模拟 global + 暂停态下用户一键「切回规则并恢复分流」：同时解除暂停、切回 rule、生效新名单！
                    mihomo.Mode = "global";
                    var swRes = await rt.SwitchToRuleAndResumeAsync();
                    AssertEx.True(swRes.Ok, swRes.Message);
                    AssertEx.Equal("rule", mihomo.Mode);
                    AssertEx.False(rt.State.GetSnapshot().Settings.RepairSuspended);
                    AssertEx.Contains("阿伟云", mihomo.EvaluateNewConnectionRoute("cursor.exe", @"D:\Cursor\cursor.exe"));
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>任意第三方订阅通用性压测矩阵：覆盖 ACL4SSR 漏网之鱼穿透、纯 proxy-providers 无内联节点、结构伪地址假节点、未知死节点实测跳板自愈、以及纯英文 IATA 码防误判。</summary>
        [TestFact]
        public async Task UniversalSubscriptionMatrix_CatchAllUnwrap_ProxyProviders_BogusEndpoints_DeadHopAutoHeal_AndIataRegions()
        {
            // 1. ACL4SSR 典型漏网之鱼订阅：MATCH 指向「🐟 漏网之鱼」（仅含 🚀 节点选择 / DIRECT），应自动穿透到真正主策略组「🚀 节点选择」
            string aclYaml =
                "mode: rule\n" +
                "proxies:\n" +
                "  - { name: \"NRT-01\", type: vless, server: 198.51.100.10, port: 443 }\n" +
                "  - { name: \"LAX-02\", type: vless, server: 198.51.100.11, port: 443 }\n" +
                "proxy-groups:\n" +
                "  - name: \"🚀 节点选择\"\n    type: select\n    proxies:\n      - \"♻️ 自动选择\"\n      - \"NRT-01\"\n      - \"LAX-02\"\n" +
                "  - name: \"♻️ 自动选择\"\n    type: url-test\n    proxies:\n      - \"NRT-01\"\n      - \"LAX-02\"\n" +
                "  - name: \"🐟 漏网之鱼\"\n    type: select\n    proxies:\n      - \"🚀 节点选择\"\n      - \"DIRECT\"\n" +
                "rules:\n" +
                "  - \"MATCH,🐟 漏网之鱼\"\n";
            AssertEx.Equal("🚀 节点选择", MihomoConfigPatcher.ExtractPrimaryPolicyGroup(aclYaml), "ACL4SSR 漏网之鱼必须自动穿透至真正主选节点组");

            // 2. 纯 proxy-providers 订阅（proxies 为空数组）：PP-STATIC-HOP 自动安全兜底至主策略组，绝不生成空 proxies 报 400
            string providerYaml =
                "mode: rule\n" +
                "proxy-providers:\n" +
                "  airportA:\n    type: http\n    url: https://example.invalid/sub\n" +
                "proxies: []\n" +
                "proxy-groups:\n" +
                "  - name: \"GlobalSelect\"\n    type: select\n    use:\n      - airportA\n" +
                "rules:\n" +
                "  - \"MATCH,GlobalSelect\"\n";
            var vault = new StaticChannelVault
            {
                Channels = new List<StaticChannelProfile>
                {
                    new StaticChannelProfile { Id = "default", Name = "固定1", Enabled = true, Protocol = "socks5", Host = "198.51.100.88", Port = 1080, HopMode = StaticHopMode.Auto, AutoBestHopNode = "OldSubDeadNode" }
                }
            };
            string builtProvider = MihomoConfigPatcher.BuildRuntimePayload(providerYaml, new List<AppRouteRule>(), SplitMode.Whitelist, vault);
            AssertEx.Contains("name: \"PP-STATIC-HOP\"", builtProvider);
            AssertEx.Contains("- \"GlobalSelect\"", builtProvider, "纯 proxy-providers 订阅必须将主策略组作为 PP-STATIC-HOP 合法兜底成员");

            // 3. 结构型伪地址假节点（零关键词依赖：无论起什么任意名字，只要 server 是 127.0.0.1 / 0.0.0.0 / 1.1.1.1 / baidu.com 或 port=0 全部自动剔除！）
            string bogusYaml =
                "mode: rule\n" +
                "proxies:\n" +
                "- name: ✨ Mystery Label 1\n  type: ss\n  server: 127.0.0.1\n  port: 443\n" +
                "- name: 🎉 Mystery Label 2\n  type: vless\n  server: 1.1.1.1\n  port: 80\n" +
                "- name: ⚡ Mystery Label 3\n  type: trojan\n  server: 198.51.100.5\n  port: 0\n" +
                "- name: NRT-01\n  type: anytls\n  server: 198.51.100.6\n  port: 443\n" +
                "proxy-groups:\n" +
                "- name: AnySub\n  type: select\n  proxies:\n    - ✨ Mystery Label 1\n    - NRT-01\n" +
                "rules:\n  - MATCH,AnySub\n";
            var usable = MihomoConfigPatcher.ExtractUsablePhysicalProxyNames(bogusYaml);
            AssertEx.Equal(1, usable.Count, "结构型假地址/零端口占位节点必须全部剔除");
            AssertEx.Equal("NRT-01", usable[0]);

            // 4. 未知命名死节点（名字和地址看起来都像真节点但实际不通）→ MeasureAllActiveStaticAsync 实测超时自动为自有跳板自愈换活节点，且主组 0 变动！
            string dataDir, cfgPath;
            string root = CreateTempEnv("AnyAirport", out dataDir, out cfgPath);
            try
            {
                File.WriteAllText(cfgPath,
                    "mode: rule\n" +
                    "proxies:\n" +
                    "  - { name: \"Mystery-Dead-Banner\", type: vless, server: 198.51.100.1, port: 443 }\n" +
                    "  - { name: \"NRT-01\", type: vless, server: 198.51.100.2, port: 443 }\n" +
                    "proxy-groups:\n" +
                    "  - name: \"AnyAirport\"\n    type: select\n    proxies:\n      - \"Mystery-Dead-Banner\"\n      - \"NRT-01\"\n" +
                    "rules:\n" +
                    "  - \"MATCH,AnyAirport\"\n",
                    new UTF8Encoding(false));

                var mihomo = new SimulatedMihomoKernel(cfgPath, primaryGroup: "AnyAirport") { PrimaryNow = "Mystery-Dead-Banner" };
                mihomo.DelayMatrix["Mystery-Dead-Banner"] = new Dictionary<string, int> { ["google"] = -1 };
                mihomo.DelayMatrix["NRT-01"] = new Dictionary<string, int> { ["google"] = 68, ["chatgpt"] = 180 };
                // 初始固定 IP 通过死跳板超时
                mihomo.DelayMatrix["PP-STATIC-OUT"] = new Dictionary<string, int> { ["google"] = -1, ["chatgpt"] = -1 };

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(vault, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    AssertEx.True((await rt.EnableRoutingNowAsync()).Ok);
                    await rt.RefreshAllAsync(false);
                    // 模拟一旦跳板切到活节点 NRT-01，PP-STATIC-OUT 立刻恢复通畅
                    mihomo.OnBeforeProbe = px =>
                    {
                        if (string.Equals(px, "PP-STATIC-OUT", StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(store.LoadVault().FindById("default").AutoBestHopNode, "NRT-01", StringComparison.OrdinalIgnoreCase))
                        {
                            mihomo.DelayMatrix["PP-STATIC-OUT"] = new Dictionary<string, int> { ["google"] = 188, ["chatgpt"] = 240 };
                        }
                    };
                    await rt.StaticTunnel.MeasureAllActiveStaticAsync();
                    AssertEx.Equal("NRT-01", store.LoadVault().FindById("default").AutoBestHopNode, "未知假节点导致固定 IP 超时时必须自动测通并自愈换到活跳板 NRT-01");
                    AssertEx.Equal("Mystery-Dead-Banner", mihomo.PrimaryNow, "固定 IP 跳板自愈绝不可擅自改动用户主策略组节点");
                    var rtSt = rt.State.GetSnapshot().StaticRuntimes.First(x => x.ChannelId == "default");
                    AssertEx.False(rtSt.TimedOut, "自愈换活跳板后固定 IP 测速应恢复正常不再超时");
                    AssertEx.Equal(188, rtSt.DelayMs);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }

            // 5. 纯英文 IATA 三字码识别 + 严防子串误判（Fiber ≠ DE, Business ≠ SG, Singapore SEA-01 == SG）
            AssertEx.Equal("JP", ProxyPicker.Core.Connectivity.RegionAndConnectivityPolicy.ParseRegionCode("NRT-01 Premium"));
            AssertEx.Equal("US", ProxyPicker.Core.Connectivity.RegionAndConnectivityPolicy.ParseRegionCode("LAX-02 Direct"));
            AssertEx.Equal("HK", ProxyPicker.Core.Connectivity.RegionAndConnectivityPolicy.ParseRegionCode("HKG-03 BGP"));
            AssertEx.Equal("SG", ProxyPicker.Core.Connectivity.RegionAndConnectivityPolicy.ParseRegionCode("Singapore SEA-01"));
            AssertEx.Equal("", ProxyPicker.Core.Connectivity.RegionAndConnectivityPolicy.ParseRegionCode("Fiber-01 Business"));
        }

        /// <summary>真机线 69 YAML 报错专项回归：0/2/4/混合缩进、null/[]/行内数组、UTF-8 BOM + ---/... 文档标记以及二次覆盖逐字节幂等。</summary>
        [TestFact]
        public void YamlIndentationMatrix_ZeroTwoFourSpaces_NullEmptyFlow_BomDocMarkers_AndExactIdempotency()
        {
            var vault = new StaticChannelVault
            {
                Channels = new List<StaticChannelProfile>
                {
                    new StaticChannelProfile
                    {
                        Id = "default", Name = "独立固定IP", Enabled = true, Protocol = "socks5",
                        Host = "203.0.113.10", Port = 1080, AllowUdp = false, HopMode = StaticHopMode.Auto
                    }
                }
            };
            var rules = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "cursor.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" },
                new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.PrimaryProxy }
            };

            // 1. Clash Verge / Go yaml.v3 真实 0 空格缩进（此前硬编码 2 空格在此触发 yaml: line 69: did not find expected key）
            string yaml0 =
                "mode: rule\n" +
                "proxies:\n" +
                "- name: JP-01\n" +
                "  type: ss\n" +
                "  server: 198.51.100.2\n" +
                "  port: 443\n" +
                "proxy-groups:\n" +
                "- name: MainGroup\n" +
                "  type: select\n" +
                "  proxies:\n" +
                "  - JP-01\n" +
                "rules:\n" +
                "- MATCH,MainGroup\n";

            string p0 = MihomoConfigPatcher.BuildRuntimePayload(yaml0, rules, SplitMode.Whitelist, vault);
            AssertEx.Contains("\n# PP-V4-STATIC-BEGIN\n- { name: \"PP-STATIC-OUT\"", p0, "0 空格 proxies 段注入必须 0 空格顶格对齐");
            AssertEx.Contains("\n# PP-V4-STATIC-BEGIN\n- name: \"PP-STATIC-HOP\"\n  type: select\n  proxies:\n    - \"JP-01\"", p0, "0 空格 proxy-groups 段注入必须保持 0/2/4 层级");
            AssertEx.Contains("\n# PP-V4-RULES-BEGIN\n- \"DOMAIN,pp-v4-live.proxypicker.invalid,DIRECT\"", p0, "0 空格 rules 段注入必须 0 空格顶格对齐");
            AssertEx.Contains("\n- MATCH,DIRECT\n# PP-V4-RULES-END\n- MATCH,MainGroup", p0, "0 空格 rules 段白名单兜底必须 0 空格顶格");

            // 二次打补丁必须 100% 逐字节幂等
            string p0Second = MihomoConfigPatcher.BuildRuntimePayload(p0, rules, SplitMode.Whitelist, vault);
            AssertEx.Equal(p0, p0Second, "重复调用 BuildRuntimePayload 必须 100% 逐字节幂等");

            // 干净还原不得残留任何托管项或标记
            string clean0 = MihomoConfigPatcher.BuildCleanRestorePayload(p0, "rule");
            AssertEx.False(clean0.Contains("PP-V4-"), "干净还原不得残留边界标记");
            AssertEx.False(clean0.Contains("PP-STATIC-OUT"), "干净还原不得残留固定代理");
            AssertEx.Contains("\n- name: JP-01\n", clean0, "原 0 缩进节点必须完好保留");

            // 2. 4 空格缩进 YAML：全部托管块精确对齐 4 空格（子级 6/8 空格）
            string yaml4 =
                "mode: rule\n" +
                "proxies:\n" +
                "    - name: JP-01\n" +
                "      type: ss\n" +
                "      server: 198.51.100.2\n" +
                "      port: 443\n" +
                "proxy-groups:\n" +
                "    - name: MainGroup\n" +
                "      type: select\n" +
                "      proxies:\n" +
                "          - JP-01\n" +
                "rules:\n" +
                "    - MATCH,MainGroup\n";
            string p4 = MihomoConfigPatcher.BuildRuntimePayload(yaml4, rules, SplitMode.Whitelist, vault);
            AssertEx.Contains("\n    # PP-V4-STATIC-BEGIN\n    - { name: \"PP-STATIC-OUT\"", p4, "4 空格 proxies 段必须精确对齐 4 空格");
            AssertEx.Contains("\n    - name: \"PP-STATIC-HOP\"\n      type: select\n      proxies:\n        - \"JP-01\"", p4, "4 空格 proxy-groups 段必须保持 4/6/8 层级");
            AssertEx.Contains("\n    - MATCH,DIRECT\n    # PP-V4-RULES-END", p4, "4 空格 rules 段必须精确对齐 4 空格");

            // 3. 混合缩进（proxies=0, proxy-groups=2, rules=4）各自独立探测互不串味
            string yamlMix =
                "mode: rule\n" +
                "proxies:\n" +
                "- name: JP-01\n  type: ss\n  server: 198.51.100.2\n  port: 443\n" +
                "proxy-groups:\n" +
                "  - name: MainGroup\n    type: select\n    proxies:\n      - JP-01\n" +
                "rules:\n" +
                "    - MATCH,MainGroup\n";
            string pMix = MihomoConfigPatcher.BuildRuntimePayload(yamlMix, rules, SplitMode.Whitelist, vault);
            AssertEx.Contains("\nproxies:\n# PP-V4-STATIC-BEGIN\n- { name: \"PP-STATIC-OUT\"", pMix);
            AssertEx.Contains("\nproxy-groups:\n  # PP-V4-STATIC-BEGIN\n  - name: \"PP-STATIC-HOP\"", pMix);
            AssertEx.Contains("\nrules:\n    # PP-V4-RULES-BEGIN\n    - \"DOMAIN,pp-v4-live.proxypicker.invalid,DIRECT\"", pMix);

            // 4. UTF-8 BOM + ---/... 文档标记 + proxies: null + rules: [] # comment + 行内 flow rules
            string yamlEdge = "\uFEFF---\nmode: rule\nproxies: null\nproxy-groups:\n- name: MainGroup\n  type: select\n  proxies:\n  - DIRECT\nrules: [] # empty\n...\n";
            string pEdge = MihomoConfigPatcher.BuildRuntimePayload(yamlEdge, rules, SplitMode.Whitelist, vault);
            AssertEx.False(pEdge.StartsWith("\uFEFF", StringComparison.Ordinal), "必须剥离文首 UTF-8 BOM");
            AssertEx.True(pEdge.StartsWith("---\nfind-process-mode: always\n", StringComparison.Ordinal), "find-process-mode 必须插在 --- 文档起始标记之后");
            AssertEx.Contains("\nproxies:\n  # PP-V4-STATIC-BEGIN\n", pEdge, "proxies: null 必须被规整为块列表后注入");
            AssertEx.Contains("\nrules:\n  # PP-V4-RULES-BEGIN\n", pEdge, "rules: [] # empty 必须被规整为块列表后注入");

            string yamlFlow = "mode: rule\nproxies:\n  - { name: \"JP-01\", type: ss, server: 198.51.100.2, port: 443 }\nproxy-groups:\n  - { name: \"MainGroup\", type: select, proxies: [\"JP-01\"] }\nrules: [\"DOMAIN,example.com,MainGroup\", \"MATCH,MainGroup\"]\n";
            string pFlow = MihomoConfigPatcher.BuildRuntimePayload(yamlFlow, rules, SplitMode.Whitelist, vault);
            AssertEx.Contains("\nrules:\n  # PP-V4-RULES-BEGIN\n", pFlow);
            AssertEx.Contains("\n  - \"DOMAIN,example.com,MainGroup\"\n  - \"MATCH,MainGroup\"\n", pFlow, "行内 flow 数组应展开为块列表保留原规则");
        }

        /// <summary>真机反馈防流氓专项回归：同开同关守望仅在 Clash 新启动时拉起一次，用户手动退出后只要 Clash 未重启绝不复活；关闭开关后守望线程自动退出。</summary>
        [TestFact]
        public void CompanionWatcher_EdgeTriggeredOnly_NeverRespawnsAfterManualExit_AndExitsWhenDisabled()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("MainGroup", out dataDir, out cfgPath);
            string tag = Guid.NewGuid().ToString("N").Substring(0, 8);
            string mainMutex = @"Local\PP_TestMain_" + tag;
            string stopEvent = @"Local\PP_TestStop_" + tag;
            string exitEvent = @"Local\PP_TestUserExit_" + tag;
            try
            {
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                var st = store.LoadSettings();
                st.Companion.FollowEnabled = true;
                st.Companion.FollowAppExe = "clash-verge.exe";
                AssertEx.True(store.SaveSettings(st, out err), err);

                var scanner = new FakeProcessScanner(); // 初始 Clash 未运行
                var activator = new CountingActivator();

                var watcherTask = Task.Run(() => TrafficAndCompanionService.RunStandaloneCompanionWatcher(
                    store, scanner, activator, @"C:\Mock\ProxyPicker.exe", mainMutex, stopEvent, exitEvent, pollIntervalMs: 25));

                // 1. Clash 未运行时绝不拉起
                Thread.Sleep(90);
                AssertEx.Equal(0, activator.LaunchCount, "Clash 未运行时守望不可拉起 ProxyPicker");

                // 2. Clash 首次启动：仅拉起 1 次；随后模拟用户手动退出（mainMutex 未持有）并等待多轮，绝不反复复活！
                scanner.Processes.Add(new ProcessSnapshot { Pid = 9001, Exe = "clash-verge.exe", FullPath = @"D:\Clash Verge\clash-verge.exe" });
                Thread.Sleep(220);
                AssertEx.Equal(1, activator.LaunchCount, "Clash 首次启动后，即便主进程被用户关闭也只能拉起 1 次，绝不流氓复活");

                // 3. Clash 关闭后再重新启动：允许下一次新会话再次随动拉起 1 次
                scanner.Processes.Clear();
                Thread.Sleep(140);
                scanner.Processes.Add(new ProcessSnapshot { Pid = 9002, Exe = "clash-verge.exe", FullPath = @"D:\Clash Verge\clash-verge.exe" });
                Thread.Sleep(180);
                AssertEx.Equal(2, activator.LaunchCount, "Clash 彻底重启后新会话允许再次随动拉起 1 次");

                // 4. 用户关闭同开同关：守望循环必须自行退出，不赖在后台
                st.Companion.FollowEnabled = false;
                AssertEx.True(store.SaveSettings(st, out err), err);
                AssertEx.True(watcherTask.Wait(1500), "关闭同开同关后，后台守望进程必须立即自行退出");
            }
            finally
            {
                try { using (var ev = EventWaitHandle.OpenExisting(stopEvent)) ev.Set(); } catch { }
                try { Directory.Delete(root, true); } catch { }
            }
        }

        sealed class CountingActivator : IWindowActivator
        {
            public int LaunchCount;
            public bool ActivateRunningProcessWindow(string exeName, string exePath = "") => true;
            public bool LaunchProcess(string filePath, string args = "", string workingDir = "")
            {
                Interlocked.Increment(ref LaunchCount);
                return true;
            }
        }

        /// <summary>独立复审 R01 / R02 / R08 专项回归：单条损坏、好坏混合、文件截断、正常清空、截断 settings.json 保守暂停 0 写、新用户首次打开 0 写。</summary>
        [TestFact]
        public async Task ReviewR01_R02_R08_CorruptedLedger_CorruptedSettings_AndNewUserFirstOpenZeroWrite()
        {
            var ch = new StaticChannelProfile { Id = "audit", Name = "audit", Host = "192.0.2.33", Port = 1080, Enabled = true, AllowUdp = false };
            var vault = new StaticChannelVault { Channels = new List<StaticChannelProfile> { ch } };
            var validRule = new AppRouteRule { Exe = "audit-agent.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "audit" };

            // 1. R01：单条损坏 / 好坏混合 / 文件截断三种样本全部必须识别为 ReadError 且 0 内核写入、保留原件
            foreach (var badSample in new[]
            {
                "payload:\n  - BROKEN_RECORD",
                "payload:\n  - PROCESS-NAME,audit-agent.exe,PP-STATIC-OUT-AUDIT\n  - BROKEN_MIXED",
                "TRUNCATED_WITHOUT_HEADER"
            })
            {
                string dataDir, cfgPath;
                string root = CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
                try
                {
                    var mihomo = new SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                    var red = new LogRedactor();
                    var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                    var store = new FileConfigStore(dataDir, red, audit);
                    string err;
                    AssertEx.True(store.SaveVault(vault, out err), err);
                    File.WriteAllText(store.RulesPath, badSample, new UTF8Encoding(false));

                    using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                    {
                        await rt.InitializeAsync(startBackgroundTimers: false);
                        var snap = rt.State.GetSnapshot();
                        AssertEx.Equal(IntentLoadState.ReadError, snap.IntentState, "损坏/混合/截断名单绝不可判为 EmptyList");
                        AssertEx.Equal(0, mihomo.PutCount, "损坏名单启动必须 0 次内核写入，绝不覆写全直连");
                        AssertEx.Equal(RoutingSyncState.Error, snap.Kernel.SyncState);
                        AssertEx.Equal(badSample, File.ReadAllText(store.RulesPath, Encoding.UTF8), "损坏名单原件必须完好保留");
                    }
                }
                finally { try { Directory.Delete(root, true); } catch { } }
            }

            // 2. R02：设置文件截断 '{'，哪怕有旧名单也必须识别为 ReadError、保守暂停且 0 次内核写入、原件不动
            {
                string dataDir, cfgPath;
                string root = CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
                try
                {
                    var mihomo = new SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                    var red = new LogRedactor();
                    var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                    var store = new FileConfigStore(dataDir, red, audit);
                    string err;
                    AssertEx.True(store.SaveVault(vault, out err), err);
                    AssertEx.True(store.SaveRules(new List<AppRouteRule> { validRule }, out err), err);
                    File.WriteAllText(store.SettingsPath, "{", new UTF8Encoding(false));

                    using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                    {
                        await rt.InitializeAsync(startBackgroundTimers: false);
                        var snap = rt.State.GetSnapshot();
                        AssertEx.Equal(SettingsLoadState.ReadError, snap.SettingsState);
                        AssertEx.True(snap.Settings.RepairSuspended, "损坏设置必须保守置为暂停态");
                        AssertEx.Equal(0, mihomo.PutCount, "损坏设置启动必须 0 次内核写入");
                        AssertEx.Equal("{", File.ReadAllText(store.SettingsPath, Encoding.UTF8), "损坏设置原件必须保留");

                        // 通过安全恢复入口重建为暂停态：仍然 0 写内核
                        var resetRes = await rt.ResetCorruptedSettingsToPausedAsync();
                        AssertEx.True(resetRes.Ok, resetRes.Message);
                        AssertEx.Equal(0, mihomo.PutCount);
                        AssertEx.True(store.LoadSettings().RepairSuspended);
                    }
                }
                finally { try { Directory.Delete(root, true); } catch { } }
            }

            // 3. R08：全新目录首次打开 0 写、不建账本；显式开启空白名单后才按 DIRECT 接管
            {
                string dataDir, cfgPath;
                string root = CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
                try
                {
                    var mihomo = new SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                    var red = new LogRedactor();
                    var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                    var store = new FileConfigStore(dataDir, red, audit);
                    using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                    {
                        AssertEx.False(store.HasSavedRulesFile);
                        await rt.InitializeAsync(startBackgroundTimers: false);
                        AssertEx.False(store.HasSavedRulesFile, "首次打开未点开启前不可自动建账本");
                        AssertEx.Equal(0, mihomo.PutCount, "首次打开未点开启前必须 0 次内核写入");
                        AssertEx.Contains("ScenarioGroup", mihomo.EvaluateNewConnectionRoute("control.exe", @"C:\Fixture\control.exe"));

                        var en = await rt.EnableRoutingNowAsync();
                        AssertEx.True(en.Ok, en.Message);
                        AssertEx.True(store.HasSavedRulesFile);
                        AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("control.exe", @"C:\Fixture\control.exe"));
                    }
                }
                finally { try { Directory.Delete(root, true); } catch { } }
            }
        }

        /// <summary>独立复审 R03 / R04 / R05 专项回归：控制失联暂停不假报成功且恢复后补撤、严禁通道流量冒充 ExitVerified、规则顺序与非例外提前 DIRECT 必须报红。</summary>
        [TestFact]
        public async Task ReviewR03_R04_R05_PauseControllerUnavailable_NoFakeExitVerified_AndStrictRuleOrderAudit()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            try
            {
                var ch = new StaticChannelProfile { Id = "audit", Name = "audit", Host = "192.0.2.33", Port = 1080, Enabled = true, AllowUdp = false };
                var vault = new StaticChannelVault { Channels = new List<StaticChannelProfile> { ch } };
                var rule = new AppRouteRule { Exe = "audit-agent.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = ch.Id };
                var rules = new List<AppRouteRule> { rule };

                var mihomo = new SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                mihomo.DelayMatrix[ch.ClashProxyName] = new Dictionary<string, int> { ["google"] = 12, ["chatgpt"] = 25 };
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(vault, out err);
                store.SaveRules(rules, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 1. R04：有 10 字节固定通道流量 + 延迟，但无独立公网出口探测 -> 绝不可标 ExitVerified，VerifiedExitHint 必须为空！
                    rt.State.Update(s =>
                    {
                        s.StaticRuntimes.Clear();
                        s.StaticRuntimes.Add(new StaticRuntimeStatus { ChannelId = ch.Id, InKernel = true, DelayMs = 12, HealthStage = StaticHealthStage.ChannelReachable });
                    });
                    mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c1", Process = rule.Exe, Host = "service.invalid", Chains = new List<string> { ch.ClashProxyName }, UploadBytes = 10 });
                    rt.Traffic.PollOnce();
                    var st = rt.State.GetSnapshot().StaticRuntimes[0];
                    AssertEx.Equal(StaticHealthStage.ChannelReachable, st.HealthStage, "无独立公网出口探测绝不可升级为 ExitVerified");
                    AssertEx.True(st.ObservedChannelTraffic, "应独立记录已观察到通道流量");
                    AssertEx.Equal("", st.VerifiedExitHint, "绝不可拿配置的代理入口 Host:Port 充当已核实出口");

                    // 仅当显式提供完整四要素独立观测且未过期才升格为 ExitVerified；过期后自动撤销
                    AssertEx.True(rt.StaticTunnel.RecordIndependentExitObservation(ch.Id, "198.51.100.88", "198.51.100.88", "independent-echo", DateTime.UtcNow));
                    AssertEx.Equal(StaticHealthStage.ExitVerified, rt.State.GetSnapshot().StaticRuntimes[0].HealthStage);
                    AssertEx.False(rt.StaticTunnel.RecordIndependentExitObservation(ch.Id, "198.51.100.88", "198.51.100.88", "independent-echo", DateTime.UtcNow.AddMinutes(-20)));
                    AssertEx.Equal(StaticHealthStage.ChannelReachable, rt.State.GetSnapshot().StaticRuntimes[0].HealthStage, "过期观测必须撤销 ExitVerified");

                    // 2. R03：控制接口离线或 401 时点击暂停，必须返回 Ok=false、状态为 Error（非干净 Suspended），待控制恢复后自动补做撤销！
                    mihomo.SimulateOffline = true;
                    var pauseOffline = await rt.Routing.RestoreCleanKernelAsync(markSuspended: true);
                    AssertEx.False(pauseOffline.Ok, "控制接口失联时暂停绝不可假报已交还订阅");
                    AssertEx.Equal(RoutingSyncState.Error, rt.State.GetSnapshot().Kernel.SyncState);
                    AssertEx.True(store.LoadSettings().RepairSuspended && store.LoadSettings().PendingRestoreOnReconnect);

                    mihomo.SimulateOffline = false;
                    mihomo.SimulateAuthError = true;
                    var pause401 = await rt.Routing.RestoreCleanKernelAsync(markSuspended: true);
                    AssertEx.False(pause401.Ok, "401 认证失败时暂停绝不可假报成功");
                    mihomo.SimulateAuthError = false;

                    // 模拟重启或控制恢复后自动补撤：重新初始化自动补做未完成的撤销并核验无残留哨兵
                    using (var rtRecovered = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                    {
                        await rtRecovered.InitializeAsync(startBackgroundTimers: false);
                        AssertEx.False(rtRecovered.Routing.VerifySentinelPresentInKernel(), "控制恢复后必须补做未完成的撤销并清除哨兵");
                        AssertEx.Equal(RoutingSyncState.Suspended, rtRecovered.State.GetSnapshot().Kernel.SyncState);
                        AssertEx.False(store.LoadSettings().PendingRestoreOnReconnect);
                    }
                }

                // 3. R05：规则顺序核验——UDP 守卫排在主规则之后、或非例外 DOMAIN 提前 DIRECT，均必须报红！
                var liveNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ch.ClashProxyName };
                var sentinel = new KernelHealthAuditor.LiveRuleRecord { Type = "Domain", Payload = MihomoConfigPatcher.MemorySentinelDomain, Proxy = "DIRECT" };
                var guard = new KernelHealthAuditor.LiveRuleRecord { Type = "AND", Payload = "((NETWORK,UDP),(PROCESS-NAME,audit-agent.exe))", Proxy = "REJECT" };
                var main = new KernelHealthAuditor.LiveRuleRecord { Type = "ProcessName", Payload = rule.Exe, Proxy = ch.ClashProxyName };
                var last = new KernelHealthAuditor.LiveRuleRecord { Type = "Match", Payload = "", Proxy = "DIRECT" };

                var okRep = KernelHealthAuditor.Audit(rules, rules, SplitMode.Whitelist, vault, "ScenarioGroup", liveNames, new List<KernelHealthAuditor.LiveRuleRecord> { sentinel, guard, main, last }, true, true);
                AssertEx.True(okRep.AllHealthy, okRep.Summary);

                // 真机 mihomo v1.19.33 /rules API 真实驼峰格式：((Network,udp) && (ProcessName,...)) 与 ProcessPathRegex 必须精准识别，绝不误报缺 UDP 防护！
                var mihomoCamelGuard = new KernelHealthAuditor.LiveRuleRecord { Type = "AND", Payload = "((Network,udp) && (ProcessName,audit-agent.exe))", Proxy = "REJECT" };
                var pathRule = new AppRouteRule { PathRegex = @"(?i)^C:\\Apps\\Agent\\", Channel = RouteChannel.StaticChannel, StaticChannelId = ch.Id };
                var mihomoCamelPathGuard = new KernelHealthAuditor.LiveRuleRecord { Type = "AND", Payload = @"((Network,udp) && (ProcessPathRegex,(?i)^C:\\Apps\\Agent\\))", Proxy = "REJECT" };
                var mainPath = new KernelHealthAuditor.LiveRuleRecord { Type = "ProcessPathRegex", Payload = pathRule.PathRegex, Proxy = ch.ClashProxyName };
                var realFmtRules = new List<AppRouteRule> { rule, pathRule };
                var realFmtRep = KernelHealthAuditor.Audit(realFmtRules, realFmtRules, SplitMode.Whitelist, vault, "ScenarioGroup", liveNames,
                    new List<KernelHealthAuditor.LiveRuleRecord> { sentinel, mihomoCamelGuard, mihomoCamelPathGuard, main, mainPath, last }, true, true);
                AssertEx.True(realFmtRep.AllHealthy, "真实 mihomo 驼峰 AND 规则格式必须核验通过：" + realFmtRep.Summary);

                var lateGuardRep = KernelHealthAuditor.Audit(rules, rules, SplitMode.Whitelist, vault, "ScenarioGroup", liveNames, new List<KernelHealthAuditor.LiveRuleRecord> { sentinel, main, guard, last }, true, true);
                AssertEx.False(lateGuardRep.AllHealthy, "UDP 防穿透排在进程规则之后必须报红");

                var hijackedDirectRep = KernelHealthAuditor.Audit(rules, rules, SplitMode.Whitelist, vault, "ScenarioGroup", liveNames, new List<KernelHealthAuditor.LiveRuleRecord> { sentinel, new KernelHealthAuditor.LiveRuleRecord { Type = "Domain", Payload = "service.invalid", Proxy = "DIRECT" }, guard, main, last }, true, true);
                AssertEx.False(hijackedDirectRep.AllHealthy, "非回环/LAN/载体例外的提前 DIRECT 规则必须报红");
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>独立复审 R07 / R09 / R10 专项回归：载体 KuaijiasuCore.exe 禁代理直连、同名多目录精确关单行/路径不误关 B/C、连接监视器支持路径规则与不同固定通道 ID。</summary>
        [TestFact]
        public async Task ReviewR07_R09_R10_CarrierProtection_ExactSingleConnectionAndPathReconnect_AndSameNameMonitorDrift()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            try
            {
                const string aPath = @"C:\AuditAlpha\agent.exe";
                const string bPath = @"C:\AuditBeta\agent.exe";
                const string cPath = @"C:\AuditControl\other.exe";

                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "agent.exe", FullPath = aPath },
                        new ProcessSnapshot { Pid = 200, ParentPid = 1, Exe = "agent.exe", FullPath = bPath },
                        new ProcessSnapshot { Pid = 300, ParentPid = 1, Exe = "other.exe", FullPath = cPath }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                var chA = new StaticChannelProfile { Id = "audit", Name = "audit", Host = "192.0.2.33", Port = 1080, Enabled = true, AllowUdp = false };
                var chOther = new StaticChannelProfile { Id = "other", Name = "other", Host = "192.0.2.44", Port = 1080, Enabled = true, AllowUdp = false };
                var vault = new StaticChannelVault { Channels = new List<StaticChannelProfile> { chA, chOther } };
                string err;
                store.SaveVault(vault, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 1. R07：KuaijiasuCore.exe 必须被识别为受保护载体，拒绝保存为代理，且生效后保持 DIRECT
                    AssertEx.True(AppCatalog.IsProxyClientExe("KuaijiasuCore.exe"));
                    var carrierRes = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "KuaijiasuCore.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.False(carrierRes.Ok, "禁止将载体进程 KuaijiasuCore.exe 保存为代理");

                    // 2. R10：按精确路径把 A 绑到固定通道 audit，B/C 直连；分别注入 DIRECT / 普通代理 / 错固定通道 other / 正确通道 audit 四种观测
                    var prA = new AppRouteRule { PathRegex = ProcessTreeRouter.ExactFileRegexFor(aPath), Channel = RouteChannel.StaticChannel, StaticChannelId = "audit" };
                    AssertEx.True((await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule> { prA }, SplitMode.Whitelist)).Ok);
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("KuaijiasuCore.exe", @"C:\Fixture\KuaijiasuCore.exe"));

                    mihomo.ActiveConnections.Clear();
                    mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "A-direct", Process = "agent.exe", ProcessPath = aPath, Host = "svc.invalid", Chains = new List<string> { "DIRECT" }, UploadBytes = 10 });
                    mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "A-primary", Process = "agent.exe", ProcessPath = aPath, Host = "svc.invalid", Chains = new List<string> { "ScenarioGroup", "JP-01" }, UploadBytes = 10 });
                    mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "A-wrong-static", Process = "agent.exe", ProcessPath = aPath, Host = "svc.invalid", Chains = new List<string> { chOther.ClashProxyName }, UploadBytes = 10 });
                    mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "A-ok", Process = "agent.exe", ProcessPath = aPath, Host = "svc.invalid", Chains = new List<string> { chA.ClashProxyName }, UploadBytes = 10 });
                    mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "B", Process = "agent.exe", ProcessPath = bPath, Host = "svc.invalid", Chains = new List<string> { "DIRECT" }, UploadBytes = 10 });
                    mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "C", Process = "other.exe", ProcessPath = cPath, Host = "svc.invalid", Chains = new List<string> { "DIRECT" }, UploadBytes = 10 });
                    rt.Traffic.PollOnce();

                    var conns = rt.State.GetSnapshot().Connections.ToDictionary(x => x.Id);
                    AssertEx.Equal(RouteChannel.StaticChannel, conns["A-direct"].ExpectedChannel);
                    AssertEx.True(conns["A-direct"].IsMismatched, "路径规则 A 走 DIRECT 必须报红错路");
                    AssertEx.True(conns["A-primary"].IsMismatched, "路径规则 A 走普通代理必须报红错路");
                    AssertEx.True(conns["A-wrong-static"].IsMismatched, "路径规则 A 走错到另一个固定通道 ID 必须报红错路");
                    AssertEx.False(conns["A-ok"].IsMismatched, "路径规则 A 走正确固定通道 ID 不应错路");
                    AssertEx.Equal(RouteChannel.Direct, conns["B"].ExpectedChannel);
                    AssertEx.False(conns["B"].IsMismatched);
                    AssertEx.Equal(RouteChannel.Direct, conns["C"].ExpectedChannel);
                    AssertEx.False(conns["C"].IsMismatched);

                    // 3. R09：单行连接定向关闭只关 A-direct，绝不关 B/C 或 A 的其他连接；无路径歧义应用重连拒绝盲关；带精确路径应用重连只关 A 不碰 B/C！
                    var closeSingle = await rt.Routing.CloseVerifiedSingleConnectionAsync(conns["A-direct"]);
                    AssertEx.True(closeSingle.Ok, closeSingle.Message);
                    AssertEx.Equal(1, mihomo.ClosedConnectionIds.Count);
                    AssertEx.Equal("A-direct", mihomo.ClosedConnectionIds[0]);
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("B"));
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("C"));

                    int ambiguousClosed = await rt.Routing.ExplicitReconnectAppsAsync(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "agent.exe" });
                    AssertEx.Equal(0, ambiguousClosed, "同名多目录且未传精确路径时必须拒绝盲关");

                    int exactPathClosed = await rt.Routing.ExplicitReconnectAppsAsync(
                        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "agent.exe" },
                        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { aPath });
                    AssertEx.Equal(3, exactPathClosed, "传精确路径 aPath 时仅关闭 A 剩余的 3 条连接");
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("B"), "精确路径重连 A 绝不可关 B");
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("C"), "精确路径重连 A 绝不可关 C");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>独立复审 R11 与两项补充路径回归：切换主策略组内核拒收不返回 true、导入保险箱内核拒收返回 PartialSuccess 且不丢磁盘、切跳板失败或回读不一致绝不更新当前跳板。</summary>
        [TestFact]
        public async Task ReviewR11_AndExtraPaths_PrimaryGroupRejectNotTrue_VaultImportPartialSuccess_AndAutoHopSwitchFailureNoFakeUpdate()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            string donorRoot = Path.Combine(root, "donor");
            Directory.CreateDirectory(donorRoot);
            try
            {
                var ch = new StaticChannelProfile { Id = "audit", Name = "audit", Host = "192.0.2.33", Port = 1080, Enabled = true, AllowUdp = false, HopMode = StaticHopMode.Auto, AutoBestHopNode = "OldHop" };
                var vault = new StaticChannelVault { Channels = new List<StaticChannelProfile> { ch } };
                var rules = new List<AppRouteRule> { new AppRouteRule { Exe = "audit-agent.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = ch.Id } };

                var mihomo = new SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                mihomo.DelayMatrix[ch.ClashProxyName] = new Dictionary<string, int> { ["google"] = 12, ["chatgpt"] = 25 };
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(vault, out err);
                store.SaveRules(rules, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 1. R11：保存主策略组时内核拒绝推送（400）→ 必须返回 false（且详细结果标记 PartialSuccess=true）
                    mihomo.FailNextPut = true;
                    bool selOk = await rt.SelectPrimaryPolicyGroupAsync("ScenarioGroup");
                    AssertEx.False(selOk, "主策略组提交被内核拒绝时绝不可返回 true");

                    // 2. 补充路径 #1：导入加密保险箱但内核拒绝推送 → 磁盘写入新 Host（未丢失），但返回 Ok=false & PartialSuccess=true（绝不报绿）
                    var donorStore = new FileConfigStore(donorRoot, red, audit);
                    var donorVault = vault.Clone();
                    donorVault.Channels[0].Host = "192.0.2.74";
                    donorStore.SaveVault(donorVault, out err);
                    byte[] blob;
                    AssertEx.True(donorStore.ExportPortableVault("StrongPass#2026", out blob, out err), err);
                    string pkgPath = Path.Combine(root, "test.ppvault");
                    File.WriteAllBytes(pkgPath, blob);

                    mihomo.FailNextPut = true;
                    var impRes = await rt.ImportPortableVaultFromFileAsync(pkgPath, "StrongPass#2026");
                    AssertEx.False(impRes.Ok, "内核拒绝推送时导入结果不可为 Ok=true 误导报绿");
                    AssertEx.True(impRes.PartialSuccess, "必须标明 PartialSuccess=true（磁盘已存未丢失）");
                    AssertEx.Equal("192.0.2.74", store.LoadVault().Channels[0].Host);

                    // 3. 补充路径 #2：切跳板失败与回读不一致时，绝不可更新磁盘 AutoBestHopNode 或内存 CurrentHopNode！
                    mihomo.LiveProxyNames.Add("🇯🇵日本-A(流量)");
                    mihomo.LiveProxyNames.Add(ch.ClashHopGroupName);
                    mihomo.LiveProxyNames.Add(ch.ClashProxyName);
                    mihomo.DelayMatrix["🇯🇵日本-A(流量)"] = new Dictionary<string, int> { ["google"] = 50 };
                    await rt.RefreshAllAsync(false);

                    mihomo.FailNextSwitchGroup = true;
                    bool swFail = await rt.StaticTunnel.OptimizeAutoHopAsync(ch.Id, default, isAutomatic: false, onlyOnDeadHop: true);
                    AssertEx.False(swFail, "切跳板被内核拒绝时必须返回 false");
                    AssertEx.Equal("OldHop", store.LoadVault().FindById(ch.Id).AutoBestHopNode, "切跳板失败绝不可写入新 AutoBestHopNode");

                    mihomo.ForceHopReadbackNow = "StaleWrongNode";
                    bool swMismatch = await rt.StaticTunnel.OptimizeAutoHopAsync(ch.Id, default, isAutomatic: false, onlyOnDeadHop: true);
                    mihomo.ForceHopReadbackNow = "";
                    AssertEx.False(swMismatch, "切组回读与目标不一致时必须返回 false");
                    AssertEx.Equal("OldHop", store.LoadVault().FindById(ch.Id).AutoBestHopNode, "切组回读不一致绝不可更新 AutoBestHopNode");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>魔鬼真机排雷回归：1) IDE 终端拉起 verge-mihomo 载体子进程绝不派生进代理规则；2) MSIX/Store 软件自动升级旧 KnownAppPaths 后推送与刷新核验 100% 一致不误报失步。</summary>
        [TestFact]
        public async Task LiveDevilAuditRegression_CarrierChildNotDerived_AndUpgradedMsixPathNoAuditDrift()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            try
            {
                const string oldPkgExe = @"C:\Program Files\WindowsApps\OpenAI.Codex_26.1120.6357.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe";
                const string newPkgExe = @"C:\Program Files\WindowsApps\OpenAI.Codex_26.1201.9999.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe";
                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "antigravity.exe", FullPath = @"C:\Apps\Antigravity\Antigravity.exe" },
                        new ProcessSnapshot { Pid = 11, ParentPid = 10, Exe = "powershell.exe", FullPath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" },
                        new ProcessSnapshot { Pid = 12, ParentPid = 11, Exe = "verge-mihomo.exe", FullPath = @"D:\Clash Verge\verge-mihomo.exe" },
                        new ProcessSnapshot { Pid = 20, ParentPid = 1, Exe = "chatgpt.exe", FullPath = newPkgExe }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                var st = store.LoadSettings();
                st.KnownAppPaths["chatgpt.exe"] = oldPkgExe; // 模拟旧版本 Store 包路径遗留在 settings.json
                AssertEx.True(store.SaveSettings(st, out err), err);
                AssertEx.True(store.SaveRules(new List<AppRouteRule>
                {
                    new AppRouteRule { Exe = "antigravity.exe", Channel = RouteChannel.PrimaryProxy },
                    new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.PrimaryProxy }
                }, out err), err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    await rt.RefreshAllAsync(false);
                    var snap = rt.State.GetSnapshot();
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, snap.Kernel.SyncState, "载体子进程与升级后的 Store 路径均不可导致刷新核验失步：" + snap.StatusMessage);
                    AssertEx.True(snap.Kernel.RulesApplied);
                    AssertEx.False(mihomo.LastPutYaml.Contains("OpenAI\\.Codex_26\\.1120"), "已升级的旧版 Store 包路径不应被写入内核造成刷新失步");
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("verge-mihomo.exe", @"D:\Clash Verge\verge-mihomo.exe"), "从 IDE 终端拉起的 verge-mihomo.exe 载体必须始终直连");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 真机截图回归 #1：Windows 商店/MSIX 应用由 sihost -> svchost -> services -> wininit 拉起时，
        /// 向上溯源必须在系统会话边界停步，绝不可把 ChatGPT 专属跨包 node.exe 误判为与 wininit.exe 共用；
        /// 且全局共享 node.exe / cmd.exe / powershell.exe 绝不可被算入专属后台组件。
        /// </summary>
        [TestFact]
        public void LiveScreenshotRegression_MsixWininitBoundary_AndExclusiveChildFilter()
        {
            const string chatgptExe = @"C:\Program Files\WindowsApps\OpenAI.Codex_26.1123.13983.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe";
            const string chatgptCrossNode = @"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1201-1055-0_26.1201.1055.0_x64__3k8sg7r9htsxt\dependencies\node\bin\node.exe";
            const string antiExe = @"C:\Apps\Antigravity\Antigravity.exe";
            const string antiLangSrv = @"C:\Apps\Antigravity\resources\bin\language_server.exe";
            const string globalNode = @"D:\nodejs\node.exe";

            var procs = new List<ProcessSnapshot>
            {
                new ProcessSnapshot { Pid = 2204, ParentPid = 1724, Exe = "wininit.exe", FullPath = "" },
                new ProcessSnapshot { Pid = 2276, ParentPid = 2204, Exe = "services.exe", FullPath = "" },
                new ProcessSnapshot { Pid = 3828, ParentPid = 2276, Exe = "svchost.exe", FullPath = "" },
                new ProcessSnapshot { Pid = 13080, ParentPid = 3828, Exe = "sihost.exe", FullPath = @"C:\Windows\system32\sihost.exe" },
                new ProcessSnapshot { Pid = 29396, ParentPid = 13080, Exe = "ChatGPT.exe", FullPath = chatgptExe },
                new ProcessSnapshot { Pid = 10444, ParentPid = 29396, Exe = "node.exe", FullPath = chatgptCrossNode },
                new ProcessSnapshot { Pid = 8032, ParentPid = 4388, Exe = "explorer.exe", FullPath = @"C:\Windows\Explorer.EXE" },
                new ProcessSnapshot { Pid = 23172, ParentPid = 8032, Exe = "Antigravity.exe", FullPath = antiExe },
                new ProcessSnapshot { Pid = 23736, ParentPid = 23172, Exe = "language_server.exe", FullPath = antiLangSrv },
                new ProcessSnapshot { Pid = 21100, ParentPid = 23736, Exe = "node.exe", FullPath = globalNode },
                new ProcessSnapshot { Pid = 21101, ParentPid = 23172, Exe = "powershell.exe", FullPath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" }
            };
            var rules = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.PrimaryProxy },
                new AppRouteRule { Exe = "antigravity.exe", Channel = RouteChannel.PrimaryProxy }
            };

            var exp = ProcessTreeRouter.ExpandRulesWithProcessTree(rules, procs, null, null);
            AssertEx.False(exp.SharedRuntimeWarnings.Any(w => w.ConflictingApps.Contains("wininit.exe", StringComparer.OrdinalIgnoreCase)),
                "MSIX 应用绝不可被误判为与 wininit.exe 共用进程");
            AssertEx.True(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("CodexPrimaryRuntime", StringComparison.OrdinalIgnoreCase) >= 0),
                "ChatGPT 专属跨包运行时必须正常被收录进代理规则");
            AssertEx.False(exp.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf("nodejs", StringComparison.OrdinalIgnoreCase) >= 0),
                "全局共享 D:\\nodejs\\node.exe 依然不可被抢占写入规则");

            var viewItems = AppCatalog.BuildAppViewList(rules, procs, null, null, null, null, null);
            var antiRow = viewItems.First(a => a.Exe.Equals("antigravity.exe", StringComparison.OrdinalIgnoreCase));
            AssertEx.True(antiRow.ChildExes.Contains("language_server.exe", StringComparer.OrdinalIgnoreCase), "专属子组件 language_server.exe 必须保留");
            AssertEx.False(antiRow.ChildExes.Contains("node.exe", StringComparer.OrdinalIgnoreCase), "全局共享 D:\\nodejs\\node.exe 不可混入专属后台组件");
            AssertEx.False(antiRow.ChildExes.Contains("powershell.exe", StringComparer.OrdinalIgnoreCase), "系统终端外壳不可混入专属后台组件");
        }

        /// <summary>
        /// 真机截图回归 #2：绑固定 IP 的软件连接本机 127.0.0.1 / ::1 / 局域网直连，以及全局共享 node.exe 直连，
        /// 绝不可误报为 HasLegacyRouteConnection / IsMismatched；唯有真实外网旧连接才准确标出“含旧连接走旧出口”且不误染红点。
        /// </summary>
        [TestFact]
        public async Task LiveScreenshotRegression_LoopbackLanDirectNotLegacy_AndSharedChildNotPollutingStaticApp()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            try
            {
                const string antiExe = @"C:\Apps\Antigravity\Antigravity.exe";
                const string antiLangSrv = @"C:\Apps\Antigravity\resources\bin\language_server.exe";
                const string globalNode = @"D:\nodejs\node.exe";
                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "Antigravity.exe", FullPath = antiExe },
                        new ProcessSnapshot { Pid = 101, ParentPid = 100, Exe = "language_server.exe", FullPath = antiLangSrv },
                        new ProcessSnapshot { Pid = 102, ParentPid = 101, Exe = "node.exe", FullPath = globalNode }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                // 仅存在合法本机 IPC（127.0.0.1 / ::1 / 192.168.1.5）与全局共享 node.exe 的直连 + 正常固定 IP 外网连接
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-local-v4", Process = "Antigravity.exe", ProcessPath = antiExe, Host = "127.0.0.1", Rule = "IP-CIDR", RulePayload = "127.0.0.0/8", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-local-v6", Process = "language_server.exe", ProcessPath = antiLangSrv, Host = "::1", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-lan", Process = "Antigravity.exe", ProcessPath = antiExe, Host = "192.168.1.20", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-shared-node", Process = "node.exe", ProcessPath = globalNode, Host = "registry.npmjs.org", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-static-ok", Process = "Antigravity.exe", ProcessPath = antiExe, Host = "generativelanguage.googleapis.com", Chains = new List<string> { StaticChannelProfile.DefaultProxyName } });

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                string err;
                store.SaveVault(new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile> { new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = true, Host = "198.51.100.55", Port = 1080 } }
                }, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    var saveRes = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "antigravity.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" }
                    }, SplitMode.Whitelist);
                    AssertEx.True(saveRes.Ok, saveRes.Message);

                    // 单应用用公共 node.exe 且无多应用冲突时，底栏保持正常绿色
                    AssertEx.Equal("ok", rt.State.GetSnapshot().StatusTone, "无多应用冲突时底栏不应染黄");

                    await rt.RefreshAllAsync(false);
                    rt.Traffic.PollOnce();
                    var snap1 = rt.State.GetSnapshot();
                    var app1 = snap1.Apps.First(a => a.Exe.Equals("antigravity.exe", StringComparison.OrdinalIgnoreCase));
                    AssertEx.False(app1.HasLegacyRouteConnection, "本机 127.0.0.1/LAN 直连及全局 node.exe 直连绝不可触发旧连接未切换告警");
                    AssertEx.False(app1.IsMismatched, "合法本机/LAN 直连绝不可标错路");
                    AssertEx.Equal("已观察: 固定 IP", app1.ObservedRouteText);
                    AssertEx.False(snap1.Connections.Any(c => c.Id == "c-local-v4" && c.IsMismatched), "127.0.0.1 直连在连接表不可标错路");

                    // 注入一条真实外网旧普通代理连接（建连时间早于规则生效时间）后，必须准确标出 HasLegacyRouteConnection=true 且含“旧连接”文案（不混染红点）
                    mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "c-real-legacy", Process = "Antigravity.exe", ProcessPath = antiExe, Host = "daily-cloudcode-pa.googleapis.com", Chains = new List<string> { "ScenarioGroup", "🇯🇵日本-A(流量)" }, StartTimeUtc = DateTime.UtcNow.AddMinutes(-5) });
                    await rt.RefreshAllAsync(false);
                    rt.Traffic.PollOnce();
                    var app2 = rt.State.GetSnapshot().Apps.First(a => a.Exe.Equals("antigravity.exe", StringComparison.OrdinalIgnoreCase));
                    AssertEx.True(app2.HasLegacyRouteConnection, "真实外网旧普通代理连接必须准确标出 HasLegacyRouteConnection");
                    AssertEx.Contains("旧连接", app2.ObservedRouteText);
                    AssertEx.False(app2.IsMismatched, "温和保留的旧会话不应混进 IsMismatched 染红报错");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        static string ComputeSha256(string path)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(path))
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
        }
    }
}
