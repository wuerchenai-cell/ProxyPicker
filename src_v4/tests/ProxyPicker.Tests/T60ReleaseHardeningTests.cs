using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core;
using ProxyPicker.Core.Connectivity;
using ProxyPicker.Core.Json;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Security;
using ProxyPicker.Engine;
using ProxyPicker.Platform.Storage;

namespace ProxyPicker.Tests
{
    /// <summary>
    /// T60 正式发布整改核心回归与红转绿反例测试集（A01–A07）。
    /// </summary>
    public sealed class T60ReleaseHardeningTests
    {
        /// <summary>
        /// T60 §1 / A01 核心反例：
        /// 用户选择固定出口，内核只观察到一条公网 DIRECT 连接且建立时间未知、无任何固定出口样本时：
        /// 1) 绝不可归类为 HasLegacyRouteConnection=true（无时间证据不能当“旧连接”）；
        /// 2) 绝不可清空 IsMismatched（必须诚实反映公网直连与固定出口冲突）；
        /// 3) 观测文案绝不可声称“新连接已生效”或把未知年龄连接说成旧连接。
        /// </summary>
        [TestFact]
        public void T60_A01_FixedExit_DirectUnknownAge_MustNotClaimLegacyOrNewActive()
        {
            var conns = new List<LiveConnectionItem>
            {
                new LiveConnectionItem
                {
                    Id = "conn-unknown-age-direct",
                    Process = "sample-client.exe",
                    ProcessPath = @"C:\Apps\SampleClient\sample-client.exe",
                    Host = "example.com",
                    Chains = new List<string> { "DIRECT" },
                    ExpectedChannel = RouteChannel.StaticChannel,
                    IsMismatched = true
                }
            };

            var index = ConnectionClassifier.BuildObservationIndex(conns);
            var obs = ConnectionClassifier.EvaluateForApp(
                index,
                RouteChannel.StaticChannel,
                "sample-client.exe",
                @"C:\Apps\SampleClient\sample-client.exe",
                null,
                null);

            AssertEx.False(obs.HasLegacyRouteConnection, "建立时间未知的公网直连绝不可归类为已证实旧连接（r11 误判根因）");
            AssertEx.True(obs.IsMismatched, "固定出口软件仅观察到未知建连时间的公网直连时，不可抹掉错路标记");
            AssertEx.Equal(AppObservationVerdict.UnknownAgeConflict, obs.Verdict, "必须归类为 UnknownAgeConflict");
            AssertEx.True(
                obs.ObservedRouteText.IndexOf("新连接已生效", StringComparison.Ordinal) < 0 &&
                obs.ObservedRouteText.IndexOf("含旧连接", StringComparison.Ordinal) < 0,
                "不得在无新样本且建连时间未知时输出误导文案，实际=" + obs.ObservedRouteText);
            AssertEx.True(
                obs.ObservedRouteText.IndexOf("直连", StringComparison.Ordinal) >= 0 &&
                obs.ObservedRouteText.IndexOf("未知", StringComparison.Ordinal) >= 0,
                "应明确说明观察到直连且建立时间未知，实际=" + obs.ObservedRouteText);
        }

        /// <summary>
        /// T60 §1.3 / A01 完整五情形矩阵：
        /// 验证已证旧连接、生效后新错路、旧连接绝不遮盖新错路、新旧并存、以及本机/局域网直连豁免。
        /// </summary>
        [TestFact]
        public void T60_A01_FixedExit_FiveObservationCases_AndNoLegacyMaskingNewMismatch()
        {
            DateTime effectiveAt = new DateTime(2026, 12, 5, 10, 0, 0, DateTimeKind.Utc);
            string exe = "biz-app.exe";
            string path = @"C:\Apps\BizApp\biz-app.exe";

            // 1) 仅已证实早于生效的旧连接，无新样本 -> LegacyOnly，绝不说“新连接已生效”
            var onlyLegacy = new List<LiveConnectionItem>
            {
                new LiveConnectionItem { Id = "old-1", Process = exe, ProcessPath = path, Host = "service.example", Chains = new List<string> { "DIRECT" }, StartTimeUtc = effectiveAt.AddSeconds(-30) }
            };
            var obs1 = ConnectionClassifier.EvaluateForApp(
                ConnectionClassifier.BuildObservationIndex(onlyLegacy, effectiveAt, null),
                RouteChannel.StaticChannel, exe, path, null, null, StaticChannelProfile.DefaultProxyName, SplitMode.Whitelist, true);
            AssertEx.Equal(AppObservationVerdict.LegacyOnly, obs1.Verdict);
            AssertEx.True(obs1.HasLegacyRouteConnection);
            AssertEx.False(obs1.ObservedRouteText.Contains("新连接已生效"));

            // 2) 既有已证旧连接，又出现生效后的新公网直连 -> 新错路绝对压过旧连接，绝不遮盖！
            var legacyPlusNewMismatch = new List<LiveConnectionItem>
            {
                new LiveConnectionItem { Id = "old-1", Process = exe, ProcessPath = path, Host = "old.example", Chains = new List<string> { "DIRECT" }, StartTimeUtc = effectiveAt.AddSeconds(-30) },
                new LiveConnectionItem { Id = "new-bad", Process = exe, ProcessPath = path, Host = "new.example", Chains = new List<string> { "DIRECT" }, StartTimeUtc = effectiveAt.AddSeconds(5) }
            };
            var obs2 = ConnectionClassifier.EvaluateForApp(
                ConnectionClassifier.BuildObservationIndex(legacyPlusNewMismatch, effectiveAt, null),
                RouteChannel.StaticChannel, exe, path, null, null, StaticChannelProfile.DefaultProxyName, SplitMode.Whitelist, true);
            AssertEx.Equal(AppObservationVerdict.NewMismatch, obs2.Verdict, "任何旧连接绝不可遮盖生效后的新错路");
            AssertEx.True(obs2.IsMismatched);
            AssertEx.True(obs2.HasNewMismatch);
            AssertEx.Equal(1, obs2.ObservedNewMismatchCount);
            AssertEx.Equal(1, obs2.ObservedLegacyCount);

            // 3) 临界 ±1 秒窗口的连接必须判 Unknown，不可猜测归类为旧连接或新连接
            var boundaryConn = new List<LiveConnectionItem>
            {
                new LiveConnectionItem { Id = "edge-1", Process = exe, ProcessPath = path, Host = "edge.example", Chains = new List<string> { "DIRECT" }, StartTimeUtc = effectiveAt.AddMilliseconds(-400) }
            };
            var obs3 = ConnectionClassifier.EvaluateForApp(
                ConnectionClassifier.BuildObservationIndex(boundaryConn, effectiveAt, null),
                RouteChannel.StaticChannel, exe, path, null, null, StaticChannelProfile.DefaultProxyName, SplitMode.Whitelist, true);
            AssertEx.Equal(AppObservationVerdict.UnknownAgeConflict, obs3.Verdict, "±1s 临界模糊窗口必须保守判 UnknownAgeConflict");
            AssertEx.False(obs3.HasLegacyRouteConnection);

            // 4) 同时存在已证旧连接与走固定出口的新连接 -> MixedLegacyAndMatched，并列汇总两类
            var mixed = new List<LiveConnectionItem>
            {
                new LiveConnectionItem { Id = "old-1", Process = exe, ProcessPath = path, Host = "old.example", Chains = new List<string> { "DIRECT" }, StartTimeUtc = effectiveAt.AddSeconds(-20) },
                new LiveConnectionItem { Id = "new-ok", Process = exe, ProcessPath = path, Host = "new.example", Chains = new List<string> { StaticChannelProfile.DefaultProxyName }, StartTimeUtc = effectiveAt.AddSeconds(10) }
            };
            var obs4 = ConnectionClassifier.EvaluateForApp(
                ConnectionClassifier.BuildObservationIndex(mixed, effectiveAt, null),
                RouteChannel.StaticChannel, exe, path, null, null, StaticChannelProfile.DefaultProxyName, SplitMode.Whitelist, true);
            AssertEx.Equal(AppObservationVerdict.MixedLegacyAndMatched, obs4.Verdict);
            AssertEx.True(obs4.HasLegacyRouteConnection);
            AssertEx.True(obs4.HasNewMatchedConnection);
            AssertEx.Equal(1, obs4.ObservedNewMatchedCount);

            // 5) 仅合法本机回环 / LAN 直连 -> LocalOnly，绝不误报错路或旧连接
            var localOnly = new List<LiveConnectionItem>
            {
                new LiveConnectionItem { Id = "lan-1", Process = exe, ProcessPath = path, Host = "127.0.0.1", Chains = new List<string> { "DIRECT" } },
                new LiveConnectionItem { Id = "lan-2", Process = exe, ProcessPath = path, Host = "192.168.1.5", Chains = new List<string> { "DIRECT" } }
            };
            var obs5 = ConnectionClassifier.EvaluateForApp(
                ConnectionClassifier.BuildObservationIndex(localOnly, effectiveAt, null),
                RouteChannel.StaticChannel, exe, path, null, null, StaticChannelProfile.DefaultProxyName, SplitMode.Whitelist, true);
            AssertEx.Equal(AppObservationVerdict.LocalOnly, obs5.Verdict);
            AssertEx.False(obs5.IsMismatched);
            AssertEx.False(obs5.HasLegacyRouteConnection);
        }

        /// <summary>
        /// T60 §1.4 / A01 固定公网出口核实四态：未核实、一致已核实、与预期不一致（ExitMismatch）。
        /// </summary>
        [TestFact]
        public async Task T60_A01_StaticExitVerification_DistinguishesVerifiedMismatchAndPending()
        {
            string dataDir, cfgPath;
            string root = DualAgentLongConnectionHarnessTests.CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            try
            {
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                var mihomo = new DualAgentLongConnectionHarnessTests.SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                string err;
                store.SaveVault(new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "固定出口A", Enabled = true, Host = "198.51.100.10", Port = 1080 }
                    }
                }, out err);
                store.SaveRules(new List<AppRouteRule>
                {
                    new AppRouteRule { Exe = "biz-app.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" }
                }, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new DualAgentLongConnectionHarnessTests.FakeProcessScanner(),
                    new DualAgentLongConnectionHarnessTests.NoopActivator(), new DualAgentLongConnectionHarnessTests.NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(false);
                    bool mismatchRet = rt.StaticTunnel.RecordIndependentExitObservation("default", "203.0.113.99", "198.51.100.10", "independent-receiver", DateTime.UtcNow);
                    AssertEx.False(mismatchRet, "实测出口与预期不一致时绝不可返回核实通过");
                    var stMismatch = rt.State.GetSnapshot().StaticRuntimes.First(x => x.ChannelId == "default");
                    AssertEx.Equal(StaticHealthStage.ExitMismatch, stMismatch.HealthStage, "出口不一致必须明确落入 ExitMismatch");
                    AssertEx.Contains("不一致", stMismatch.StageLabel);

                    bool matchRet = rt.StaticTunnel.RecordIndependentExitObservation("default", "198.51.100.10", "198.51.100.10", "independent-receiver", DateTime.UtcNow);
                    AssertEx.True(matchRet, "独立核实四要素齐备且匹配时应返回通过");
                    var stOk = rt.State.GetSnapshot().StaticRuntimes.First(x => x.ChannelId == "default");
                    AssertEx.Equal(StaticHealthStage.ExitVerified, stOk.HealthStage);
                    AssertEx.Contains("已核实", stOk.StageLabel);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// T60 §2 / A02 反例：
        /// 兼容模式（未设置的应用跟随订阅）下清空所有应用规则后，故障报告绝不可声称“全部直连 (DIRECT)”。
        /// </summary>
        [TestFact]
        public void T60_A02_CompatMode_EmptyRules_IncidentReportMustNotSayAllDirect()
        {
            var recorder = new IncidentRecorder(new LogRedactor());
            var snap = new AppStateSnapshot
            {
                Kernel = new KernelSnapshot
                {
                    Connected = true,
                    ClientName = "Clash Verge",
                    Mode = "rule",
                    SyncState = RoutingSyncState.KernelConfirmed,
                    PrimaryPolicyGroup = "Proxy",
                    PrimaryOutboundNode = "Node-A"
                },
                Settings = new AppSettingsData
                {
                    Mode = SplitMode.Compat,
                    RepairSuspended = false
                },
                SavedRules = new List<AppRouteRule>()
            };

            var report = recorder.CaptureIncident(snap, incidentsDir: "");
            AssertEx.True(report.Findings.Count >= 1, "应输出默认规则说明项");
            string expected = report.Findings[0].ExpectedRoute ?? "";
            AssertEx.False(expected.IndexOf("全部直连", StringComparison.Ordinal) >= 0,
                "兼容模式清空规则后绝不可声称全部直连，实际=" + expected);
            AssertEx.True(expected.IndexOf("订阅", StringComparison.Ordinal) >= 0,
                "兼容模式清空规则后应明确说明未设置的应用跟随订阅，实际=" + expected);
            AssertEx.Contains(ProductInfo.BuildId, report.FullRedactedMarkdown, "故障报告必须携带 BuildId");
        }

        /// <summary>
        /// T60 §2.2 / A02：白名单模式与兼容模式清空应用规则后的内核实际路由、状态栏与故障报告一致性验收。
        /// </summary>
        [TestFact]
        public async Task T60_A02_WhitelistVsCompat_ClearRules_StatusAndKernelRouteAlignment()
        {
            string dataDir, cfgPath;
            string root = DualAgentLongConnectionHarnessTests.CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            try
            {
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                var mihomo = new DualAgentLongConnectionHarnessTests.SimulatedMihomoKernel(cfgPath, "ScenarioGroup");

                using (var rt = new ProxyPickerRuntime(mihomo, store, new DualAgentLongConnectionHarnessTests.FakeProcessScanner(),
                    new DualAgentLongConnectionHarnessTests.NoopActivator(), new DualAgentLongConnectionHarnessTests.NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(false);

                    // 1) 白名单模式保存后清空 -> 未设应用默认直连
                    var r1 = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "app-a.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.True(r1.Ok, r1.Message);

                    var c1 = await rt.Routing.ClearSavedListAsync();
                    AssertEx.True(c1.Ok, c1.Message);
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("unset.exe", @"C:\Apps\unset.exe"));
                    AssertEx.Contains("默认直连", rt.State.GetSnapshot().StatusMessage);

                    // 2) 兼容模式保存后清空 -> 未设应用跟随订阅主组，状态栏与诊断绝不可说“默认直连”或“全部直连”
                    var r2 = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "app-a.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Compat);
                    AssertEx.True(r2.Ok, r2.Message);

                    var c2 = await rt.Routing.ClearSavedListAsync();
                    AssertEx.True(c2.Ok, c2.Message);
                    string routeCompat = mihomo.EvaluateNewConnectionRoute("unset.exe", @"C:\Apps\unset.exe");
                    AssertEx.True(routeCompat.StartsWith("ScenarioGroup", StringComparison.OrdinalIgnoreCase),
                        "兼容模式清空后未设置应用必须跟随原订阅，实际=" + routeCompat);
                    string statusCompat = rt.State.GetSnapshot().StatusMessage;
                    AssertEx.Contains("跟随订阅", statusCompat);
                    AssertEx.False(statusCompat.Contains("全部直连"), "兼容模式清空状态栏绝不可说全部直连: " + statusCompat);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// T60 §2.3 / A03：控制接口失联时暂停绝不假报“规则已恢复”，并在控制恢复后可通过 RecheckPendingRestoreAsync 真实补撤并回读核实。
        /// </summary>
        [TestFact]
        public async Task T60_A03_OfflinePause_HonestPendingRestore_AndRecheckRecovery()
        {
            string dataDir, cfgPath;
            string root = DualAgentLongConnectionHarnessTests.CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            try
            {
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                var mihomo = new DualAgentLongConnectionHarnessTests.SimulatedMihomoKernel(cfgPath, "ScenarioGroup");

                using (var rt = new ProxyPickerRuntime(mihomo, store, new DualAgentLongConnectionHarnessTests.FakeProcessScanner(),
                    new DualAgentLongConnectionHarnessTests.NoopActivator(), new DualAgentLongConnectionHarnessTests.NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(false);
                    var apply = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "app-a.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.True(apply.Ok, apply.Message);

                    // 模拟控制接口失联后点击暂停
                    mihomo.SimulateOffline = true;
                    var pauseFail = await rt.Routing.RestoreCleanKernelAsync(markSuspended: true);
                    AssertEx.False(pauseFail.Ok, "控制接口失联时暂停绝不可返回 Ok=true");
                    var snapFail = rt.State.GetSnapshot();
                    AssertEx.True(snapFail.Settings.RepairSuspended, "暂停意图必须已保存");
                    AssertEx.True(snapFail.Settings.PendingRestoreOnReconnect, "必须记录待补撤销标志");
                    AssertEx.Equal(RoutingSyncState.Error, snapFail.Kernel.SyncState);
                    AssertEx.Contains("恢复未确认", snapFail.StatusMessage);

                    // 控制接口恢复后，执行一键重新检查恢复结果
                    mihomo.SimulateOffline = false;
                    var recheck = await rt.RecheckPendingRestoreAsync();
                    AssertEx.True(recheck.Ok, recheck.Message);
                    AssertEx.False(rt.Routing.VerifySentinelPresentInKernel(), "补撤完成后内核不可再残留托管哨兵");
                    var snapDone = rt.State.GetSnapshot();
                    AssertEx.True(snapDone.Settings.RepairSuspended);
                    AssertEx.False(snapDone.Settings.PendingRestoreOnReconnect);
                    AssertEx.Equal(RoutingSyncState.Suspended, snapDone.Kernel.SyncState);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// T60 §4 / A06 反例：
        /// 仅更改应用进程名（如 chrome.exe vs office-app.exe），不得触发按浏览器名硬编码绑定 ChatGPT 探测的行为。
        /// </summary>
        [TestFact]
        public void T60_A06_BrowserProcessName_MustNotChangeHealthProbeTargets()
        {
            var rulesWithChrome = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "claude.exe", Channel = RouteChannel.PrimaryProxy },
                new AppRouteRule { Exe = "chrome.exe", Channel = RouteChannel.PrimaryProxy }
            };
            var rulesWithGeneric = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "claude.exe", Channel = RouteChannel.PrimaryProxy },
                new AppRouteRule { Exe = "office-app.exe", Channel = RouteChannel.PrimaryProxy }
            };

            var targetsChrome = RegionAndConnectivityPolicy.BuildFastFailoverTargets(rulesWithChrome)
                .Select(t => t.Id).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            var targetsGeneric = RegionAndConnectivityPolicy.BuildFastFailoverTargets(rulesWithGeneric)
                .Select(t => t.Id).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();

            AssertEx.Equal(
                string.Join(",", targetsGeneric),
                string.Join(",", targetsChrome),
                "同一配置仅改应用进程名为 chrome.exe 绝不可推断为 ChatGPT 并改变探测目标集合");
        }

        /// <summary>
        /// T60 §4 / A06：验证新用户默认通用办公预设、默认手动控制线路、各业务预设及自定义 URL 目标解析。
        /// </summary>
        [TestFact]
        public void T60_A06_ProbePresetsAndCustomTargets_DefaultGeneralOfficeAndManualFailover()
        {
            var defSettings = new AppSettingsData();
            AssertEx.False(defSettings.AutoFailoverEnabled, "新用户默认必须手动控制线路（关闭自动换线）");
            AssertEx.Equal(ProbePresetKind.GeneralOffice, defSettings.ProbePreset, "新用户默认测试预设必须为通用办公");

            var office = RegionAndConnectivityPolicy.BuildProbeTargets(ProbePresetKind.GeneralOffice);
            AssertEx.False(office.Any(t => t.Id == "chatgpt"), "通用办公预设不应绑定 ChatGPT");
            AssertEx.True(office.Count >= 3);

            var dev = RegionAndConnectivityPolicy.BuildProbeTargets(ProbePresetKind.Developer);
            AssertEx.True(dev.Any(t => t.Id == "github"), "开发协作预设应包含 GitHub");

            var ai = RegionAndConnectivityPolicy.BuildProbeTargets(ProbePresetKind.AiServices);
            AssertEx.True(ai.Any(t => t.Id == "chatgpt"), "保留的 AI 服务预设应包含 ChatGPT");

            var custom = RegionAndConnectivityPolicy.BuildProbeTargets(ProbePresetKind.Custom, new[]
            {
                "企业门户|https://portal.example.com/health",
                "https://docs.example.org/",
                "ftp://invalid.example.com/"
            });
            AssertEx.Equal(2, custom.Count, "仅保留合法 http/https 自定义测试目标");
            AssertEx.Equal("企业门户", custom[0].DisplayName);
            AssertEx.Equal("docs.example.org", custom[1].DisplayName);
        }

        /// <summary>
        /// T60 §5.4 / §5.5：验证升级前按来源版本自动留档 upgrade_backups + manifest.json，且诊断输出携带统一 BuildId。
        /// </summary>
        [TestFact]
        public async Task T60_UpgradeBackupManifest_AndBuildIdTraceability()
        {
            string dataDir, cfgPath;
            string root = DualAgentLongConnectionHarnessTests.CreateTempEnv("ScenarioGroup", out dataDir, out cfgPath);
            try
            {
                // 预置旧版（不含 lastWrittenBuildId）配置文件
                File.WriteAllText(Path.Combine(dataDir, "settings.json"), "{\"mode\":\"whitelist\",\"repairSuspended\":false}", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dataDir, "pp-whitelist.yaml"), "payload:\n  - PROCESS-NAME,legacy-app.exe,PP-FIXED\n", new UTF8Encoding(false));

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                var st = store.LoadSettings();
                st.ProbePreset = ProbePresetKind.Developer;
                string err;
                AssertEx.True(store.SaveSettings(st, out err), err);

                // 核对升级前版本化备份快照及 manifest.json
                string bakRoot = Path.Combine(dataDir, "upgrade_backups");
                AssertEx.True(Directory.Exists(bakRoot), "首次升级写入前必须创建 upgrade_backups 目录");
                var subDirs = Directory.GetDirectories(bakRoot);
                AssertEx.Equal(1, subDirs.Length, "应生成一个按时间戳和来源版本命名的备份子目录");
                string manifestPath = Path.Combine(subDirs[0], "manifest.json");
                AssertEx.True(File.Exists(manifestPath), "备份目录必须包含 manifest.json");
                var manifestObj = JsonCodec.ParseObject(File.ReadAllText(manifestPath, Encoding.UTF8));
                AssertEx.Equal(ProductInfo.BuildId, JsonCodec.Str(manifestObj, "toBuild", ""));
                AssertEx.True(File.Exists(Path.Combine(subDirs[0], "settings.json")));
                AssertEx.True(File.Exists(Path.Combine(subDirs[0], "pp-whitelist.yaml")));
                // 同时兼容旧版 v4_migration_backup
                AssertEx.True(File.Exists(Path.Combine(dataDir, "v4_migration_backup", "settings.json.pre_v4.bak")));

                // 核对诊断摘要包含 BuildId 和测试预设
                var mihomo = new DualAgentLongConnectionHarnessTests.SimulatedMihomoKernel(cfgPath, "ScenarioGroup");
                using (var rt = new ProxyPickerRuntime(mihomo, store, new DualAgentLongConnectionHarnessTests.FakeProcessScanner(),
                    new DualAgentLongConnectionHarnessTests.NoopActivator(), new DualAgentLongConnectionHarnessTests.NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(false);
                    string diag = rt.BuildDiagnosticSummary();
                    AssertEx.Contains(ProductInfo.BuildId, diag, "--diag 诊断摘要必须携带 BuildId");
                    AssertEx.Contains("开发协作", diag, "--diag 诊断摘要必须展示当前测试预设");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }
    }
}
