using System;
using System.Collections.Generic;
using System.Linq;
using ProxyPicker.Core;
using ProxyPicker.Core.Connectivity;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Security;
using ProxyPicker.Core.Yaml;

namespace ProxyPicker.Tests
{
    public sealed class CoreUnitTests
    {
        [TestFact]
        public void ProductInfo_VersionIsV400()
        {
            AssertEx.Equal("ProxyPicker", ProductInfo.Name);
            AssertEx.Equal("4.0.0", ProductInfo.Version);
        }

        [TestFact]
        public void SharedPortableFolder_TwoIndependentAgents_StrictIsolation()
        {
            var procs = new List<ProcessSnapshot>
            {
                new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "agent-a.exe", FullPath = @"D:\PortableSuite\agent-a.exe" },
                new ProcessSnapshot { Pid = 20, ParentPid = 1, Exe = "agent-b.exe", FullPath = @"D:\PortableSuite\agent-b.exe" }
            };
            var res = ProcessTreeRouter.ExpandRulesWithProcessTree(
                new List<AppRouteRule> { new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy } },
                procs,
                null,
                null,
                dir => new[] { @"D:\PortableSuite\agent-a.exe", @"D:\PortableSuite\agent-b.exe" });

            AssertEx.False(res.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.EndsWith(@"PortableSuite\\", StringComparison.OrdinalIgnoreCase)),
                "共享便携目录绝不可生成覆盖父目录的整树正则");
            AssertEx.True(res.ExpandedRules.Any(r => r.IsPathRule && r.PathRegex.IndexOf(@"agent-a\.exe$", StringComparison.OrdinalIgnoreCase) >= 0),
                "应退化为仅精确匹配 agent-a.exe 单文件");
        }

        [TestFact]
        public void RegionParser_FlagEmoji_Keywords_AndTrafficUnitGuard()
        {
            AssertEx.Equal("JP", RegionAndConnectivityPolicy.ParseRegionCode("🇯🇵日本-Y(流量)"));
            AssertEx.Equal("US", RegionAndConnectivityPolicy.ParseRegionCode("西美-F(通用)"));
            AssertEx.Equal("SG", RegionAndConnectivityPolicy.ParseRegionCode("狮城-01 100GB"));
            AssertEx.Equal("", RegionAndConnectivityPolicy.ParseRegionCode("高速专线 100GB"), "100GB 绝不可误判为英国 GB");
            AssertEx.Equal("GB", RegionAndConnectivityPolicy.ParseRegionCode("🇬🇧英国-伦敦-01"));
        }

        [TestFact]
        public void PickBestCandidate_PrefersAllPassedAndChatGptReachableOverFasterBrokenNode()
        {
            var fastBroken = new ChannelConnectivityReport
            {
                OutboundNode = "🇯🇵日本-假活",
                Services = new List<ServiceProbeResult>
                {
                    new ServiceProbeResult { TargetId = "google", Reachable = true, DelayMs = 45 },
                    new ServiceProbeResult { TargetId = "chatgpt", Reachable = false, DelayMs = -1 }
                }
            };
            var allGood = new ChannelConnectivityReport
            {
                OutboundNode = "🇯🇵日本-全通",
                Services = new List<ServiceProbeResult>
                {
                    new ServiceProbeResult { TargetId = "google", Reachable = true, DelayMs = 95 },
                    new ServiceProbeResult { TargetId = "chatgpt", Reachable = true, DelayMs = 240 }
                }
            };

            var best = RegionAndConnectivityPolicy.PickBestCandidate(new[] { fastBroken, allGood });
            AssertEx.Equal("🇯🇵日本-全通", best.OutboundNode);
        }

        [TestFact]
        public void HealthAuditor_CatchesMissingStaticProxy_RejectedPolicy_AndExtraPreMatchRule()
        {
            var vault = new StaticChannelVault
            {
                Channels = new List<StaticChannelProfile>
                {
                    new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = true, Host = "198.51.100.1", Port = 1080 }
                }
            };
            var saved = new List<AppRouteRule>
            {
                new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy }
            };
            var liveRules = new List<KernelHealthAuditor.LiveRuleRecord>
            {
                new KernelHealthAuditor.LiveRuleRecord { Type = "ProcessName", Payload = "agent-a.exe", Proxy = "REJECT" },
                new KernelHealthAuditor.LiveRuleRecord { Type = "ProcessName", Payload = "unchecked.exe", Proxy = "Proxy" },
                new KernelHealthAuditor.LiveRuleRecord { Type = "Match", Payload = "", Proxy = "DIRECT" }
            };

            var report = KernelHealthAuditor.Audit(saved, saved, SplitMode.Whitelist, vault, "Proxy", new HashSet<string>(), liveRules);
            AssertEx.False(report.AllHealthy);
            AssertEx.Equal(1, report.MissingStaticProxies.Count);
            AssertEx.Equal(1, report.WrongPolicyRules.Count);
            AssertEx.Equal(1, report.UnexpectedPreMatchRules.Count);
        }

        [TestFact]
        public void YamlPatcher_StripsMarkedStaleStaticProxies_AndFiltersCrossSubscriptionHops()
        {
            // 按 T59 G08 修正：仅剥离带完整成对托管标记的旧托管块，非托管区同名用户节点应避让不删除
            string staleYaml =
                "proxies:\n" +
                "  # PP-V4-STATIC-BEGIN\n" +
                "  - { name: \"PP-STATIC-OUT\", type: socks5, server: 198.51.100.1, port: 1080 }\n" +
                "  # PP-V4-STATIC-END\n" +
                "  - { name: \"🇯🇵新机场节点\", type: vless, server: 198.51.100.2, port: 443 }\n" +
                "proxy-groups:\n" +
                "  # PP-V4-STATIC-BEGIN\n" +
                "  - name: \"PP-STATIC-HOP\"\n    type: select\n    proxies:\n      - \"旧机场幽灵节点\"\n" +
                "  # PP-V4-STATIC-END\n" +
                "  - name: \"Proxy\"\n    type: select\n    proxies:\n      - \"🇯🇵新机场节点\"\n" +
                "rules:\n" +
                "  - \"MATCH,Proxy\"\n";

            var vault = new StaticChannelVault
            {
                Channels = new List<StaticChannelProfile>
                {
                    new StaticChannelProfile
                    {
                        Id = "default", Enabled = true, Host = "198.51.100.9", Port = 443,
                        HopMode = StaticHopMode.Auto, AutoBestHopNode = "旧机场幽灵节点"
                    }
                }
            };

            string built = MihomoConfigPatcher.BuildRuntimePayload(staleYaml, new List<AppRouteRule>(), SplitMode.Whitelist, vault);
            int countOut = built.Split(new[] { "PP-STATIC-OUT" }, StringSplitOptions.None).Length - 1;
            AssertEx.Equal(1, countOut, "不得出现重复的 PP-STATIC-OUT 定义");
            AssertEx.False(built.Contains("旧机场幽灵节点"), "跨订阅切换必须过滤掉不存在的旧机场节点");
            AssertEx.Contains("🇯🇵新机场节点", built);
        }

        [TestFact]
        public void Redactor_MasksPasswordAndQuickStaticParseWorks()
        {
            StaticChannelProfile p;
            string err;
            AssertEx.True(RegionAndConnectivityPolicy.TryParseQuickStaticEndpoint("socks5://alice:SuperSecret!@198.51.100.7:1080", out p, out err));
            AssertEx.Equal("198.51.100.7", p.Host);
            AssertEx.Equal(1080, p.Port);
            AssertEx.Equal("alice", p.Username);
            AssertEx.Equal("SuperSecret!", p.Password);

            var red = new LogRedactor();
            red.RegisterVault(new StaticChannelVault { Channels = new List<StaticChannelProfile> { p } });
            string masked = red.Apply("连接 socks5://alice:SuperSecret!@198.51.100.7:1080 失败 password=SuperSecret!");
            AssertEx.False(masked.Contains("SuperSecret!"));
            AssertEx.False(masked.Contains("198.51.100.7"));
        }
    }
}
