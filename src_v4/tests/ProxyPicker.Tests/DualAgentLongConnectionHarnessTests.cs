using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Json;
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
    /// v4.0 核心铁血验收台：「双 Agent 长连接验收台」（完全隔离临时目录，零碰本机真实 Clash）。
    /// 逐一验真：谁走了哪条路、谁被断开、界面状态是否属实。
    /// </summary>
    public sealed class DualAgentLongConnectionHarnessTests
    {
        /// <summary>支持完整解析 YAML 规则、实时评估新连接出口、跟踪长连接断开、模拟 Clash 重载的隔离模拟内核。</summary>
        internal sealed class SimulatedMihomoKernel : IMihomoClient
        {
            public ClientEnvironment Env { get; }
            public string Mode { get; set; } = "rule";
            public string PrimaryGroupName { get; set; } = "🚀 节点选择";
            public string PrimaryNow { get; set; } = "🇯🇵日本-A(流量)";
            public string AutoGroupNow { get; set; } = "🇯🇵日本-S(流量)";
            public string AutoGroupFixed { get; set; } = "🇯🇵日本-S(流量)";
            public List<string> UnfixedGroups { get; } = new List<string>();
            public List<string> ClosedConnectionIds { get; } = new List<string>();
            public List<LiveConnectionItem> ActiveConnections { get; } = new List<LiveConnectionItem>();
            public List<KernelHealthAuditor.LiveRuleRecord> LiveRules { get; } = new List<KernelHealthAuditor.LiveRuleRecord>();
            public HashSet<string> LiveProxyNames { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public Dictionary<string, Dictionary<string, int>> DelayMatrix { get; } = new Dictionary<string, Dictionary<string, int>>(StringComparer.OrdinalIgnoreCase);
            public string LastPutYaml { get; private set; } = "";
            public int PutCount { get; private set; }
            public int SwitchGroupCount { get; private set; }
            public int PatchModeCount { get; private set; }
            public bool FailNextPut { get; set; }
            public bool SimulatePutTimeoutButApplied { get; set; }
            public bool RejectAndRules { get; set; }
            public Action<string> OnConnectionClosed { get; set; }
            public Action<string> OnBeforeProbe { get; set; }

            public bool SimulateOffline { get; set; }
            public ClientEnvironment CurrentEnvironment => Env;
            public ClientEnvironment RefreshEnvironment(bool force = false) => Env;

            public SimulatedMihomoKernel(string fakeConfigPath, string primaryGroup = "🚀 节点选择")
            {
                PrimaryGroupName = primaryGroup;
                Env = new ClientEnvironment
                {
                    ClientName = "Clash Verge Rev (Simulated)",
                    ClientExe = "clash-verge.exe",
                    ConfigPath = fakeConfigPath,
                    PipeName = "sim-mihomo"
                };
                ResetBaseProxiesAndRules();
            }

            public void ResetBaseProxiesAndRules()
            {
                LiveProxyNames.Clear();
                foreach (var n in new[] { PrimaryGroupName, "♻️ 自动选择", "GLOBAL", "🇯🇵日本-A(流量)", "🇯🇵日本-S(流量)", "🇯🇵日本-Y(流量)", "🇸🇬新加坡-01(流量)" })
                    LiveProxyNames.Add(n);
                LiveRules.Clear();
                LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord { Type = "Match", Payload = "", Proxy = PrimaryGroupName });
            }

            /// <summary>模拟 Clash 重载订阅或重启内核：内存规则与动态固定 IP 瞬间被清空回初始订阅！</summary>
            public void SimulateClashReloadOrRestart()
            {
                ResetBaseProxiesAndRules();
            }

            /// <summary>二参便捷重载（兼容外部隔离脚本直接评估 TCP 外网路由）。</summary>
            public string EvaluateNewConnectionRoute(string exeName, string processPath)
                => EvaluateNewConnectionRoute(exeName, processPath, "tcp", "api.openai.com");

            /// <summary>按当前内核真实规则顺序评估某进程的新连接最终路由出口（支持本机回环、局域网段与域名规则）！</summary>
            public string EvaluateNewConnectionRoute(string exeName, string processPath, string network = "tcp", string destHostOrIp = "api.openai.com")
            {
                if (Mode.Equals("global", StringComparison.OrdinalIgnoreCase)) return "GLOBAL";
                if (Mode.Equals("direct", StringComparison.OrdinalIgnoreCase)) return "DIRECT";

                string normExe = ProcessTreeRouter.NormalizeExe(exeName);
                string host = (destHostOrIp ?? "").Trim();
                foreach (var r in LiveRules)
                {
                    if (r.Type.Equals("Domain", StringComparison.OrdinalIgnoreCase))
                    {
                        if (string.Equals(r.Payload, host, StringComparison.OrdinalIgnoreCase))
                            return ResolveFinalPolicy(r.Proxy);
                        continue;
                    }
                    if (r.Type.Equals("DomainSuffix", StringComparison.OrdinalIgnoreCase))
                    {
                        if (host.Equals(r.Payload, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + r.Payload, StringComparison.OrdinalIgnoreCase))
                            return ResolveFinalPolicy(r.Proxy);
                        continue;
                    }
                    if (r.Type.Equals("IPCidr", StringComparison.OrdinalIgnoreCase))
                    {
                        if (IsIpInSimpleCidr(host, r.Payload))
                            return ResolveFinalPolicy(r.Proxy);
                        continue;
                    }
                    if (r.Type.Equals("AND", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!network.Equals("udp", StringComparison.OrdinalIgnoreCase)) continue;
                        if (r.Payload.IndexOf("PROCESS-NAME," + normExe, StringComparison.OrdinalIgnoreCase) >= 0)
                            return r.Proxy;
                        var m = Regex.Match(r.Payload, @"PROCESS-PATH-REGEX,([^)]+)\)", RegexOptions.IgnoreCase);
                        if (m.Success && !string.IsNullOrEmpty(processPath) && Regex.IsMatch(processPath, m.Groups[1].Value, RegexOptions.IgnoreCase))
                            return r.Proxy;
                        continue;
                    }
                    if (r.Type.Equals("ProcessName", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(ProcessTreeRouter.NormalizeExe(r.Payload), normExe, StringComparison.OrdinalIgnoreCase))
                        return ResolveFinalPolicy(r.Proxy);
                    if (r.Type.Equals("ProcessPathRegex", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrEmpty(processPath) &&
                        Regex.IsMatch(processPath, r.Payload, RegexOptions.IgnoreCase))
                        return ResolveFinalPolicy(r.Proxy);
                    if (r.Type.Equals("Match", StringComparison.OrdinalIgnoreCase))
                        return ResolveFinalPolicy(r.Proxy);
                }
                return "DIRECT";
            }

            static bool IsIpInSimpleCidr(string ip, string cidr)
            {
                if (string.IsNullOrEmpty(ip) || string.IsNullOrEmpty(cidr)) return false;
                if (cidr.StartsWith("127.", StringComparison.Ordinal) && ip.StartsWith("127.", StringComparison.Ordinal)) return true;
                if (cidr.StartsWith("192.168.", StringComparison.Ordinal) && ip.StartsWith("192.168.", StringComparison.Ordinal)) return true;
                if (cidr.StartsWith("10.", StringComparison.Ordinal) && ip.StartsWith("10.", StringComparison.Ordinal)) return true;
                if (cidr.StartsWith("172.16.", StringComparison.Ordinal) && ip.StartsWith("172.16.", StringComparison.Ordinal)) return true;
                if (cidr.StartsWith("::1", StringComparison.Ordinal) && ip == "::1") return true;
                return false;
            }

            string ResolveFinalPolicy(string policy)
            {
                if (string.Equals(policy, PrimaryGroupName, StringComparison.OrdinalIgnoreCase))
                    return PrimaryGroupName + "->" + (string.Equals(PrimaryNow, "♻️ 自动选择", StringComparison.OrdinalIgnoreCase) ? AutoGroupNow : PrimaryNow);
                return policy;
            }

            public MihomoJsonResult GetJson(string path, int timeoutMs = 3500, CancellationToken ct = default)
            {
                if (SimulateAuthError)
                    return new MihomoJsonResult { Ok = false, StatusCode = 401, Error = "unauthorized" };
                if (SimulateOffline)
                    return new MihomoJsonResult { Ok = false, StatusCode = 0, Error = "simulated kernel offline" };
                if (path == "/version")
                    return Ok(new Dictionary<string, object> { ["version"] = "v1.19.33-sim" });
                if (path == "/configs")
                    return Ok(new Dictionary<string, object>
                    {
                        ["mode"] = Mode,
                        ["find-process-mode"] = "always",
                        ["tun"] = new Dictionary<string, object> { ["enable"] = true },
                        ["dns"] = new Dictionary<string, object> { ["enable"] = true }
                    });
                if (path == "/proxies")
                {
                    var px = new Dictionary<string, object>
                    {
                        [PrimaryGroupName] = new Dictionary<string, object>
                        {
                            ["type"] = "Selector",
                            ["now"] = PrimaryNow,
                            ["all"] = new object[] { "♻️ 自动选择", "🇯🇵日本-A(流量)", "🇯🇵日本-S(流量)", "🇯🇵日本-Y(流量)", "🇸🇬新加坡-01(流量)" }
                        },
                        ["♻️ 自动选择"] = new Dictionary<string, object>
                        {
                            ["type"] = "URLTest",
                            ["now"] = AutoGroupNow,
                            ["fixed"] = AutoGroupFixed,
                            ["all"] = new object[] { "🇯🇵日本-A(流量)", "🇯🇵日本-S(流量)", "🇯🇵日本-Y(流量)", "🇸🇬新加坡-01(流量)" }
                        },
                        ["GLOBAL"] = new Dictionary<string, object> { ["type"] = "Selector", ["now"] = PrimaryNow }
                    };
                    var hopMembers = LiveProxyNames
                        .Where(x => !x.Equals("GLOBAL", StringComparison.OrdinalIgnoreCase) && !x.Equals(PrimaryGroupName, StringComparison.OrdinalIgnoreCase) &&
                                    !x.Equals("♻️ 自动选择", StringComparison.OrdinalIgnoreCase) && !MihomoConfigPatcher.IsManagedName(x))
                        .Cast<object>()
                        .ToArray();
                    foreach (var n in LiveProxyNames)
                    {
                        if (!px.ContainsKey(n))
                        {
                            if (n.StartsWith("PP-STATIC-HOP", StringComparison.OrdinalIgnoreCase))
                            {
                                string selNow;
                                if (!GroupSelections.TryGetValue(n, out selNow) || string.IsNullOrEmpty(selNow))
                                    selNow = PrimaryNow;
                                px[n] = new Dictionary<string, object> { ["type"] = "Selector", ["now"] = selNow, ["all"] = hopMembers };
                            }
                            else
                                px[n] = new Dictionary<string, object> { ["type"] = "Socks5", ["now"] = PrimaryNow };
                        }
                    }
                    return Ok(new Dictionary<string, object> { ["proxies"] = px });
                }
                if (path == "/rules")
                {
                    var list = LiveRules.Select(r => (object)new Dictionary<string, object>
                    {
                        ["type"] = r.Type,
                        ["payload"] = r.Payload,
                        ["proxy"] = r.Proxy
                    }).ToArray();
                    return Ok(new Dictionary<string, object> { ["rules"] = list });
                }
                if (path == "/connections")
                {
                    var list = ActiveConnections.Select(c =>
                    {
                        var dict = new Dictionary<string, object>
                        {
                            ["id"] = c.Id,
                            ["upload"] = c.UploadBytes,
                            ["download"] = c.DownloadBytes,
                            ["rule"] = c.Rule,
                            ["rulePayload"] = c.RulePayload,
                            ["chains"] = c.Chains.Cast<object>().ToArray(),
                            ["metadata"] = new Dictionary<string, object>
                            {
                                ["process"] = c.Process,
                                ["processPath"] = c.ProcessPath,
                                ["host"] = c.Host,
                                ["network"] = c.Network
                            }
                        };
                        if (c.StartTimeUtc.HasValue)
                            dict["start"] = c.StartTimeUtc.Value.ToString("O");
                        return (object)dict;
                    }).ToArray();
                    return Ok(new Dictionary<string, object> { ["connections"] = list });
                }
                return new MihomoJsonResult { Ok = false, StatusCode = 404, Error = "unknown path" };
            }

            public MihomoWriteResult PutConfigPayload(string yamlPayload, int timeoutMs = 8000, CancellationToken ct = default)
            {
                if (SimulateOffline)
                    return new MihomoWriteResult { Ok = false, StatusCode = 0, Error = "simulated kernel offline" };
                if (FailNextPut)
                {
                    FailNextPut = false;
                    return new MihomoWriteResult { Ok = false, StatusCode = 400, Error = "simulated kernel reject" };
                }
                if (RejectAndRules && (yamlPayload ?? "").IndexOf("AND,(", StringComparison.OrdinalIgnoreCase) >= 0)
                    return new MihomoWriteResult { Ok = false, StatusCode = 400, Error = "unsupported rule type AND" };

                PutCount++;
                LastPutYaml = yamlPayload ?? "";
                ParseYamlIntoLiveKernel(LastPutYaml);
                if (SimulatePutTimeoutButApplied)
                {
                    SimulatePutTimeoutButApplied = false;
                    return new MihomoWriteResult { Ok = false, StatusCode = 0, Error = "simulated HTTP response timeout after apply" };
                }
                return new MihomoWriteResult { Ok = true, StatusCode = 204 };
            }

            void ParseYamlIntoLiveKernel(string yaml)
            {
                ResetBaseProxiesAndRules();
                LiveRules.Clear();
                string section = "";
                foreach (var raw in yaml.Replace("\r\n", "\n").Split('\n'))
                {
                    string t = raw.Trim();
                    if (t.Length == 0 || t.StartsWith("#", StringComparison.Ordinal)) continue;
                    if (!raw.StartsWith(" ", StringComparison.Ordinal) && t.EndsWith(":", StringComparison.Ordinal))
                    {
                        section = t.ToLowerInvariant();
                        continue;
                    }
                    if ((section == "proxies:" || section == "proxy-groups:") && t.StartsWith("-", StringComparison.Ordinal))
                    {
                        var m = Regex.Match(t, @"name\s*:\s*(?:""([^""]+)""|'([^']+)'|([^,}\s]+))");
                        if (m.Success)
                        {
                            string nm = m.Groups[1].Success ? m.Groups[1].Value : (m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value);
                            LiveProxyNames.Add(nm);
                        }
                    }
                    else if (section == "rules:" && t.StartsWith("-", StringComparison.Ordinal))
                    {
                        string expr = t.Substring(1).Trim();
                        if (expr.StartsWith("\"") && expr.EndsWith("\""))
                            expr = expr.Substring(1, expr.Length - 2).Replace("\\\\", "\\").Replace("\\\"", "\"");
                        else if (expr.StartsWith("'") && expr.EndsWith("'"))
                            expr = expr.Substring(1, expr.Length - 2);

                        if (expr.StartsWith("AND,", StringComparison.OrdinalIgnoreCase))
                        {
                            int lastComma = expr.LastIndexOf(',');
                            LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord
                            {
                                Type = "AND",
                                Payload = expr.Substring(4, lastComma - 4),
                                Proxy = expr.Substring(lastComma + 1).Trim()
                            });
                            continue;
                        }
                        string[] parts = expr.Split(',');
                        if (parts.Length >= 2)
                        {
                            string k = parts[0].Trim().ToUpperInvariant();
                            if (k == "MATCH")
                                LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord { Type = "Match", Payload = "", Proxy = parts[1].Trim() });
                            else if (k == "DOMAIN" && parts.Length >= 3)
                                LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord { Type = "Domain", Payload = parts[1].Trim(), Proxy = parts[2].Trim() });
                            else if (k == "DOMAIN-SUFFIX" && parts.Length >= 3)
                                LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord { Type = "DomainSuffix", Payload = parts[1].Trim(), Proxy = parts[2].Trim() });
                            else if ((k == "IP-CIDR" || k == "IP-CIDR6") && parts.Length >= 3)
                                LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord { Type = "IPCidr", Payload = parts[1].Trim(), Proxy = parts[2].Trim() });
                            else if (k == "PROCESS-NAME" && parts.Length >= 3)
                                LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord { Type = "ProcessName", Payload = parts[1].Trim(), Proxy = parts[2].Trim() });
                            else if (k == "PROCESS-PATH-REGEX" && parts.Length >= 3)
                                LiveRules.Add(new KernelHealthAuditor.LiveRuleRecord { Type = "ProcessPathRegex", Payload = string.Join(",", parts.Skip(1).Take(parts.Length - 2)), Proxy = parts[parts.Length - 1].Trim() });
                        }
                    }
                }
            }

            public Dictionary<string, string> GroupSelections { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public bool FailNextSwitchGroup { get; set; }
            public bool SimulateAuthError { get; set; }
            public string ForceHopReadbackNow { get; set; } = "";

            public MihomoWriteResult SwitchProxyGroup(string groupName, string targetName, int timeoutMs = 4000, CancellationToken ct = default)
            {
                SwitchGroupCount++;
                if (FailNextSwitchGroup)
                {
                    FailNextSwitchGroup = false;
                    return new MihomoWriteResult { Ok = false, StatusCode = 400, Error = "simulated switch group reject" };
                }
                if (string.Equals(groupName, PrimaryGroupName, StringComparison.OrdinalIgnoreCase)) PrimaryNow = targetName;
                else if (string.Equals(groupName, "♻️ 自动选择", StringComparison.OrdinalIgnoreCase)) { AutoGroupNow = targetName; AutoGroupFixed = targetName; }
                else GroupSelections[groupName] = string.IsNullOrEmpty(ForceHopReadbackNow) ? targetName : ForceHopReadbackNow;
                return new MihomoWriteResult { Ok = true, StatusCode = 204 };
            }

            [Obsolete("T59 已退役生产调用，仅保留用于断言 UnfixedGroups.Count == 0")]
            public MihomoWriteResult UnfixProxyGroup(string groupName, int timeoutMs = 4000, CancellationToken ct = default)
            {
                UnfixedGroups.Add(groupName);
                if (string.Equals(groupName, "♻️ 自动选择", StringComparison.OrdinalIgnoreCase)) AutoGroupFixed = "";
                return new MihomoWriteResult { Ok = true, StatusCode = 204 };
            }

            public MihomoWriteResult PatchMode(string mode, int timeoutMs = 4000, CancellationToken ct = default)
            {
                PatchModeCount++;
                Mode = mode;
                return new MihomoWriteResult { Ok = true, StatusCode = 204 };
            }

            public MihomoWriteResult CloseConnection(string connectionId, int timeoutMs = 2500, CancellationToken ct = default)
            {
                ClosedConnectionIds.Add(connectionId);
                ActiveConnections.RemoveAll(c => c.Id == connectionId);
                OnConnectionClosed?.Invoke(connectionId);
                return new MihomoWriteResult { Ok = true, StatusCode = 204 };
            }

            public ServiceProbeResult ProbeProxyDelay(string proxyName, ConnectivityProbeTarget target, int timeoutMs = 5000, CancellationToken ct = default)
            {
                OnBeforeProbe?.Invoke(proxyName);
                Dictionary<string, int> byTarget;
                int ms = -1;
                if (DelayMatrix.TryGetValue(proxyName, out byTarget) && byTarget.TryGetValue(target.Id, out ms))
                {
                    if (ms > 0)
                        return new ServiceProbeResult { TargetId = target.Id, DisplayName = target.DisplayName, Url = target.Url, Reachable = true, Status = ServiceProbeStatus.Reachable, DelayMs = ms };
                    if (ms == -401)
                        return new ServiceProbeResult { TargetId = target.Id, DisplayName = target.DisplayName, Url = target.Url, Reachable = true, Status = ServiceProbeStatus.AuthRequired, DelayMs = 150 };
                    if (ms == -429)
                        return new ServiceProbeResult { TargetId = target.Id, DisplayName = target.DisplayName, Url = target.Url, Reachable = false, Status = ServiceProbeStatus.RateLimited, DelayMs = -1, Error = "HTTP 429 rate limited" };
                }
                return new ServiceProbeResult { TargetId = target.Id, DisplayName = target.DisplayName, Url = target.Url, Reachable = false, Status = ServiceProbeStatus.TimeoutOrUnreachable, DelayMs = -1, Error = "timeout" };
            }

            static MihomoJsonResult Ok(Dictionary<string, object> d) => new MihomoJsonResult { Ok = true, StatusCode = 200, Data = d };
        }

        internal sealed class FakeProcessScanner : IProcessTreeScanner
        {
            public List<ProcessSnapshot> Processes { get; set; } = new List<ProcessSnapshot>();
            public List<ProcessSnapshot> CaptureProcessTree() => new List<ProcessSnapshot>(Processes);
            public Dictionary<string, string> ScanInstalledApps() => new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public bool IsProcessRunning(string exeName) => Processes.Any(p => string.Equals(ProcessTreeRouter.NormalizeExe(p.Exe), ProcessTreeRouter.NormalizeExe(exeName), StringComparison.OrdinalIgnoreCase));
            public List<int> GetProcessIdsByName(string exeName) => Processes.Where(p => string.Equals(ProcessTreeRouter.NormalizeExe(p.Exe), ProcessTreeRouter.NormalizeExe(exeName), StringComparison.OrdinalIgnoreCase)).Select(p => p.Pid).ToList();
        }

        internal sealed class NoopActivator : IWindowActivator
        {
            public bool ActivateRunningProcessWindow(string exeName, string exePath = "") => true;
            public bool LaunchProcess(string exePath, string args = "", string workingDir = "") => true;
        }

        internal sealed class NoopAutostart : IAutostartStore
        {
            public bool IsMainAutostartEnabled() => false;
            public bool SetMainAutostart(bool enable, string exePath) => true;
            public bool IsCompanionWatcherEnabled() => false;
            public bool SetCompanionWatcher(bool enable, string exePath) => true;
            public bool IsCompanionWatcherRunning() => false;
            public bool EnsureCompanionWatcherRunning(string exePath) => true;
            public void StopCompanionWatcher() { }
        }

        internal static string CreateTempEnv(string primaryGroup, out string dataDir, out string clashCfgPath)
        {
            string root = Path.Combine(Path.GetTempPath(), "PP_V4_Harness_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            dataDir = Path.Combine(root, "data");
            Directory.CreateDirectory(dataDir);
            clashCfgPath = Path.Combine(root, "clash-verge.yaml");
            File.WriteAllText(clashCfgPath,
                "mode: rule\n" +
                "proxies:\n" +
                "  - { name: \"🇯🇵日本-A(流量)\", type: vless, server: 198.51.100.1, port: 443 }\n" +
                "  - { name: \"🇯🇵日本-S(流量)\", type: vless, server: 198.51.100.2, port: 443 }\n" +
                "  - { name: \"🇯🇵日本-Y(流量)\", type: vless, server: 198.51.100.3, port: 443 }\n" +
                "  - { name: \"🇸🇬新加坡-01(流量)\", type: vless, server: 198.51.100.4, port: 443 }\n" +
                "proxy-groups:\n" +
                "  - name: \"" + primaryGroup + "\"\n    type: select\n    proxies:\n      - \"♻️ 自动选择\"\n      - \"🇯🇵日本-A(流量)\"\n      - \"🇯🇵日本-S(流量)\"\n      - \"🇯🇵日本-Y(流量)\"\n      - \"🇸🇬新加坡-01(流量)\"\n" +
                "  - name: \"♻️ 自动选择\"\n    type: url-test\n    proxies:\n      - \"🇯🇵日本-A(流量)\"\n      - \"🇯🇵日本-S(流量)\"\n      - \"🇯🇵日本-Y(流量)\"\n      - \"🇸🇬新加坡-01(流量)\"\n" +
                "rules:\n" +
                "  - \"MATCH," + primaryGroup + "\"\n",
                new UTF8Encoding(false));
            return root;
        }

        /// <summary>
        /// 场景 1（P0-1）：Agent A（代理）与 Agent B（直连）并发共用完全同一路径的公共 node.exe。
        /// 验收：绝不把共享 node.exe 写进代理规则、绝不永久记为 A 独占、绝不断开 B 的活跃长连接、界面明确显示共享运行时警告！
        /// </summary>
        [TestFact]
        public async Task Harness01_P0_SharedSamePathNode_DoesNotHijackOrDisconnectAgentB_AndEmitsExplicitWarning()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                const string sharedNode = @"C:\Program Files\nodejs\node.exe";
                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "agent-a.exe", FullPath = @"D:\Agents\AgentA\agent-a.exe" },
                        new ProcessSnapshot { Pid = 101, ParentPid = 100, Exe = "node.exe", FullPath = sharedNode },
                        new ProcessSnapshot { Pid = 200, ParentPid = 1, Exe = "agent-b.exe", FullPath = @"D:\Agents\AgentB\agent-b.exe" },
                        new ProcessSnapshot { Pid = 201, ParentPid = 200, Exe = "node.exe", FullPath = sharedNode }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "conn-b-long-stream", Process = "node.exe", ProcessPath = sharedNode, Host = "internal-api.local", Chains = new List<string> { "DIRECT" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "conn-a-main", Process = "agent-a.exe", ProcessPath = @"D:\Agents\AgentA\agent-a.exe", Host = "api.openai.com", Chains = new List<string> { "DIRECT" } });

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);
                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    var res = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist, closeChangedAppConnections: true);
                    AssertEx.True(res.Ok, res.Message);

                    // 1. 谁走了哪条路：Agent A 主程序走代理；共用路径的 node.exe 未被抢占，Agent B 新连接保持 DIRECT！
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("agent-a.exe", @"D:\Agents\AgentA\agent-a.exe"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("agent-b.exe", @"D:\Agents\AgentB\agent-b.exe"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("node.exe", sharedNode), "绝不可将公共 node.exe 强绑到代理导致 B 也被代理");

                    // 2. 谁被断开：保存规则与断连接彻底分离（SaveAndApplyAsync 0 断连）；
                    //    只有用户显式请求单软件重连 A 时，也只断 A 自身专属连接，绝不误断共享路径上 B 的持续输出长连接！
                    AssertEx.Equal(0, mihomo.ClosedConnectionIds.Count, "保存分流规则本身绝不可顺带断开任何活跃连接");
                    int closedCnt = await rt.Routing.ExplicitReconnectAppsAsync(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "agent-a.exe" });
                    AssertEx.Equal(1, closedCnt);
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("conn-b-long-stream"), "B 的长连接绝不可被断开");
                    AssertEx.True(mihomo.ClosedConnectionIds.Contains("conn-a-main"));

                    // 3. 界面显示是否属实：必须明确给出“共用运行时，无法独立控制”告警，且 LearnedRuntimePaths 绝不记忆公共 node.exe！
                    var snap = rt.State.GetSnapshot();
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, snap.Kernel.SyncState);
                    AssertEx.True(snap.SharedRuntimeWarnings.Count >= 1, "必须向界面显式提示共用运行时告警");
                    AssertEx.Contains("共用运行时，无法独立控制", snap.SharedRuntimeWarnings[0].Message);
                    AssertEx.False(store.LoadSettings().LearnedRuntimePaths.ContainsKey("agent-a.exe"), "公共 node.exe 绝不可被持久化学习为 A 独占");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 2：ChatGPT 跨包专属运行时（WindowsApps\OpenAI.CodexPrimaryRuntime_...\node.exe）100% 自动覆盖，
        /// 同时异目录独立 Codex 与异目录独立 Agent B 100% 保持直连、0 误伤！
        /// </summary>
        [TestFact]
        public async Task Harness02_ChatGptCrossPackageRuntimeCovered_WhileStandaloneCodexAndAgentBStayDirect()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                const string chatgptExe = @"C:\Program Files\WindowsApps\OpenAI.Codex_26.1120.6357.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe";
                const string chatgptCodex = @"C:\Program Files\WindowsApps\OpenAI.Codex_26.1120.6357.0_x64__2p2nqsd0c76g0\app\resources\codex.exe";
                const string chatgptCrossNode = @"C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1130-1169-0_26.1130.1169.0_x64__3k8sg7r9htsxt\dependencies\node\bin\node.exe";
                const string standaloneCodex = @"D:\Tools\MyCodex\codex.exe";
                const string otherAgentNode = @"D:\OtherAgent\runtime\node.exe";

                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 10, ParentPid = 1, Exe = "ChatGPT.exe", FullPath = chatgptExe },
                        new ProcessSnapshot { Pid = 11, ParentPid = 10, Exe = "codex.exe", FullPath = chatgptCodex },
                        new ProcessSnapshot { Pid = 12, ParentPid = 10, Exe = "node.exe", FullPath = chatgptCrossNode },
                        new ProcessSnapshot { Pid = 20, ParentPid = 1, Exe = "codex.exe", FullPath = standaloneCodex },
                        new ProcessSnapshot { Pid = 30, ParentPid = 1, Exe = "node.exe", FullPath = otherAgentNode }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    var res = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.True(res.Ok, res.Message);

                    // ChatGPT 主程序 + 同包 codex.exe + 跨包 OpenAI.CodexPrimaryRuntime\node.exe 全部走代理！
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("ChatGPT.exe", chatgptExe));
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("codex.exe", chatgptCodex));
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("node.exe", chatgptCrossNode), "ChatGPT 跨包运行时 node.exe 必须命中代理");

                    // 另一目录的独立 codex.exe 和另一 Agent 的 node.exe 100% 保持 DIRECT！
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("codex.exe", standaloneCodex), "异目录独立 codex.exe 绝不可误走代理");
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("node.exe", otherAgentNode), "其他 Agent 的 node.exe 绝不可误走代理");

                    // 验证该专属 MSIX 运行时包已被持久化学习，下次开机在子进程尚未启动前也已覆盖！
                    var st = store.LoadSettings();
                    AssertEx.True(st.LearnedRuntimePaths.ContainsKey("chatgpt.exe"));
                    AssertEx.True(st.LearnedRuntimePaths["chatgpt.exe"].Any(x => x.IndexOf("OpenAI.CodexPrimaryRuntime", StringComparison.OrdinalIgnoreCase) >= 0));
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 3（P0-3）：把换节点与断连接彻底拆分！
        /// B 持续输出时，反复勾选/取消 A + 切换主节点 → B 的长连接 0 被断开，新连接立刻走新出口！
        /// </summary>
        [TestFact]
        public async Task Harness03_P0_SwitchNodeAndToggleAgentA_NeverDisconnectsStreamingAgentB()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "agent-a.exe", FullPath = @"D:\A\agent-a.exe" },
                        new ProcessSnapshot { Pid = 200, ParentPid = 1, Exe = "agent-b.exe", FullPath = @"D:\B\agent-b.exe" }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "a-old-verified", Process = "agent-a.exe", ProcessPath = @"D:\A\agent-a.exe", Host = "api.openai.com", Chains = new List<string> { "🚀 节点选择", "🇯🇵日本-A(流量)" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "a-missing-path", Process = "agent-a.exe", ProcessPath = "", Host = "api.openai.com", Chains = new List<string> { "🚀 节点选择", "🇯🇵日本-A(流量)" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "b-streaming-proxy", Process = "agent-b.exe", ProcessPath = @"D:\B\agent-b.exe", Host = "api.anthropic.com", Chains = new List<string> { "🚀 节点选择", "🇯🇵日本-A(流量)" } });
                mihomo.ActiveConnections.Add(new LiveConnectionItem { Id = "b-streaming-direct", Process = "agent-b.exe", ProcessPath = @"D:\B\agent-b.exe", Host = "local.corp", Chains = new List<string> { "DIRECT" } });

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 勾选 A + B，再取消 A，再重新勾选 A
                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy },
                        new AppRouteRule { Exe = "agent-b.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-b.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);

                    // 切换主节点 🇯🇵日本-A -> 🇯🇵日本-Y（默认不关旧长连接）
                    var sw = await rt.Connectivity.SwitchPrimaryNodeAsync("🇯🇵日本-Y(流量)");
                    AssertEx.True(sw.Ok, sw.Message);

                    // 1. B 正在输出的长连接 0 被断开！
                    AssertEx.Equal(0, mihomo.ClosedConnectionIds.Count, "平常切换规则与主节点绝不可主动切断任何活跃长连接");
                    AssertEx.Equal(0, mihomo.UnfixedGroups.Count, "T59 任何模式下解固定组请求必须为 0");
                    // 2. 新连接立即走新节点 🇯🇵日本-Y(流量)，且主组直控绝未切回 ♻️ 自动选择！
                    AssertEx.Equal("🇯🇵日本-Y(流量)", mihomo.PrimaryNow);
                    AssertEx.Contains("🇯🇵日本-Y", mihomo.EvaluateNewConnectionRoute("agent-b.exe", @"D:\B\agent-b.exe"));

                    // 3. T59 退役整组刷新后，只允许按单软件显式重连，且仅关有明确路径归属的 A 连接（拒绝盲关缺路径连接，绝不碰 B）
                    int reconnected = await rt.Routing.ExplicitReconnectAppsAsync(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "agent-a.exe" });
                    AssertEx.Equal(1, reconnected, "仅应关闭 1 条已确证专属路径的 agent-a 连接");
                    AssertEx.True(mihomo.ClosedConnectionIds.Contains("a-old-verified"));
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("a-missing-path"), "缺少 processPath 的连接绝不可盲关");
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("b-streaming-proxy"), "重连 A 绝不可波及 B 的代理长连接");
                    AssertEx.False(mihomo.ClosedConnectionIds.Contains("b-streaming-direct"), "重连 A 绝不可波及 B 的直连长连接");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 4（P0-2）：纯内存方案完整恢复闭环（Clash 重载配置 / 内核重启 / 睡眠唤醒），
        /// 验收三态状态（KernelConfirmed -> AwaitingRecovery -> KernelConfirmed）与恢复后首条新连接正确出口。
        /// </summary>
        [TestFact]
        public async Task Harness04_P0_MemoryOnlyRecovery_DetectsClashReloadAndSleepResume_RestoresFirstNewConnection()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 100, ParentPid = 1, Exe = "agent-a.exe", FullPath = @"D:\A\agent-a.exe" }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, rt.State.GetSnapshot().Kernel.SyncState);

                    // 1. 模拟 Clash 重载配置把纯内存规则全洗空
                    mihomo.SimulateClashReloadOrRestart();
                    AssertEx.False(rt.Routing.VerifySentinelPresentInKernel());

                    // 2. 巡检立即发现丢失、自动恢复并记录恢复窗口耗时
                    bool recovered = await rt.Routing.CheckAndRecoverOrExpandAsync();
                    AssertEx.True(recovered, "Clash 重载后必须自动恢复内存规则");
                    var snapAfter = rt.State.GetSnapshot();
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, snapAfter.Kernel.SyncState);
                    AssertEx.True(snapAfter.Kernel.LastRecoveryWindowMs >= 1);
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("agent-a.exe", @"D:\A\agent-a.exe"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("other.exe", @"D:\Other\other.exe"));

                    // 3. 模拟睡眠唤醒恢复
                    mihomo.SimulateClashReloadOrRestart();
                    await rt.HandleSystemResumeAsync();
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, rt.State.GetSnapshot().Kernel.SyncState);
                    AssertEx.True(rt.Routing.VerifySentinelPresentInKernel());
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 5（P0-2）：绑定固定 IP 的应用在固定 IP 失效/停用时，默认 REJECT 阻断防串 IP 泄漏并诚实告警！
        /// </summary>
        [TestFact]
        public async Task Harness05_P0_StaticIpUnavailable_FailClosedRejectsInsteadOfSilentDirectLeak()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var scanner = new FakeProcessScanner();
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                // 固定 IP 处于未启用/失效状态
                var vault = new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = false, Host = "", Port = 0 }
                    }
                };
                string err;
                AssertEx.True(store.SaveVault(vault, out err));

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    var res = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "chatgpt.exe", Channel = RouteChannel.StaticChannel, StaticChannelId = "default" }
                    }, SplitMode.Whitelist);
                    AssertEx.True(res.Ok, res.Message);

                    // 必须命中 REJECT 阻断，绝不可静默变成 DIRECT 或普通代理导致高危账号串 IP！
                    AssertEx.Equal("REJECT", mihomo.EvaluateNewConnectionRoute("chatgpt.exe", @"C:\Apps\ChatGPT.exe"));
                    var snap = rt.State.GetSnapshot();
                    AssertEx.True(snap.BlockedStaticApps.Contains("chatgpt.exe"), "界面必须明确列出已被阻断防泄漏的软件");
                    AssertEx.Equal("danger", snap.StatusTone);
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 6（P1-4）：默认关闭自动换线 + 单服务限流绝不误切整线 + 整线超时严格锁国 + 记住自定义主策略组名！
        /// </summary>
        [TestFact]
        public async Task Harness06_P1_AutoFailoverOffByDefault_SingleServiceLimitNoSwitch_CustomPrimaryGroupRemembered()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("MyCustomSelect", out dataDir, out cfgPath);
            try
            {
                var scanner = new FakeProcessScanner();
                var mihomo = new SimulatedMihomoKernel(cfgPath, primaryGroup: "MyCustomSelect");
                // 模拟单服务异常：🇯🇵日本-A 访问 Google 80ms 畅通，但 ChatGPT 超时/限流
                mihomo.DelayMatrix["🇯🇵日本-A(流量)"] = new Dictionary<string, int> { ["google"] = 80, ["chatgpt"] = -1 };
                mihomo.DelayMatrix["🇯🇵日本-Y(流量)"] = new Dictionary<string, int> { ["google"] = 90, ["chatgpt"] = 210 };
                mihomo.DelayMatrix["🇸🇬新加坡-01(流量)"] = new Dictionary<string, int> { ["google"] = 35, ["chatgpt"] = 120 }; // 故意更快，检验锁国红线

                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                // 默认关闭自动换线
                AssertEx.False(store.LoadSettings().AutoFailoverEnabled, "v4 首版必须默认关闭后台自动换线");

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    AssertEx.Equal("MyCustomSelect", rt.State.GetSnapshot().Kernel.PrimaryPolicyGroup, "必须识别任意自定义主策略组名");
                    AssertEx.True(await rt.SelectPrimaryPolicyGroupAsync("MyCustomSelect"));
                    AssertEx.Equal("MyCustomSelect", store.LoadSettings().PreferredPrimaryGroup);

                    // 开启自动换线并锁定日本 JP
                    rt.UpdateSettings(s => { s.AutoFailoverEnabled = true; s.AutoFailoverRegion = "JP"; });

                    // 1. 单个服务（ChatGPT）异常而 Google 正常 → 只标记服务异常，绝不误切整条线路！
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    AssertEx.Equal("🇯🇵日本-A(流量)", mihomo.PrimaryNow, "单个服务限流/异常绝不可误切整条线路");

                    // 2. 整条线路（Google + ChatGPT 全超时）连续 2 轮 → 严格锁定日本 JP，切到 🇯🇵日本-Y，绝不跨国去 35ms 新加坡，绝不碰 ♻️ 自动选择！
                    mihomo.DelayMatrix["🇯🇵日本-A(流量)"] = new Dictionary<string, int> { ["google"] = -1, ["chatgpt"] = -1 };
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    await rt.Connectivity.MeasureCurrentPrimaryAsync();
                    AssertEx.Equal("🇯🇵日本-Y(流量)", mihomo.PrimaryNow, "整线超时必须在锁区日本内直切最快双通节点，绝不跨国去新加坡");
                    AssertEx.Equal(0, mihomo.UnfixedGroups.Count, "正常换线绝不可触碰 ♻️ 自动选择");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 7（P1-5）：可回滚升级迁移 + 暂停完整保留名单 + 退出干净还原 Clash 且零触碰用户 Script.js！
        /// </summary>
        [TestFact]
        public async Task Harness07_P1_UpgradeRollbackBackup_PausePreservesRules_AndNeverTouchesUserScriptJs()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                // 预置用户自定义 Script.js 与旧版 v3 名单和加密保险箱
                string profilesDir = Path.Combine(root, "profiles");
                Directory.CreateDirectory(profilesDir);
                string userScript = Path.Combine(profilesDir, "Script.js");
                const string origScriptContent = "function main(config) { config._myCustomFlag = true; return config; }\n";
                File.WriteAllText(userScript, origScriptContent, new UTF8Encoding(false));

                string v3Whitelist = Path.Combine(dataDir, "pp-whitelist.yaml");
                const string origWhitelistContent = "# v3\npayload:\n  - PROCESS-NAME,chatgpt.exe,PP-STATIC-OUT\n";
                File.WriteAllText(v3Whitelist, origWhitelistContent, new UTF8Encoding(false));

                var v3VaultJson = "{\"activeDefaultChannelId\":\"default\",\"channels\":[{\"id\":\"default\",\"name\":\"老固定IP\",\"enabled\":true,\"protocol\":\"socks5\",\"host\":\"198.51.100.88\",\"port\":1080,\"username\":\"u1\",\"password\":\"p_secret_99\",\"hopMode\":\"auto\"}]}";
                File.WriteAllBytes(Path.Combine(dataDir, "static_vault_v3.dat"), DpapiCryptoVault.ProtectForCurrentUser(Encoding.UTF8.GetBytes(v3VaultJson)));

                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 1. 无损导入 v3 名单与加密保险箱
                    var s0 = rt.State.GetSnapshot();
                    AssertEx.Equal(1, s0.SavedRules.Count);
                    AssertEx.Equal("chatgpt.exe", s0.SavedRules[0].Exe);
                    AssertEx.Equal("198.51.100.88", s0.StaticVault.FindById("default").Host);
                    AssertEx.Equal("PP-STATIC-OUT", mihomo.EvaluateNewConnectionRoute("chatgpt.exe", @"C:\Apps\ChatGPT.exe"));

                    // 2. 暂停分流：干净还原 Clash，同时 100% 保留 pp-whitelist.yaml 名单
                    var pauseRes = await rt.Routing.RestoreCleanKernelAsync(markSuspended: true);
                    AssertEx.True(pauseRes.Ok);
                    AssertEx.Equal(1, store.LoadRules().Count, "暂停分流绝不可删除已保存软件名单");
                    AssertEx.False(store.HasActiveRoutingIntent);
                    AssertEx.Equal(RoutingSyncState.Suspended, rt.State.GetSnapshot().Kernel.SyncState);

                    // 3. 触发一次写入后，验证首次迁移备份自动留档，随时可退回 v3
                    await rt.Routing.ResumeSavedRoutingAsync();
                    string bakWhitelist = Path.Combine(dataDir, "v4_migration_backup", "pp-whitelist.yaml.pre_v4.bak");
                    AssertEx.True(File.Exists(bakWhitelist), "首次写入前必须留档 pre_v4 备份供回退");
                    AssertEx.Equal(origWhitelistContent, File.ReadAllText(bakWhitelist, Encoding.UTF8));

                    // 4. 退出时干净还原 Clash，且用户的 Script.js 一字未改！
                    var exitRes = await rt.ShutdownAsync(triggeredByHostExit: false);
                    AssertEx.True(exitRes.Ok, exitRes.Message);
                    AssertEx.False(rt.Routing.VerifySentinelPresentInKernel(), "退出后 Clash 必须干净还原无残留");
                    AssertEx.Equal(origScriptContent, File.ReadAllText(userScript, Encoding.UTF8), "v4 绝不可修改用户 Script.js 一个字节");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 8（必过场景 4）：严格区分「取消全部勾选（全部直连）」vs「暂停分流（交由 Clash 订阅）」vs「恢复」，
        /// 分别重载 Clash 均符合行为表，且暂停期间修改固定 IP / 唤醒 / 巡检绝不偷偷重新接管！
        /// </summary>
        [TestFact]
        public async Task Harness08_UncheckAllVsPauseVsResume_RespectsPauseOnReloadAndStaticEdit()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);

                    // 1. 取消全部勾选：分流依然开启，默认全部直连，重载 Clash 后仍自动恢复全部直连！
                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule> { new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy } }, SplitMode.Whitelist);
                    var clearRes = await rt.Routing.ClearSavedListAsync();
                    AssertEx.True(clearRes.Ok);
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("agent-a.exe", @"D:\A\agent-a.exe"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("chrome.exe", @"C:\Chrome\chrome.exe"));
                    AssertEx.Equal(RoutingSyncState.KernelConfirmed, rt.State.GetSnapshot().Kernel.SyncState);
                    AssertEx.Equal("agent-a.exe", rt.State.GetSnapshot().RecentlyUncheckedExe, "取消单个软件勾选后必须提示可「仅重连此软件」");

                    // 重载 Clash → 恢复「全部直连」意图！
                    mihomo.SimulateClashReloadOrRestart();
                    AssertEx.True(await rt.Routing.CheckAndRecoverOrExpandAsync(), "空白名单非暂停态在 Clash 重载后也必须恢复全直连接管");
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("chrome.exe", @"C:\Chrome\chrome.exe"));

                    // 2. 勾选 Agent A → 点「暂停分流」→ 名单保留，控制权交还 Clash 订阅（未选软件按订阅走代理！）
                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule> { new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy } }, SplitMode.Whitelist);
                    var pauseRes = await rt.Routing.RestoreCleanKernelAsync(markSuspended: true);
                    AssertEx.True(pauseRes.Ok);
                    AssertEx.Equal(RoutingSyncState.Suspended, rt.State.GetSnapshot().Kernel.SyncState);
                    AssertEx.Contains("已暂停，由 Clash 管理", rt.State.GetSnapshot().StatusMessage);
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("wechat.exe", @"C:\WeChat\wechat.exe"), "暂停后流量应交还给 Clash 当前订阅");

                    // 暂停期间：重载 Clash + 睡眠唤醒 + 保存固定 IP，全部绝不可偷偷重新接管！
                    int putsBefore = mihomo.PutCount;
                    mihomo.SimulateClashReloadOrRestart();
                    AssertEx.False(await rt.Routing.CheckAndRecoverOrExpandAsync(), "暂停态下巡检绝不可偷偷重新接管");
                    await rt.HandleSystemResumeAsync();
                    await rt.StaticTunnel.SaveChannelAsync(new StaticChannelProfile { Id = "default", Name = "暂停期固定IP", Enabled = true, Host = "198.51.100.55", Port = 1080 });
                    AssertEx.Equal(putsBefore, mihomo.PutCount, "暂停期间任何后台操作或编辑固定 IP 都绝不可向内核偷推接管规则");
                    AssertEx.False(rt.Routing.VerifySentinelPresentInKernel());

                    // 3. 点「恢复分流」→ 一键回到原名单（Agent A 走代理，微信直连），且重载 Clash 后照常恢复！
                    var resumeRes = await rt.Routing.ResumeSavedRoutingAsync();
                    AssertEx.True(resumeRes.Ok);
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("agent-a.exe", @"D:\A\agent-a.exe"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("wechat.exe", @"C:\WeChat\wechat.exe"));
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 9（必过场景 6）：浏览器走代理同时访问局域网 (192.168/127.0.0.1/localhost/nas.local) 保持直连；
        /// 微信与游戏未选保持直连；代理内核自身防自环直连！
        /// </summary>
        [TestFact]
        public async Task Harness09_BrowserProxied_LanAndLoopbackStayDirect_WeChatAndGameDirect_AntiLoop()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    var res = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "chrome.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);
                    AssertEx.True(res.Ok);

                    // 浏览器访问外网走代理，但访问路由器/NAS/本机开发服务必须 100% 直连！
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("chrome.exe", @"C:\Chrome\chrome.exe", "tcp", "chatgpt.com"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("chrome.exe", @"C:\Chrome\chrome.exe", "tcp", "192.168.1.1"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("chrome.exe", @"C:\Chrome\chrome.exe", "tcp", "127.0.0.1"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("chrome.exe", @"C:\Chrome\chrome.exe", "tcp", "localhost"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("chrome.exe", @"C:\Chrome\chrome.exe", "tcp", "printer.local"));

                    // 未选的微信、游戏，以及代理自身全部直连
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("wechat.exe", @"C:\WeChat\wechat.exe", "tcp", "wx.qq.com"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("game.exe", @"D:\Games\game.exe", "tcp", "game.server.com"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("verge-mihomo.exe", @"C:\Clash\verge-mihomo.exe", "tcp", "api.openai.com"));
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 10（必过场景 7 + 行为表首末行）：Clash 离线不提前报绿 + 快速连续勾选防竞态 + 内核拒绝回滚 + 退出还原失败如实报错！
        /// </summary>
        [TestFact]
        public async Task Harness10_OfflineNeverFakeGreen_RapidClicksRevision_KernelRejectRollback_AndHonestExitFailure()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                var mihomo = new SimulatedMihomoKernel(cfgPath) { SimulateOffline = true };
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                using (var rt = new ProxyPickerRuntime(mihomo, store, new FakeProcessScanner(), new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    // 1. Clash 未就绪时绝不提前报绿！
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    var sOffline = rt.State.GetSnapshot();
                    AssertEx.Equal(RoutingSyncState.WaitingForClash, sOffline.Kernel.SyncState);
                    AssertEx.True(sOffline.StatusTone != "ok", "Clash 未就绪时严禁显示绿灯");

                    // 2. Clash 上线后快速连续勾选 3 次：最终以最后一次为准，变更序号单调递增！
                    mihomo.SimulateOffline = false;
                    await rt.RefreshAllAsync(false);
                    var t1 = rt.Routing.SaveAndApplyAsync(new List<AppRouteRule> { new AppRouteRule { Exe = "app1.exe", Channel = RouteChannel.PrimaryProxy } }, SplitMode.Whitelist);
                    var t2 = rt.Routing.SaveAndApplyAsync(new List<AppRouteRule> { new AppRouteRule { Exe = "app2.exe", Channel = RouteChannel.PrimaryProxy } }, SplitMode.Whitelist);
                    var t3 = rt.Routing.SaveAndApplyAsync(new List<AppRouteRule> { new AppRouteRule { Exe = "app3.exe", Channel = RouteChannel.PrimaryProxy } }, SplitMode.Whitelist);
                    await Task.WhenAll(t1, t2, t3);

                    AssertEx.True(rt.Routing.CurrentRevision >= 3);
                    AssertEx.Contains("🇯🇵日本-A", mihomo.EvaluateNewConnectionRoute("app3.exe", @"D:\app3.exe"));
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("app1.exe", @"D:\app1.exe"), "最终结果必须以最后一次勾选为准");

                    // 3. 内核拒绝配置时：绝不假绿，且磁盘自动回滚保留 app3.exe！
                    mihomo.FailNextPut = true;
                    var rejRes = await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule> { new AppRouteRule { Exe = "broken.exe", Channel = RouteChannel.PrimaryProxy } }, SplitMode.Whitelist);
                    AssertEx.False(rejRes.Ok);
                    AssertEx.Equal(RoutingSyncState.Error, rt.State.GetSnapshot().Kernel.SyncState);
                    AssertEx.Equal("danger", rt.State.GetSnapshot().StatusTone);
                    AssertEx.True(store.LoadRules().Any(r => r.Exe == "app3.exe"), "内核拒绝后必须自动回滚旧名单");

                    // 4. 退出时若内核拒绝还原：必须诚实返回失败阶段与原因，绝不谎报「已干净恢复」！
                    mihomo.FailNextPut = true;
                    var exitFail = await rt.ShutdownAsync(triggeredByHostExit: false);
                    AssertEx.False(exitFail.Ok, "退出还原失败绝不可返回成功");
                    AssertEx.True(!string.IsNullOrWhiteSpace(exitFail.FailedStep), "必须明确指出退出还原哪一步失败");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        /// <summary>
        /// 场景 11：PID 复用时间校验防误认父子 + 「记录刚才的问题」五问脱敏报告落地验真！
        /// </summary>
        [TestFact]
        public async Task Harness11_PidReuseGuard_AndIncidentRecorderRedactedFiveQuestionReport()
        {
            string dataDir, cfgPath;
            string root = CreateTempEnv("🚀 节点选择", out dataDir, out cfgPath);
            try
            {
                long t1000 = new DateTime(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc).Ticks;
                long t1005 = new DateTime(2026, 12, 1, 10, 5, 0, DateTimeKind.Utc).Ticks;

                // PID 500 原本已退出并被 agent-a.exe 在 10:05 复用，而 10:00 就运行的 unrelated.exe 的 ParentPid 仍记着 500 → 绝不可误认父子！
                var scanner = new FakeProcessScanner
                {
                    Processes = new List<ProcessSnapshot>
                    {
                        new ProcessSnapshot { Pid = 500, ParentPid = 1, Exe = "agent-a.exe", FullPath = @"D:\A\agent-a.exe", StartTimeUtcTicks = t1005 },
                        new ProcessSnapshot { Pid = 600, ParentPid = 500, Exe = "unrelated.exe", FullPath = @"D:\Unrelated\unrelated.exe", StartTimeUtcTicks = t1000 }
                    }
                };
                var mihomo = new SimulatedMihomoKernel(cfgPath);
                var red = new LogRedactor();
                var audit = new FileAuditSink(dataDir, red, suppressDisk: true);
                var store = new FileConfigStore(dataDir, red, audit);

                // 存入一条含敏感密码的固定 IP 检验报告脱敏
                string err;
                store.SaveVault(new StaticChannelVault
                {
                    Channels = new List<StaticChannelProfile>
                    {
                        new StaticChannelProfile { Id = "default", Name = "独立固定IP", Enabled = true, Host = "203.0.113.77", Port = 8443, Username = "u_sec", Password = "SuperSecretPassword_8899!" }
                    }
                }, out err);

                using (var rt = new ProxyPickerRuntime(mihomo, store, scanner, new NoopActivator(), new NoopAutostart(), audit, red, ""))
                {
                    await rt.InitializeAsync(startBackgroundTimers: false);
                    await rt.Routing.SaveAndApplyAsync(new List<AppRouteRule>
                    {
                        new AppRouteRule { Exe = "agent-a.exe", Channel = RouteChannel.PrimaryProxy }
                    }, SplitMode.Whitelist);

                    // 1. PID 复用防误判：早于 agent-a 启动的 unrelated.exe 绝不可被误代理！
                    AssertEx.Equal("DIRECT", mihomo.EvaluateNewConnectionRoute("unrelated.exe", @"D:\Unrelated\unrelated.exe"), "PID 复用导致的伪父子绝不可误代理");

                    // 2. 「记录刚才的问题」五问脱敏报告验真（当前无活跃连接 → 观察到走哪必须如实写「未知」）
                    var incident = rt.CaptureIncidentReport("测试报告");
                    AssertEx.True(!string.IsNullOrWhiteSpace(incident.HeadlineSummary));
                    AssertEx.True(!string.IsNullOrEmpty(incident.SavedFilePath) && File.Exists(incident.SavedFilePath));
                    var findingA = incident.Findings.FirstOrDefault(f => f.AppName.IndexOf("agent-a.exe", StringComparison.OrdinalIgnoreCase) >= 0);
                    AssertEx.True(findingA != null);
                    AssertEx.Contains("未知", findingA.ObservedRoute, "未观察到活跃连接时必须如实写未知");
                    AssertEx.Contains("未主动断开", findingA.ProgramAction);

                    // 3. 强脱敏断言：报告文件内 0 密码、0 明文固定 IP
                    string savedMd = File.ReadAllText(incident.SavedFilePath, Encoding.UTF8);
                    AssertEx.False(savedMd.Contains("SuperSecretPassword_8899!"), "故障快照严禁包含明文密码");
                    AssertEx.False(savedMd.Contains("203.0.113.77"), "故障快照严禁包含明文固定 IP");
                }
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }
    }
}
