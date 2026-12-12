using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using ProxyPicker.Core;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Connectivity;
using ProxyPicker.Core.Json;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Routing;
using ProxyPicker.Core.Security;
using ProxyPicker.Platform.Windows;

namespace ProxyPicker.Platform.Storage
{
    /// <summary>
    /// 原子持久化配置仓库：
    /// 100% 无损兼容读取既有 settings.json / pp-whitelist.yaml / static_vault_v3.dat（以及首次平滑迁移 static_proxy.dat）；
    /// 绝不向 Clash 目录写入任何文件，所有写入采用临时文件 + File.Replace 原子替换。
    /// </summary>
    public sealed class FileConfigStore : IConfigStore
    {
        readonly object _ioGate = new object();
        readonly LogRedactor _redactor;
        readonly IAuditSink _audit;
        bool _upgradeBackupChecked;

        public string DataDir { get; }
        public string SettingsPath => Path.Combine(DataDir, "settings.json");
        public string RulesPath => Path.Combine(DataDir, "pp-whitelist.yaml");
        public string VaultPath => Path.Combine(DataDir, "static_vault_v3.dat");
        public string LegacyStaticPath => Path.Combine(DataDir, "static_proxy.dat");

        public IntentLoadState LastRulesLoadState { get; private set; } = IntentLoadState.NoLedger;
        public string LastRulesError { get; private set; } = "";
        public SettingsLoadState LastSettingsLoadState { get; private set; } = SettingsLoadState.NotFound;
        public string LastSettingsError { get; private set; } = "";
        public bool LastVaultCorrupted { get; private set; }
        public string LastVaultError { get; private set; } = "";

        public FileConfigStore(string dataDir, LogRedactor redactor, IAuditSink audit)
        {
            DataDir = dataDir;
            _redactor = redactor;
            _audit = audit;
            try { Directory.CreateDirectory(DataDir); } catch { }
        }

        public bool HasSavedRulesFile => File.Exists(RulesPath);

        public bool HasActiveRoutingIntent
        {
            get
            {
                if (!File.Exists(RulesPath)) return false;
                var st = LoadSettings();
                if (LastSettingsLoadState == SettingsLoadState.ReadError) return false;
                LoadRules();
                if (LastRulesLoadState == IntentLoadState.ReadError) return false;
                return !st.RepairSuspended;
            }
        }

        public AppSettingsData LoadSettings()
        {
            lock (_ioGate)
            {
                if (!File.Exists(SettingsPath))
                {
                    LastSettingsLoadState = SettingsLoadState.NotFound;
                    LastSettingsError = "";
                    return new AppSettingsData { Mode = SplitMode.Whitelist };
                }
                try
                {
                    if (new FileInfo(SettingsPath).Length > 2 * 1024 * 1024)
                        throw new FormatException("settings.json 超过 2 MiB 上限");
                    string text = ReadAllTextShared(SettingsPath);
                    var root = JsonCodec.ParseObject(text);
                    if (root == null)
                        throw new FormatException("settings.json 内容截断或不是合法 JSON 对象");
                    LastSettingsLoadState = SettingsLoadState.Loaded;
                    LastSettingsError = "";
                    return DeserializeSettings(root);
                }
                catch (Exception ex)
                {
                    // R02：设置文件不可读或损坏时，严禁推定用户已授权恢复接管！保留磁盘原件并保守设为暂停态
                    LastSettingsLoadState = SettingsLoadState.ReadError;
                    LastSettingsError = "本地设置文件 settings.json 损坏或不可读（已保留原件并禁止自动接管）：" + ex.Message;
                    _audit?.RecordError(ex, "读取 settings.json 失败（保守暂停，不自动覆写内核）");
                    return new AppSettingsData { Mode = SplitMode.Whitelist, RepairSuspended = true };
                }
            }
        }

        public bool SaveSettings(AppSettingsData settings, out string error)
        {
            error = "";
            if (settings == null) { error = "设置不能为空"; return false; }
            lock (_ioGate)
            {
                try
                {
                    WriteAtomicUtf8(SettingsPath, SerializeSettings(settings));
                    LastSettingsLoadState = SettingsLoadState.Loaded;
                    LastSettingsError = "";
                    return true;
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    _audit?.RecordError(ex, "保存 settings.json 失败");
                    return false;
                }
            }
        }

        public List<AppRouteRule> LoadRules()
        {
            var list = new List<AppRouteRule>();
            lock (_ioGate)
            {
                LastRulesError = "";
                if (!File.Exists(RulesPath))
                {
                    LastRulesLoadState = IntentLoadState.NoLedger;
                    return list;
                }
                try
                {
                    string rawText = ReadAllTextShared(RulesPath);
                    if (rawText.Length > 0 && rawText[0] == '\uFEFF') rawText = rawText.Substring(1);
                    string[] lines = rawText.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n');
                    var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    bool sawPayloadHeader = false;
                    int badLineCount = 0;
                    string firstBadSample = "";

                    foreach (var raw in lines)
                    {
                        string t = (raw ?? "").Trim();
                        if (t.Length == 0 || t.StartsWith("#", StringComparison.Ordinal))
                            continue;
                        if (t.StartsWith("payload:", StringComparison.OrdinalIgnoreCase))
                        {
                            sawPayloadHeader = true;
                            string after = t.Substring("payload:".Length).Trim();
                            int hashIdx = after.IndexOf('#');
                            if (hashIdx >= 0) after = after.Substring(0, hashIdx).Trim();
                            if (after.Length > 0 && after != "[]")
                            {
                                badLineCount++;
                                if (firstBadSample.Length == 0) firstBadSample = t;
                            }
                            continue;
                        }
                        if (!t.StartsWith("-", StringComparison.Ordinal))
                        {
                            badLineCount++;
                            if (firstBadSample.Length == 0) firstBadSample = t;
                            continue;
                        }

                        string body = t.Substring(1).Trim().Trim('\'', '"');
                        string[] parts = body.Split(',');
                        if (parts.Length < 2)
                        {
                            badLineCount++;
                            if (firstBadSample.Length == 0) firstBadSample = t;
                            continue;
                        }

                        string kind = parts[0].Trim().ToUpperInvariant();
                        string target;
                        string pol;
                        if (parts.Length == 2)
                        {
                            target = parts[1].Trim();
                            pol = "PP-FIXED";
                        }
                        else
                        {
                            // 若正则内部含逗号，仅以末段为策略
                            pol = parts[parts.Length - 1].Trim();
                            target = string.Join(",", parts, 1, parts.Length - 2).Trim();
                        }

                        if (string.IsNullOrWhiteSpace(target) ||
                            (kind != "PROCESS-PATH-REGEX" && kind != "PROCESS-NAME"))
                        {
                            badLineCount++;
                            if (firstBadSample.Length == 0) firstBadSample = t;
                            continue;
                        }

                        var rule = new AppRouteRule();
                        if (kind == "PROCESS-PATH-REGEX")
                        {
                            try { _ = new System.Text.RegularExpressions.Regex(target); }
                            catch
                            {
                                badLineCount++;
                                if (firstBadSample.Length == 0) firstBadSample = t;
                                continue;
                            }
                            rule.PathRegex = target;
                        }
                        else
                        {
                            string normExe = ProcessTreeRouter.NormalizeExe(target);
                            if (string.IsNullOrWhiteSpace(normExe) || !normExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                            {
                                badLineCount++;
                                if (firstBadSample.Length == 0) firstBadSample = t;
                                continue;
                            }
                            rule.Exe = normExe;
                        }

                        string key = rule.IsPathRule ? ("P:" + rule.PathRegex) : ("N:" + rule.Exe);
                        if (!seen.Add(key)) continue;

                        if (pol.Equals("DIRECT", StringComparison.OrdinalIgnoreCase))
                            rule.Channel = RouteChannel.Direct;
                        else if (pol.Equals(StaticChannelProfile.DefaultProxyName, StringComparison.OrdinalIgnoreCase))
                        {
                            rule.Channel = RouteChannel.StaticChannel;
                            rule.StaticChannelId = StaticChannelProfile.DefaultChannelId;
                        }
                        else if (pol.StartsWith("PP-STATIC-OUT-", StringComparison.OrdinalIgnoreCase))
                        {
                            rule.Channel = RouteChannel.StaticChannel;
                            rule.StaticChannelId = pol.Substring("PP-STATIC-OUT-".Length).ToLowerInvariant();
                        }
                        else if (pol.Equals("PP-FIXED", StringComparison.OrdinalIgnoreCase) || pol.Length == 0)
                            rule.Channel = RouteChannel.PrimaryProxy;
                        else
                        {
                            rule.Channel = RouteChannel.PrimaryProxy;
                            rule.CustomPolicy = pol;
                        }
                        list.Add(rule);
                    }

                    // R01：存在无法识别行、截断行或缺少 payload: 结构头时，严禁当作合法 EmptyList/Loaded 自动覆写内核！
                    if (badLineCount > 0 || !sawPayloadHeader)
                    {
                        LastRulesLoadState = IntentLoadState.ReadError;
                        LastRulesError = badLineCount > 0
                            ? ("软件名单包含 " + badLineCount + " 条无法识别或损坏记录（如 " + firstBadSample + "），已停止自动覆写内核以防固定 IP 降级直连")
                            : "软件名单文件缺少 payload: 头部（可能已截断或损坏），已停止自动覆写内核并保留原件";
                        _audit?.Record("ERROR", LastRulesError);
                    }
                    else
                    {
                        LastRulesLoadState = list.Count == 0 ? IntentLoadState.EmptyList : IntentLoadState.Loaded;
                    }
                }
                catch (Exception ex)
                {
                    LastRulesLoadState = IntentLoadState.ReadError;
                    LastRulesError = "读取 pp-whitelist.yaml 失败：" + ex.Message;
                    _audit?.RecordError(ex, "读取 pp-whitelist.yaml 失败");
                }
            }
            return list;
        }

        public bool SaveRules(IList<AppRouteRule> rules, out string error)
        {
            error = "";
            lock (_ioGate)
            {
                try
                {
                    var sb = new StringBuilder();
                    sb.AppendLine("# ProxyPicker 分流名单（v4.0 兼容格式）");
                    sb.AppendLine("payload:");
                    int savedCount = 0;
                    foreach (var r in rules ?? new List<AppRouteRule>())
                    {
                        if (r == null) continue;
                        if (r.Channel == RouteChannel.Direct && string.IsNullOrWhiteSpace(r.CustomPolicy)) continue;
                        string pol;
                        if (!string.IsNullOrWhiteSpace(r.CustomPolicy)) pol = r.CustomPolicy.Trim();
                        else if (r.Channel == RouteChannel.StaticChannel)
                        {
                            string cid = string.IsNullOrWhiteSpace(r.StaticChannelId) ? StaticChannelProfile.DefaultChannelId : r.StaticChannelId.Trim();
                            pol = cid.Equals(StaticChannelProfile.DefaultChannelId, StringComparison.OrdinalIgnoreCase)
                                ? StaticChannelProfile.DefaultProxyName
                                : ("PP-STATIC-OUT-" + cid.ToUpperInvariant());
                        }
                        else pol = "PP-FIXED";

                        if (r.IsPathRule)
                        {
                            sb.Append("  - PROCESS-PATH-REGEX,").Append(r.PathRegex.Trim()).Append(',').AppendLine(pol);
                            savedCount++;
                        }
                        else if (!string.IsNullOrWhiteSpace(r.Exe))
                        {
                            sb.Append("  - PROCESS-NAME,").Append(ProcessTreeRouter.NormalizeExe(r.Exe)).Append(',').AppendLine(pol);
                            savedCount++;
                        }
                    }
                    WriteAtomicUtf8(RulesPath, sb.ToString());
                    LastRulesLoadState = savedCount == 0 ? IntentLoadState.EmptyList : IntentLoadState.Loaded;
                    LastRulesError = "";
                    return true;
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    _audit?.RecordError(ex, "保存 pp-whitelist.yaml 失败");
                    return false;
                }
            }
        }

        public bool DeleteRules(out string error)
        {
            error = "";
            lock (_ioGate)
            {
                try
                {
                    if (File.Exists(RulesPath)) File.Delete(RulesPath);
                    return true;
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    return false;
                }
            }
        }

        public StaticChannelVault LoadVault()
        {
            lock (_ioGate) { return LoadVaultUnlocked(); }
        }

        StaticChannelVault LoadVaultUnlocked()
        {
            StaticChannelVault vault = null;
            LastVaultCorrupted = false;
            LastVaultError = "";
            if (File.Exists(VaultPath))
            {
                try
                {
                    byte[] plain = DpapiCryptoVault.UnprotectForCurrentUser(File.ReadAllBytes(VaultPath));
                    var root = JsonCodec.ParseObject(Encoding.UTF8.GetString(plain));
                    vault = DeserializeVault(root);
                    if (vault == null)
                    {
                        LastVaultCorrupted = true;
                        LastVaultError = "保险箱内容格式损坏（已保留原件并停用固定 IP 通道）";
                    }
                }
                catch (Exception ex)
                {
                    // T59 G04/G11：保险箱文件损坏或解密失败时保留原件、停用通道并告警，严禁回退旧版复活旧凭据
                    LastVaultCorrupted = true;
                    LastVaultError = "解密固定 IP 保险箱失败（可能跨机或文件损坏，已停用通道且未回退旧版）：" + ex.Message;
                    _audit?.RecordError(ex, "解密 static_vault_v3.dat 失败（已安全停用且未回退旧版）");
                }
            }
            else if (File.Exists(LegacyStaticPath))
            {
                try
                {
                    byte[] plain = DpapiCryptoVault.UnprotectForCurrentUser(File.ReadAllBytes(LegacyStaticPath));
                    var root = JsonCodec.ParseObject(Encoding.UTF8.GetString(plain));
                    var ch = DeserializeChannel(root, StaticChannelProfile.DefaultChannelId);
                    vault = new StaticChannelVault
                    {
                        ActiveDefaultChannelId = ch.Id,
                        Channels = new List<StaticChannelProfile> { ch }
                    };
                }
                catch (Exception ex)
                {
                    LastVaultCorrupted = true;
                    LastVaultError = "迁移读取旧版 static_proxy.dat 失败：" + ex.Message;
                    _audit?.RecordError(ex, "迁移读取 static_proxy.dat 失败");
                }
            }

            if (vault == null)
            {
                vault = new StaticChannelVault
                {
                    ActiveDefaultChannelId = StaticChannelProfile.DefaultChannelId,
                    Channels = new List<StaticChannelProfile> { new StaticChannelProfile() }
                };
            }
            _redactor?.RegisterVault(vault);
            return vault;
        }

        public bool ExportPortableVault(string passphrase, out byte[] encryptedBlob, out string error)
        {
            encryptedBlob = null;
            error = "";
            lock (_ioGate)
            {
                try
                {
                    var vault = LoadVaultUnlocked();
                    if (LastVaultCorrupted)
                    {
                        error = "当前本机保险箱已损坏，无法导出：" + LastVaultError;
                        return false;
                    }
                    string json = SerializeVault(vault);
                    encryptedBlob = DpapiCryptoVault.ExportPortableEncrypted(Encoding.UTF8.GetBytes(json), passphrase);
                    return true;
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    return false;
                }
            }
        }

        public bool ImportPortableVault(byte[] encryptedBlob, string passphrase, out string error)
        {
            error = "";
            lock (_ioGate)
            {
                byte[] plain;
                if (!DpapiCryptoVault.TryImportPortableEncrypted(encryptedBlob, passphrase, out plain, out error))
                    return false; // 校验失败绝不覆盖本机原件！

                try
                {
                    var root = JsonCodec.ParseObject(Encoding.UTF8.GetString(plain));
                    var vault = DeserializeVault(root);
                    if (vault == null || vault.Channels == null)
                    {
                        error = "迁移包内容结构无效（未修改原保险箱）";
                        return false;
                    }
                    bool ok = SaveVaultUnlocked(vault, out error);
                    if (ok) { LastVaultCorrupted = false; LastVaultError = ""; }
                    return ok;
                }
                catch (Exception ex)
                {
                    error = "解析迁移包内容失败（未修改原保险箱）：" + ex.Message;
                    return false;
                }
            }
        }

        public bool SaveVault(StaticChannelVault vault, out string error)
        {
            error = "";
            if (vault == null) { error = "固定 IP 保险箱不能为空"; return false; }
            lock (_ioGate) { return SaveVaultUnlocked(vault, out error); }
        }

        public bool UpdateStaticChannelAtomic(string channelId, Func<StaticChannelProfile, StaticChannelProfile> transform, out string error)
        {
            error = "";
            if (transform == null) { error = "变换函数不能为空"; return false; }
            lock (_ioGate)
            {
                var latest = LoadVaultUnlocked();
                int idx = latest.Channels.FindIndex(c => c != null && string.Equals(c.Id, channelId, StringComparison.OrdinalIgnoreCase));
                if (idx < 0) { error = "未找到指定固定 IP 通道"; return false; }
                var updated = transform(latest.Channels[idx].Clone());
                if (updated == null) { error = "更新后的通道无效"; return false; }
                latest.Channels[idx] = updated;
                return SaveVaultUnlocked(latest, out error);
            }
        }

        bool SaveVaultUnlocked(StaticChannelVault vault, out string error)
        {
            error = "";
            try
            {
                string json = SerializeVault(vault);
                byte[] cipher = DpapiCryptoVault.ProtectForCurrentUser(Encoding.UTF8.GetBytes(json));
                WriteAtomicBytes(VaultPath, cipher);
                _redactor?.RegisterVault(vault);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                _audit?.RecordError(ex, "保存加密固定 IP 保险箱失败");
                return false;
            }
        }

        static string SerializeSettings(AppSettingsData d)
        {
            var c = d.Companion ?? new CompanionConfig();
            var root = new Dictionary<string, object>
            {
                ["mode"] = d.Mode == SplitMode.Compat ? "patch" : "whitelist",
                ["theme"] = d.Theme.ToString().ToLowerInvariant(),
                ["repairSuspended"] = d.RepairSuspended,
                ["pendingRestoreOnReconnect"] = d.PendingRestoreOnReconnect,
                ["autoFailoverEnabled"] = d.AutoFailoverEnabled,
                ["autoFailoverRegion"] = RegionAndConnectivityPolicy.NormalizeFailoverRegion(d.AutoFailoverRegion),
                ["preferredPrimaryGroup"] = d.PreferredPrimaryGroup ?? "",
                ["staticFailClosedBlock"] = d.StaticFailClosedBlock,
                ["learnedNodeRegions"] = d.LearnedNodeRegions ?? new Dictionary<string, string>(),
                ["knownAppPaths"] = d.KnownAppPaths ?? new Dictionary<string, string>(),
                ["learnedRuntimePaths"] = d.LearnedRuntimePaths ?? new Dictionary<string, List<string>>(),
                ["candidateNodes"] = d.CandidateNodes ?? new List<string>(),
                ["customApps"] = d.CustomApps ?? new List<string>(),
                ["hiddenApps"] = d.HiddenApps ?? new List<string>(),
                ["followEnabled"] = c.FollowEnabled,
                ["followAppExe"] = c.FollowAppExe ?? "",
                ["followAppPath"] = c.FollowAppPath ?? "",
                ["followAppName"] = c.FollowAppName ?? "",
                ["followAutoExit"] = c.FollowAutoExit,
                ["followWatchAtLogon"] = c.FollowWatchAtLogon,
                ["launchAppsEnabled"] = c.LaunchAppsEnabled,
                ["launchAppsOnFollow"] = c.LaunchAppsOnFollow,
                ["launchAppPaths"] = c.LaunchAppPaths ?? new List<string>(),
                ["gracefulCloseTimeoutMs"] = c.GracefulCloseTimeoutMs,
                ["winW"] = d.WindowWidth,
                ["winH"] = d.WindowHeight,
                ["expertMode"] = d.ExpertMode,
                ["probePreset"] = d.ProbePreset.ToString(),
                ["customProbeTargets"] = d.CustomProbeTargets ?? new List<string>(),
                ["preferredClientKey"] = d.PreferredClientKey ?? "",
                ["lastWrittenBuildId"] = ProductInfo.BuildId
            };
            return JsonCodec.Stringify(root, true);
        }

        static AppSettingsData DeserializeSettings(Dictionary<string, object> root)
        {
            var d = new AppSettingsData();
            string m = JsonCodec.Str(root, "mode", "whitelist");
            d.Mode = m.Equals("patch", StringComparison.OrdinalIgnoreCase) || m.Equals("compat", StringComparison.OrdinalIgnoreCase)
                ? SplitMode.Compat : SplitMode.Whitelist;

            string th = JsonCodec.Str(root, "theme", "system");
            if (th.Equals("dark", StringComparison.OrdinalIgnoreCase)) d.Theme = ThemePreference.Dark;
            else if (th.Equals("light", StringComparison.OrdinalIgnoreCase)) d.Theme = ThemePreference.Light;
            else d.Theme = ThemePreference.System;

            d.RepairSuspended = JsonCodec.Bool(root, "repairSuspended", false);
            d.PendingRestoreOnReconnect = JsonCodec.Bool(root, "pendingRestoreOnReconnect", false);
            d.AutoFailoverEnabled = JsonCodec.Bool(root, "autoFailoverEnabled", false);
            d.AutoFailoverRegion = RegionAndConnectivityPolicy.NormalizeFailoverRegion(JsonCodec.Str(root, "autoFailoverRegion", "SAME"));
            d.PreferredPrimaryGroup = JsonCodec.Str(root, "preferredPrimaryGroup", "");
            // T59 已退役允许保护应用自动降级的设置及旧值：始终强制 Fail-Closed 阻断
            d.StaticFailClosedBlock = true;
            d.LearnedNodeRegions = ReadStringMap(root, "learnedNodeRegions");
            d.KnownAppPaths = ReadStringMap(root, "knownAppPaths");
            d.LearnedRuntimePaths = ReadStringListMap(root, "learnedRuntimePaths");
            d.CandidateNodes = ReadStrList(root, "candidateNodes");
            d.CustomApps = ReadStrList(root, "customApps");
            d.HiddenApps = ReadStrList(root, "hiddenApps");
            d.WindowWidth = Math.Max(820, JsonCodec.Int(root, "winW", 1040));
            d.WindowHeight = Math.Max(560, JsonCodec.Int(root, "winH", 680));
            d.ExpertMode = JsonCodec.Bool(root, "expertMode", false);
            string presetStr = JsonCodec.Str(root, "probePreset", "");
            ProbePresetKind parsedPreset;
            if (!string.IsNullOrWhiteSpace(presetStr) && Enum.TryParse(presetStr, true, out parsedPreset))
                d.ProbePreset = parsedPreset;
            else
                d.ProbePreset = ProbePresetKind.GeneralOffice;
            d.CustomProbeTargets = ReadStrList(root, "customProbeTargets");
            d.PreferredClientKey = JsonCodec.Str(root, "preferredClientKey", "");

            d.Companion = new CompanionConfig
            {
                FollowEnabled = JsonCodec.Bool(root, "followEnabled", false),
                FollowAppExe = ProcessTreeRouter.NormalizeExe(JsonCodec.Str(root, "followAppExe", "")),
                FollowAppPath = JsonCodec.Str(root, "followAppPath", ""),
                FollowAppName = JsonCodec.Str(root, "followAppName", ""),
                FollowAutoExit = JsonCodec.Bool(root, "followAutoExit", true),
                FollowWatchAtLogon = JsonCodec.Bool(root, "followWatchAtLogon", true),
                LaunchAppsEnabled = JsonCodec.Bool(root, "launchAppsEnabled", false),
                LaunchAppsOnFollow = JsonCodec.Bool(root, "launchAppsOnFollow", true),
                LaunchAppPaths = ReadStrList(root, "launchAppPaths"),
                GracefulCloseTimeoutMs = Math.Max(1500, JsonCodec.Int(root, "gracefulCloseTimeoutMs", 5000))
            };
            return d;
        }

        static string SerializeVault(StaticChannelVault v)
        {
            var root = new Dictionary<string, object>
            {
                ["activeDefaultChannelId"] = v.ActiveDefaultChannelId ?? StaticChannelProfile.DefaultChannelId,
                ["channels"] = (v.Channels ?? new List<StaticChannelProfile>()).Select(ch => new Dictionary<string, object>
                {
                    ["id"] = ch.Id ?? StaticChannelProfile.DefaultChannelId,
                    ["name"] = ch.Name ?? "独立固定IP",
                    ["enabled"] = ch.Enabled,
                    ["protocol"] = ch.Protocol ?? "socks5",
                    ["host"] = ch.Host ?? "",
                    ["port"] = ch.Port,
                    ["username"] = ch.Username ?? "",
                    ["password"] = ch.Password ?? "",
                    ["allowUdp"] = ch.AllowUdp,
                    ["hopMode"] = ch.HopMode.ToString().ToLowerInvariant(),
                    ["pinnedHopNode"] = ch.PinnedHopNode ?? "",
                    ["autoBestHopNode"] = ch.AutoBestHopNode ?? "",
                    ["autoBestDelayMs"] = ch.AutoBestDelayMs,
                    ["autoBestUpdatedAtTicks"] = ch.AutoBestUpdatedAtTicks,
                    ["autoBestHopPool"] = ch.AutoBestHopPool ?? new List<string>()
                }).ToList()
            };
            return JsonCodec.Stringify(root, false);
        }

        static StaticChannelVault DeserializeVault(Dictionary<string, object> root)
        {
            if (root == null) return null;
            var arr = JsonCodec.Arr(root, "channels");
            if (arr == null) return null;
            var v = new StaticChannelVault
            {
                ActiveDefaultChannelId = JsonCodec.Str(root, "activeDefaultChannelId", StaticChannelProfile.DefaultChannelId)
            };
            foreach (var it in arr)
            {
                var o = JsonCodec.AsObject(it);
                if (o != null) v.Channels.Add(DeserializeChannel(o, StaticChannelProfile.DefaultChannelId));
            }
            return v;
        }

        static StaticChannelProfile DeserializeChannel(Dictionary<string, object> o, string fallbackId)
        {
            string hm = JsonCodec.Str(o, "hopMode", "auto").ToLowerInvariant();
            StaticHopMode hopMode = StaticHopMode.Auto;
            if (hm == "follow") hopMode = StaticHopMode.Follow;
            else if (hm == "pin") hopMode = StaticHopMode.Pin;
            else if (hm == "direct") hopMode = StaticHopMode.Direct;

            string id = JsonCodec.Str(o, "id", "");
            string name = JsonCodec.Str(o, "name", "");
            if (string.IsNullOrWhiteSpace(name)) name = JsonCodec.Str(o, "label", "独立固定IP");

            return new StaticChannelProfile
            {
                Id = string.IsNullOrWhiteSpace(id) ? fallbackId : id,
                Name = name,
                Enabled = JsonCodec.Bool(o, "enabled", false),
                Protocol = string.IsNullOrWhiteSpace(JsonCodec.Str(o, "protocol", "")) ? "socks5" : JsonCodec.Str(o, "protocol", "socks5"),
                Host = JsonCodec.Str(o, "host", ""),
                Port = JsonCodec.Int(o, "port", 0),
                Username = JsonCodec.Str(o, "username", ""),
                Password = JsonCodec.Str(o, "password", ""),
                AllowUdp = JsonCodec.Bool(o, "allowUdp", false),
                HopMode = hopMode,
                PinnedHopNode = JsonCodec.Str(o, "pinnedHopNode", ""),
                AutoBestHopNode = JsonCodec.Str(o, "autoBestHopNode", ""),
                AutoBestDelayMs = JsonCodec.Int(o, "autoBestDelayMs", -1),
                AutoBestUpdatedAtTicks = JsonCodec.Long(o, "autoBestUpdatedAtTicks", 0),
                AutoBestHopPool = ReadStrList(o, "autoBestHopPool")
            };
        }

        static List<string> ReadStrList(Dictionary<string, object> o, string key)
        {
            var res = new List<string>();
            var arr = JsonCodec.Arr(o, key);
            if (arr == null) return res;
            foreach (var it in arr)
            {
                string s = it != null ? it.ToString().Trim() : "";
                if (s.Length > 0) res.Add(s);
            }
            return res;
        }

        static Dictionary<string, string> ReadStringMap(Dictionary<string, object> o, string key)
        {
            var res = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var obj = JsonCodec.Obj(o, key);
            if (obj == null) return res;
            foreach (var kv in obj)
            {
                string k = (kv.Key ?? "").Trim();
                string v = kv.Value != null ? kv.Value.ToString().Trim() : "";
                if (k.Length > 0 && v.Length > 0) res[k] = v;
            }
            return res;
        }

        static Dictionary<string, List<string>> ReadStringListMap(Dictionary<string, object> o, string key)
        {
            var res = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            var obj = JsonCodec.Obj(o, key);
            if (obj == null) return res;
            foreach (var kv in obj)
            {
                string k = (kv.Key ?? "").Trim();
                if (k.Length == 0) continue;
                var list = new List<string>();
                if (kv.Value is object[] arr)
                {
                    foreach (var it in arr)
                    {
                        string s = it != null ? it.ToString().Trim() : "";
                        if (s.Length > 0) list.Add(s);
                    }
                }
                if (list.Count > 0) res[k] = list;
            }
            return res;
        }

        static string ReadAllTextShared(string path)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sr = new StreamReader(fs, Encoding.UTF8))
                return sr.ReadToEnd();
        }

        void WriteAtomicUtf8(string path, string content) =>
            WriteAtomicBytes(path, new UTF8Encoding(false).GetBytes(content ?? ""));

        void WriteAtomicBytes(string path, byte[] data)
        {
            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            // P1-5 / T60 可回滚升级保护：首次由新 BuildId 覆盖既有配置文件前，分别留档历史兼容备份与版本化 upgrade_backups 快照
            EnsureUpgradeBackupLocked(dir, path);

            string tmp = path + ".tmp." + Guid.NewGuid().ToString("N").Substring(0, 8);
            File.WriteAllBytes(tmp, data ?? new byte[0]);
            try
            {
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    try
                    {
                        if (File.Exists(path))
                            File.Replace(tmp, path, null, true);
                        else
                            File.Move(tmp, path);
                        return;
                    }
                    catch when (attempt < 2)
                    {
                        Thread.Sleep(60);
                    }
                }
            }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); }
                catch (IOException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Store] Cleanup temp file failed: " + ex.Message); }
            }
        }

        void EnsureUpgradeBackupLocked(string dir, string targetFile)
        {
            if (string.IsNullOrEmpty(dir)) return;
            try
            {
                // 1. 保留历史 v4_migration_backup/*.pre_v4.bak 首次备份兼容
                if (File.Exists(targetFile))
                {
                    string legacyBakDir = Path.Combine(dir, "v4_migration_backup");
                    string legacyBakPath = Path.Combine(legacyBakDir, Path.GetFileName(targetFile) + ".pre_v4.bak");
                    if (!File.Exists(legacyBakPath))
                    {
                        Directory.CreateDirectory(legacyBakDir);
                        File.Copy(targetFile, legacyBakPath, false);
                    }
                }

                // 2. T60 版本化升级快照：首次由当前 BuildId 覆盖不同版本遗留数据时，打包整组文件到 upgrade_backups/
                if (_upgradeBackupChecked) return;
                _upgradeBackupChecked = true;

                string[] candidateFiles = { SettingsPath, RulesPath, VaultPath, LegacyStaticPath };
                var existing = candidateFiles.Where(File.Exists).ToList();
                if (existing.Count == 0) return;

                string prevBuildId = DetectPreviousBuildIdSafe();
                if (string.Equals(prevBuildId, ProductInfo.BuildId, StringComparison.OrdinalIgnoreCase))
                    return;

                string sourceTag = string.IsNullOrWhiteSpace(prevBuildId) ? "pre_T60" : SanitizePathTag(prevBuildId);
                string stampDir = Path.Combine(dir, "upgrade_backups", DateTime.Now.ToString("yyyyMMdd_HHmmss") + "_from_" + sourceTag);
                Directory.CreateDirectory(stampDir);

                var backedFiles = new List<Dictionary<string, object>>();
                foreach (var src in existing)
                {
                    string name = Path.GetFileName(src);
                    string dst = Path.Combine(stampDir, name);
                    File.Copy(src, dst, true);
                    backedFiles.Add(new Dictionary<string, object>
                    {
                        ["file"] = name,
                        ["bytes"] = new FileInfo(dst).Length,
                        ["sha256"] = ComputeFileSha256(dst)
                    });
                }

                var manifest = new Dictionary<string, object>
                {
                    ["capturedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss zzz"),
                    ["fromBuild"] = string.IsNullOrWhiteSpace(prevBuildId) ? "legacy_or_pre_T60" : prevBuildId,
                    ["toBuild"] = ProductInfo.BuildId,
                    ["toVersion"] = ProductInfo.Version,
                    ["files"] = backedFiles
                };
                File.WriteAllText(Path.Combine(stampDir, "manifest.json"), JsonCodec.Stringify(manifest, true), new UTF8Encoding(false));
                _audit?.Record("BACKUP", "已按来源版本留档升级前配置快照：" + Path.GetFileName(stampDir));
            }
            catch (IOException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Store] Upgrade backup skipped: " + ex.Message); }
            catch (UnauthorizedAccessException ex) { System.Diagnostics.Trace.WriteLine("[ProxyPicker.Store] Upgrade backup denied: " + ex.Message); }
        }

        string DetectPreviousBuildIdSafe()
        {
            if (!File.Exists(SettingsPath)) return "";
            try
            {
                var obj = JsonCodec.ParseObject(ReadAllTextShared(SettingsPath));
                return JsonCodec.Str(obj, "lastWrittenBuildId", "");
            }
            catch { return ""; }
        }

        static string SanitizePathTag(string s)
        {
            var sb = new StringBuilder();
            foreach (char ch in s ?? "")
                sb.Append(char.IsLetterOrDigit(ch) || ch == '-' || ch == '_' || ch == '.' ? ch : '_');
            return sb.Length > 0 ? sb.ToString() : "legacy";
        }

        static string ComputeFileSha256(string path)
        {
            using (var sha = System.Security.Cryptography.SHA256.Create())
            using (var fs = File.OpenRead(path))
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
        }
    }
}
