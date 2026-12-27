using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Storage;

/// <summary>
/// 统一日志与诊断文本敏感信息脱敏器。
/// </summary>
public static class SecretRedactor
{
    private static readonly Regex UrlQuerySecretRegex = new(@"([?&](?:token|key|secret|password|pwd|auth|pass|code|sig)=)[^&\s""']+", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex BearerRegex = new(@"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex KeyValSecretRegex = new(@"\b(password|passwd|secret|token|auth)\s*[:=]\s*[^\s,;""'}\]]+", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string RedactText(string? input, IEnumerable<string>? extraSecrets = null)
    {
        if (string.IsNullOrEmpty(input)) return "";
        var text = input;
        if (extraSecrets != null)
        {
            foreach (var s in extraSecrets)
            {
                if (!string.IsNullOrEmpty(s) && s.Length >= 4)
                    text = text.Replace(s, "***", StringComparison.Ordinal);
            }
        }
        text = UrlQuerySecretRegex.Replace(text, "$1***");
        text = BearerRegex.Replace(text, "$1***");
        text = KeyValSecretRegex.Replace(text, "$1=***");
        return text;
    }

    public static string MaskIpAddress(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return "";
        var s = ip.Trim();
        if (s.Contains('.'))
        {
            var p = s.Split('.');
            if (p.Length == 4) return $"{p[0]}.{p[1]}.•••.•••";
        }
        if (s.Contains(':'))
        {
            var p = s.Split(':');
            if (p.Length >= 2) return $"{p[0]}:{p[1]}:••••:••••";
        }
        return "•••";
    }
}

/// <summary>
/// 线程安全、原子落盘、支持损坏检测与最近可用快照自动恢复的配置与凭据仓库：
/// - 严格区分 NotFound / Ok / RecoveredFromLastKnownGood / Corrupted（根治 P0-07）；
/// - 订阅正文按当前用户 DPAPI 加密落盘，内核运行目录设置当前用户独占 NTFS ACL（根治 P1-07）；
/// - 默认导出采用严格字段白名单的无秘密诊断包；完整迁移包采用 PBKDF2 + AES-256-GCM 口令加密并支持预览恢复（根治 P0-08、P2-05）。
/// </summary>
public sealed class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("ProxyPicker.Next.Vault.v6");
    private const string EncBundlePrefix = "PPBAK6-AESGCM:";

    private readonly object _gate = new();

    public string DataDir { get; }
    public string ProfilesDir => Path.Combine(DataDir, "profiles");
    public string KernelWorkDir => Path.Combine(DataDir, "kernel");
    public string BackupsDir => Path.Combine(DataDir, "backups");
    public string LastKnownGoodDir => Path.Combine(DataDir, "last_known_good");

    public string SettingsPath => Path.Combine(DataDir, "settings.json");
    public string ProfilesIndexPath => Path.Combine(DataDir, "profiles.json");
    public string AppRulesPath => Path.Combine(DataDir, "app_rules.json");
    public string FixedIpsPath => Path.Combine(DataDir, "fixed_ips.json");
    public string SystemProxyLeasePath => Path.Combine(DataDir, "system_proxy_lease.json");

    public StorageReadState LastSettingsReadState { get; private set; } = StorageReadState.NotFound;
    public StorageReadState LastAppRulesReadState { get; private set; } = StorageReadState.NotFound;
    public StorageReadState LastFixedIpsReadState { get; private set; } = StorageReadState.NotFound;
    public StorageReadState LastProfilesReadState { get; private set; } = StorageReadState.NotFound;

    public ConfigStore(string? customDataDir = null)
    {
        var envDir = Environment.GetEnvironmentVariable("PROXYPICKER_DATA_DIR");
        DataDir = !string.IsNullOrWhiteSpace(customDataDir)
            ? customDataDir
            : (!string.IsNullOrWhiteSpace(envDir)
                ? envDir
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyPickerNext"));

        Directory.CreateDirectory(DataDir);
        Directory.CreateDirectory(ProfilesDir);
        Directory.CreateDirectory(KernelWorkDir);
        Directory.CreateDirectory(BackupsDir);
        Directory.CreateDirectory(LastKnownGoodDir);

        TryRestrictDirectoryToCurrentUser(DataDir);
        TryRestrictDirectoryToCurrentUser(KernelWorkDir);
        TryRestrictDirectoryToCurrentUser(ProfilesDir);
    }

    public AppSettings LoadSettings()
    {
        var (val, state) = ReadJsonStrict(SettingsPath, () => new AppSettings(), useLastKnownGood: true);
        LastSettingsReadState = state;
        return val;
    }

    public (AppSettings Value, StorageReadState State) LoadSettingsWithState()
    {
        var res = ReadJsonStrict(SettingsPath, () => new AppSettings(), useLastKnownGood: true);
        LastSettingsReadState = res.State;
        return res;
    }

    public void SaveSettings(AppSettings settings) => WriteJsonAtomic(SettingsPath, settings);

    public List<SubscriptionProfile> LoadProfiles()
    {
        var (val, state) = ReadJsonStrict(ProfilesIndexPath, () => new List<SubscriptionProfile>(), useLastKnownGood: true);
        LastProfilesReadState = state;
        return val;
    }

    public void SaveProfiles(List<SubscriptionProfile> profiles) => WriteJsonAtomic(ProfilesIndexPath, profiles);

    public string GetProfileYamlPath(string profileId)
    {
        var safeId = SanitizeFileToken(profileId);
        return Path.Combine(ProfilesDir, $"{safeId}.yaml.dpapi");
    }

    private string GetLegacyPlainProfileYamlPath(string profileId)
    {
        var safeId = SanitizeFileToken(profileId);
        return Path.Combine(ProfilesDir, $"{safeId}.yaml");
    }

    public string LoadProfileYaml(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId)) return "";
        var encPath = GetProfileYamlPath(profileId);
        var legacyPath = GetLegacyPlainProfileYamlPath(profileId);
        lock (_gate)
        {
            if (File.Exists(encPath))
            {
                try
                {
                    var encBytes = File.ReadAllBytes(encPath);
                    var plain = ProtectedData.Unprotect(encBytes, DpapiEntropy, DataProtectionScope.CurrentUser);
                    return Encoding.UTF8.GetString(plain);
                }
                catch
                {
                    return "";
                }
            }
            if (File.Exists(legacyPath))
            {
                var content = File.ReadAllText(legacyPath, Encoding.UTF8);
                // 静默迁移旧明文订阅到 DPAPI 加密文件并清理旧明文副本
                try
                {
                    var enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(content), DpapiEntropy, DataProtectionScope.CurrentUser);
                    WriteBytesAtomicUnlocked(encPath, enc);
                    File.Delete(legacyPath);
                }
                catch { }
                return content;
            }
            return "";
        }
    }

    public void SaveProfileYaml(string profileId, string yamlContent)
    {
        var encPath = GetProfileYamlPath(profileId);
        var legacyPath = GetLegacyPlainProfileYamlPath(profileId);
        var plainBytes = Encoding.UTF8.GetBytes(yamlContent ?? "");
        var encBytes = ProtectedData.Protect(plainBytes, DpapiEntropy, DataProtectionScope.CurrentUser);
        lock (_gate)
        {
            WriteBytesAtomicUnlocked(encPath, encBytes);
            if (File.Exists(legacyPath))
            {
                try { File.Delete(legacyPath); } catch { }
            }
        }
    }

    public void DeleteProfileYaml(string profileId)
    {
        var encPath = GetProfileYamlPath(profileId);
        var legacyPath = GetLegacyPlainProfileYamlPath(profileId);
        lock (_gate)
        {
            if (File.Exists(encPath)) File.Delete(encPath);
            if (File.Exists(legacyPath)) File.Delete(legacyPath);
        }
    }

    public List<AppRuleEntry> LoadAppRules()
    {
        var (val, state) = ReadJsonStrict(AppRulesPath, () => new List<AppRuleEntry>(), useLastKnownGood: true);
        LastAppRulesReadState = state;
        return val;
    }

    public (List<AppRuleEntry> Value, StorageReadState State) LoadAppRulesWithState()
    {
        var res = ReadJsonStrict(AppRulesPath, () => new List<AppRuleEntry>(), useLastKnownGood: true);
        LastAppRulesReadState = res.State;
        return res;
    }

    public void SaveAppRules(List<AppRuleEntry> rules) => WriteJsonAtomic(AppRulesPath, rules);

    public List<FixedIpChannel> LoadFixedIps()
    {
        var (val, state) = ReadJsonStrict(FixedIpsPath, () => new List<FixedIpChannel>(), useLastKnownGood: true);
        LastFixedIpsReadState = state;
        return val;
    }

    public (List<FixedIpChannel> Value, StorageReadState State) LoadFixedIpsWithState()
    {
        var res = ReadJsonStrict(FixedIpsPath, () => new List<FixedIpChannel>(), useLastKnownGood: true);
        LastFixedIpsReadState = res.State;
        return res;
    }

    public void SaveFixedIps(List<FixedIpChannel> channels)
    {
        foreach (var ch in channels)
        {
            ch.PlainPasswordInput = null;
        }
        WriteJsonAtomic(FixedIpsPath, channels);
    }

    /// <summary>在配置通过真实 Mihomo 内核验收后，将核心数据文件原子留存到 last_known_good 快照。</summary>
    public void CommitLastKnownGoodSnapshot()
    {
        lock (_gate)
        {
            CopyIfValidJson(SettingsPath);
            CopyIfValidJson(ProfilesIndexPath);
            CopyIfValidJson(AppRulesPath);
            CopyIfValidJson(FixedIpsPath);
        }
    }

    public T ReadLease<T>(string path, Func<T> fallback)
    {
        var (val, _) = ReadJsonStrict(path, fallback, useLastKnownGood: false);
        return val;
    }

    public void WriteLease<T>(string path, T data) => WriteJsonAtomic(path, data);

    public void DeleteFileIfExists(string path)
    {
        lock (_gate)
        {
            if (File.Exists(path)) File.Delete(path);
        }
    }

    public static string ProtectSecret(string plainText)
    {
        if (string.IsNullOrEmpty(plainText)) return "";
        var bytes = Encoding.UTF8.GetBytes(plainText);
        var protectedBytes = ProtectedData.Protect(bytes, DpapiEntropy, DataProtectionScope.CurrentUser);
        return Convert.ToBase64String(protectedBytes);
    }

    public static bool TryUnprotectSecret(string protectedBase64, out string plainText)
    {
        plainText = "";
        if (string.IsNullOrWhiteSpace(protectedBase64)) return true;
        try
        {
            var enc = Convert.FromBase64String(protectedBase64);
            var raw = ProtectedData.Unprotect(enc, DpapiEntropy, DataProtectionScope.CurrentUser);
            plainText = Encoding.UTF8.GetString(raw);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 默认导出的【无秘密脱敏诊断包】（严格字段白名单，彻底根治 P0-08）：
    /// 绝不包含订阅源 URL、原始 YAML、节点密码、固定 IP 凭据/服务器明文、私有本地路径或自定义探测 URL 参数。
    /// </summary>
    public string ExportBackupJson(bool includeProfileYamls = false)
    {
        // 兼容旧调用签名：默认导出永远是严格脱敏白名单诊断摘要，不导出敏感 URL 与节点密码
        return ExportSanitizedDiagnosticJson();
    }

    public string ExportSanitizedDiagnosticJson(IEnumerable<KernelLogItem>? logs = null)
    {
        var settings = LoadSettings();
        var profiles = LoadProfiles();
        var appRules = LoadAppRules();
        var fixedIps = LoadFixedIps();

        var secretsToScrub = new List<string>();
        foreach (var ch in fixedIps)
        {
            if (!string.IsNullOrWhiteSpace(ch.ProtectedPassword))
            {
                secretsToScrub.Add(ch.ProtectedPassword);
                if (TryUnprotectSecret(ch.ProtectedPassword, out var plain) && !string.IsNullOrEmpty(plain))
                    secretsToScrub.Add(plain);
            }
            if (!string.IsNullOrWhiteSpace(ch.Username)) secretsToScrub.Add(ch.Username);
        }

        var sanitized = new
        {
            format = "ProxyPickerDiagnosticV6",
            sanitized = true,
            exportedAtUtc = DateTime.UtcNow,
            settings = new
            {
                settings.RoutingMode,
                settings.WhitelistMode,
                settings.ProtectFixedIpInGlobalMode,
                settings.MixedPort,
                settings.ControllerPort,
                settings.ProbePort,
                settings.AllowLan,
                settings.Ipv6,
                settings.UnifiedDelay,
                settings.AutoStartCoreOnLaunch,
                settings.AutoEnableSystemProxyOnStart,
                settings.TunEnabledDesired,
                settings.TunStack,
                settings.TunStrictRoute,
                settings.Theme,
                settings.CloseToTray,
                settings.LaunchAtStartup,
                settings.PrivacyMaskIp,
                favoriteNodeCount = settings.FavoriteNodes.Count,
                customRuleCount = settings.CustomRules.Count
            },
            profiles = profiles.Select(p => new
            {
                p.Id,
                p.Name,
                p.SourceKind,
                hasRemoteUrl = !string.IsNullOrWhiteSpace(p.SourceUrl),
                p.DownloadMode,
                p.AutoUpdateHours,
                p.ProxyCount,
                p.GroupCount,
                p.RuleCount,
                p.DetectedFormat,
                p.HasQuota,
                p.LastUpdatedAtUtc,
                lastError = SecretRedactor.RedactText(p.LastError, secretsToScrub)
            }).ToList(),
            appRules = appRules.Select(r => new
            {
                r.Id,
                r.AppName,
                r.ExeName,
                r.MatchByFullPath,
                associatedProcessCount = r.AssociatedProcesses.Count,
                r.Policy,
                r.TargetProxy,
                r.FixedIpId,
                r.Favorite,
                r.Enabled
            }).ToList(),
            fixedIps = fixedIps.Select(c => new
            {
                c.Id,
                c.Name,
                c.Protocol,
                serverMasked = SecretRedactor.MaskIpAddress(c.Server),
                c.Port,
                hasCredentials = !string.IsNullOrEmpty(c.Username) || c.HasPassword,
                c.FrontHopMode,
                c.FrontHopNode,
                c.AllowUdp,
                c.FailClosed,
                expectedExitMasked = SecretRedactor.MaskIpAddress(c.ExpectedExitIp),
                lastExitMasked = SecretRedactor.MaskIpAddress(c.LastExitIp),
                c.LastCountry,
                c.LastAsn,
                c.LastDelayMs,
                c.Enabled,
                lastCheckError = SecretRedactor.RedactText(c.LastCheckError, secretsToScrub)
            }).ToList(),
            recentLogs = (logs ?? Array.Empty<KernelLogItem>()).TakeLast(150).Select(l => new
            {
                l.Timestamp,
                l.Level,
                l.Source,
                message = SecretRedactor.RedactText(l.Message, secretsToScrub)
            }).ToList()
        };

        return JsonSerializer.Serialize(sanitized, JsonOptions);
    }

    /// <summary>
    /// 导出【加密完整迁移包 (.ppbak)】：使用用户口令 (PBKDF2-SHA256 + AES-256-GCM) 加密全部配置与订阅，
    /// 可选是否包含固定 IP 密码（默认可勾选包含，全程强加密，绝不以明文暴露）。
    /// </summary>
    public byte[] ExportEncryptedMigrationBundle(string passphrase, bool includeFixedIpPasswords)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 6)
            throw new ArgumentException("迁移包加密口令至少需要 6 个字符。");

        var profiles = LoadProfiles();
        var yamls = new Dictionary<string, string>();
        foreach (var p in profiles)
        {
            var y = LoadProfileYaml(p.Id);
            if (!string.IsNullOrWhiteSpace(y)) yamls[p.Id] = y;
        }

        var fixedPayload = LoadFixedIps().Select(c =>
        {
            var copy = c.Clone();
            copy.ProtectedPassword = "";
            if (includeFixedIpPasswords && c.HasPassword && TryUnprotectSecret(c.ProtectedPassword, out var plain))
                copy.PlainPasswordInput = plain;
            else
                copy.PlainPasswordInput = null;
            return copy;
        }).ToList();

        var payload = new MigrationPayload
        {
            Format = "ProxyPickerMigrationV6",
            ExportedAtUtc = DateTime.UtcNow,
            IncludesFixedIpPasswords = includeFixedIpPasswords,
            Settings = LoadSettings(),
            Profiles = profiles,
            ProfileYamls = yamls,
            AppRules = LoadAppRules(),
            FixedIps = fixedPayload
        };

        var plainJson = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        var salt = RandomNumberGenerator.GetBytes(16);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(passphrase), salt, 120_000, HashAlgorithmName.SHA256, 32);
        var cipher = new byte[plainJson.Length];
        var tag = new byte[16];
        using (var aes = new AesGcm(key, 16))
        {
            aes.Encrypt(nonce, plainJson, cipher, tag);
        }

        var envelope = JsonSerializer.Serialize(new
        {
            v = 1,
            kdf = "PBKDF2-SHA256-120000",
            salt = Convert.ToBase64String(salt),
            nonce = Convert.ToBase64String(nonce),
            tag = Convert.ToBase64String(tag),
            data = Convert.ToBase64String(cipher)
        });
        return Encoding.UTF8.GetBytes(EncBundlePrefix + envelope);
    }

    public (MigrationBundlePreview Preview, MigrationPayload? Payload) DecryptMigrationBundle(byte[] rawBytes, string passphrase)
    {
        try
        {
            var text = Encoding.UTF8.GetString(rawBytes);
            if (!text.StartsWith(EncBundlePrefix, StringComparison.Ordinal))
                return (new MigrationBundlePreview { Ok = false, Error = "文件不是有效的 ProxyPicker 6.0 加密迁移包 (.ppbak)。" }, null);

            using var envDoc = JsonDocument.Parse(text[EncBundlePrefix.Length..]);
            var r = envDoc.RootElement;
            var salt = Convert.FromBase64String(r.GetProperty("salt").GetString() ?? "");
            var nonce = Convert.FromBase64String(r.GetProperty("nonce").GetString() ?? "");
            var tag = Convert.FromBase64String(r.GetProperty("tag").GetString() ?? "");
            var cipher = Convert.FromBase64String(r.GetProperty("data").GetString() ?? "");

            var key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(passphrase ?? ""), salt, 120_000, HashAlgorithmName.SHA256, 32);
            var plain = new byte[cipher.Length];
            using (var aes = new AesGcm(key, 16))
            {
                aes.Decrypt(nonce, cipher, tag, plain);
            }

            var payload = JsonSerializer.Deserialize<MigrationPayload>(plain, JsonOptions);
            if (payload == null || payload.Format != "ProxyPickerMigrationV6")
                return (new MigrationBundlePreview { Ok = false, Error = "迁移包内容结构无效。" }, null);

            return (new MigrationBundlePreview
            {
                Ok = true,
                ExportedAtUtc = payload.ExportedAtUtc,
                ProfileCount = payload.Profiles.Count,
                AppRuleCount = payload.AppRules.Count,
                FixedIpCount = payload.FixedIps.Count,
                IncludesFixedIpPasswords = payload.IncludesFixedIpPasswords
            }, payload);
        }
        catch (CryptographicException)
        {
            return (new MigrationBundlePreview { Ok = false, Error = "口令错误或迁移包文件已损坏，未改动当前配置。" }, null);
        }
        catch (Exception ex)
        {
            return (new MigrationBundlePreview { Ok = false, Error = "读取迁移包失败：" + ex.Message }, null);
        }
    }

    public sealed class MigrationPayload
    {
        public string Format { get; set; } = "";
        public DateTime ExportedAtUtc { get; set; }
        public bool IncludesFixedIpPasswords { get; set; }
        public AppSettings Settings { get; set; } = new();
        public List<SubscriptionProfile> Profiles { get; set; } = new();
        public Dictionary<string, string> ProfileYamls { get; set; } = new();
        public List<AppRuleEntry> AppRules { get; set; } = new();
        public List<FixedIpChannel> FixedIps { get; set; } = new();
    }

    private (T Value, StorageReadState State) ReadJsonStrict<T>(string path, Func<T> fallback, bool useLastKnownGood)
    {
        lock (_gate)
        {
            if (!File.Exists(path)) return (fallback(), StorageReadState.NotFound);
            try
            {
                var text = File.ReadAllText(path, Encoding.UTF8);
                if (string.IsNullOrWhiteSpace(text)) throw new JsonException("文件内容为空");
                var parsed = JsonSerializer.Deserialize<T>(text, JsonOptions);
                if (parsed == null) throw new JsonException("反序列化返回空对象");
                return (parsed, StorageReadState.Ok);
            }
            catch
            {
                // 备份损坏文件用于事后排查
                try
                {
                    var corruptCopy = Path.Combine(BackupsDir, $"{Path.GetFileName(path)}.corrupt_{DateTime.UtcNow:yyyyMMddHHmmss}");
                    File.Copy(path, corruptCopy, overwrite: true);
                }
                catch { }

                // 尝试从最近已验收的 last_known_good 快照恢复（避免 P0-07 空规则放行）
                if (useLastKnownGood)
                {
                    var lkgPath = Path.Combine(LastKnownGoodDir, Path.GetFileName(path));
                    if (File.Exists(lkgPath))
                    {
                        try
                        {
                            var lkgText = File.ReadAllText(lkgPath, Encoding.UTF8);
                            var recovered = JsonSerializer.Deserialize<T>(lkgText, JsonOptions);
                            if (recovered != null)
                                return (recovered, StorageReadState.RecoveredFromLastKnownGood);
                        }
                        catch { }
                    }
                }

                return (fallback(), StorageReadState.Corrupted);
            }
        }
    }

    private void CopyIfValidJson(string srcPath)
    {
        if (!File.Exists(srcPath)) return;
        try
        {
            var text = File.ReadAllText(srcPath, Encoding.UTF8);
            using var _ = JsonDocument.Parse(text);
            var dst = Path.Combine(LastKnownGoodDir, Path.GetFileName(srcPath));
            var tmp = dst + ".tmp";
            File.WriteAllText(tmp, text, new UTF8Encoding(false));
            if (File.Exists(dst)) File.Replace(tmp, dst, null);
            else File.Move(tmp, dst);
        }
        catch { }
    }

    private void WriteJsonAtomic<T>(string path, T value)
    {
        var json = JsonSerializer.Serialize(value, JsonOptions);
        var bytes = new UTF8Encoding(false).GetBytes(json);
        lock (_gate)
        {
            WriteBytesAtomicUnlocked(path, bytes);
        }
    }

    private static void WriteBytesAtomicUnlocked(string path, byte[] bytes)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, bytes);
        if (File.Exists(path))
            File.Replace(tmp, path, null);
        else
            File.Move(tmp, path);
    }

    private static void TryRestrictDirectoryToCurrentUser(string dirPath)
    {
        try
        {
            var di = new DirectoryInfo(dirPath);
            var sec = di.GetAccessControl();
            var currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser == null) return;
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule existing in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                sec.RemoveAccessRule(existing);
            sec.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            var sysSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            sec.AddAccessRule(new FileSystemAccessRule(sysSid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            di.SetAccessControl(sec);
        }
        catch { }
    }

    private static string SanitizeFileToken(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (var ch in raw)
        {
            if (char.IsLetterOrDigit(ch) || ch == '_' || ch == '-') sb.Append(ch);
        }
        return sb.Length > 0 ? sb.ToString() : "profile";
    }
}
