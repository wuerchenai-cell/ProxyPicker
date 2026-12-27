using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Storage;

/// <summary>
/// 7.0 状态持久化与快照仓库（基于 ConfigStore 同一安全隔离数据目录）：
/// - 原子临时文件替换写入 v7_state.json；
/// - 每次成功提交自动维护 last_known_good/v7_state.json 与 prev_saved/v7_state.json（支持“还原上次保存前状态”）；
/// - 严格区分 NotFound / Ok / RecoveredFromLastKnownGood / Corrupted，绝不因损坏文件以空规则静默放行；
/// - 提供严格白名单脱敏诊断导出与 PBKDF2-SHA256 + AES-256-GCM 加密迁移包（.pp7bak）。
/// </summary>
public sealed class V7StateStore
{
    private static readonly JsonSerializerOptions JsonOpt = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private const string V7BundlePrefix = "PPBAK7-AESGCM:";
    private readonly ConfigStore _baseStore;
    private readonly object _gate = new();

    public string StatePath => Path.Combine(_baseStore.DataDir, "v7_state.json");
    public string LastKnownGoodStatePath => Path.Combine(_baseStore.LastKnownGoodDir, "v7_state.json");
    public string PreviousSavedStatePath => Path.Combine(_baseStore.BackupsDir, "v7_state_previous.json");
    public StorageReadState LastReadState { get; private set; } = StorageReadState.NotFound;

    public V7StateStore(ConfigStore baseStore)
    {
        _baseStore = baseStore;
    }

    public (V7PersistedState State, StorageReadState ReadState) LoadWithState()
    {
        lock (_gate)
        {
            if (!File.Exists(StatePath))
            {
                LastReadState = StorageReadState.NotFound;
                return (new V7PersistedState(), StorageReadState.NotFound);
            }

            if (TryDeserialize(StatePath, out var primary) && primary != null)
            {
                LastReadState = StorageReadState.Ok;
                return (primary, StorageReadState.Ok);
            }

            if (File.Exists(LastKnownGoodStatePath) && TryDeserialize(LastKnownGoodStatePath, out var recovered) && recovered != null)
            {
                LastReadState = StorageReadState.RecoveredFromLastKnownGood;
                return (recovered, StorageReadState.RecoveredFromLastKnownGood);
            }

            LastReadState = StorageReadState.Corrupted;
            return (new V7PersistedState(), StorageReadState.Corrupted);
        }
    }

    public V7PersistedState Load() => LoadWithState().State;

    public void Save(V7PersistedState state, bool commitLastKnownGood = false)
    {
        lock (_gate)
        {
            // 保存前将上一份已验证状态备份到 PreviousSavedStatePath，供用户“还原上次保存前状态”
            if (File.Exists(StatePath))
            {
                try { File.Copy(StatePath, PreviousSavedStatePath, overwrite: true); } catch { }
            }

            // 落盘前确保内存中临时明文输入字段全部清空
            foreach (var src in state.Sources)
            {
                if (src.StaticLanding != null) src.StaticLanding.PlainPasswordInput = null;
            }

            var json = JsonSerializer.Serialize(state, JsonOpt);
            var tmp = StatePath + ".tmp." + Guid.NewGuid().ToString("N")[..6];
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            File.Move(tmp, StatePath, overwrite: true);

            if (commitLastKnownGood)
            {
                File.Copy(StatePath, LastKnownGoodStatePath, overwrite: true);
            }
            LastReadState = StorageReadState.Ok;
        }
    }

    public bool HasPreviousSavedSnapshot() => File.Exists(PreviousSavedStatePath);

    public bool TryRestorePreviousSaved(out V7PersistedState? restored)
    {
        lock (_gate)
        {
            restored = null;
            if (!File.Exists(PreviousSavedStatePath)) return false;
            if (!TryDeserialize(PreviousSavedStatePath, out var loaded) || loaded == null) return false;
            Save(loaded, commitLastKnownGood: true);
            restored = loaded;
            return true;
        }
    }

    /// <summary>严格字段白名单脱敏诊断导出（零订阅 URL、零密码、零节点服务器、零本机私有路径）。</summary>
    public string ExportSanitizedDiagnosticJson(V7PersistedState state)
    {
        var diag = new
        {
            schema = "proxypicker-v8-diagnostic-sanitized",
            version = "8.2.0",
            exportedAtUtc = DateTime.UtcNow,
            preferences = new
            {
                state.Preferences.PreferredTakeover,
                state.Preferences.ScopeMode,
                state.Preferences.Theme,
                state.Preferences.PrivacyMaskIp,
                state.Preferences.MixedPort,
                state.Preferences.ControllerPort,
                state.Preferences.ProbePort,
                state.Preferences.Ipv6,
                state.Preferences.TunStack,
                state.Preferences.AutoMonitorEnabled,
                state.Preferences.AutoMonitorIntervalSeconds,
                state.Preferences.Revision
            },
            sources = state.Sources.Select(s => new
            {
                s.Id,
                s.Name,
                s.Kind,
                s.Enabled,
                s.IsBaseRuleSource,
                s.NodeCount,
                s.GroupCount,
                s.RuleCount,
                s.HasQuota,
                s.DetectedFormat,
                s.LastUpdatedAtUtc,
                lastError = SecretRedactor.RedactText(s.LastError)
            }),
            routes = state.Routes.Select(r => new
            {
                r.Id,
                r.Name,
                r.Purpose,
                r.Enabled,
                r.IsFixedExit,
                r.AllowedSourceIds,
                r.RegionMode,
                r.AllowedRegions,
                r.AnchorRegionCode,
                r.PoolMode,
                candidateCount = r.CandidateNodeIds.Count,
                r.SwitchMode,
                r.OnFailure,
                r.RuntimeHealthState,
                lastVerifiedExitMasked = SecretRedactor.MaskIpAddress(r.LastVerifiedExitIp),
                r.LastVerifiedRegion,
                r.LastDelayMs,
                r.LastVerifiedAtUtc,
                lastCheckError = SecretRedactor.RedactText(r.LastCheckError)
            }),
            apps = state.AppBindings.Select(a => new
            {
                a.Id,
                a.DisplayName,
                a.PrimaryExeName,
                a.RouteId,
                a.DirectOverride,
                a.Duration,
                a.Enabled,
                a.Favorite,
                a.Hidden,
                confirmedMemberCount = a.Members.Count,
                pendingMemberCount = a.PendingMembers.Count,
                a.ObservedStatusLabel,
                a.HasSharedHostLimitation
            }),
            workspaces = state.Workspaces.Select(w => new { w.Id, w.Name, mappedCount = w.AppToRouteMap.Count }),
            recentActivities = state.Activities.Take(50).Select(e => new
            {
                e.AtUtc,
                e.Level,
                e.Category,
                title = SecretRedactor.RedactText(e.Title),
                detail = SecretRedactor.RedactText(e.Detail)
            })
        };
        return JsonSerializer.Serialize(diag, JsonOpt);
    }

    public sealed class V7MigrationPayload
    {
        public string Format { get; set; } = "proxypicker-v7-migration";
        public DateTime ExportedAtUtc { get; set; } = DateTime.UtcNow;
        public V7PersistedState State { get; set; } = new();
        public Dictionary<string, string> SourceYamls { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> StaticPlainPasswords { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    public byte[] ExportEncryptedBundle(V7PersistedState state, string passphrase, bool includeStaticPasswords)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 6)
            throw new ArgumentException("迁移包加密口令至少需要 6 位字符。");

        var clone = JsonSerializer.Deserialize<V7PersistedState>(JsonSerializer.Serialize(state, JsonOpt), JsonOpt) ?? new V7PersistedState();
        var payload = new V7MigrationPayload { State = clone };

        foreach (var src in clone.Sources)
        {
            if (src.Kind == SourceKind.StaticChannel && src.StaticLanding != null)
            {
                if (includeStaticPasswords && ConfigStore.TryUnprotectSecret(src.StaticLanding.ProtectedPassword, out var plain) && !string.IsNullOrEmpty(plain))
                    payload.StaticPlainPasswords[src.Id] = plain;
                src.StaticLanding.ProtectedPassword = "";
                src.StaticLanding.PlainPasswordInput = null;
            }
            else
            {
                var yaml = _baseStore.LoadProfileYaml(src.Id);
                if (!string.IsNullOrWhiteSpace(yaml)) payload.SourceYamls[src.Id] = yaml;
            }
        }

        byte[] plainBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, JsonOpt));
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(passphrase), salt, 120_000, HashAlgorithmName.SHA256, 32);
        byte[] cipher = new byte[plainBytes.Length];
        byte[] tag = new byte[16];
        using (var aes = new AesGcm(key, 16))
            aes.Encrypt(nonce, plainBytes, cipher, tag);

        var env = new
        {
            salt = Convert.ToBase64String(salt),
            nonce = Convert.ToBase64String(nonce),
            tag = Convert.ToBase64String(tag),
            cipher = Convert.ToBase64String(cipher)
        };
        return Encoding.UTF8.GetBytes(V7BundlePrefix + JsonSerializer.Serialize(env));
    }

    public (MigrationBundlePreview Preview, V7MigrationPayload? Payload) DecryptBundle(byte[] rawBytes, string passphrase)
    {
        try
        {
            var text = Encoding.UTF8.GetString(rawBytes).Trim();
            if (!text.StartsWith(V7BundlePrefix, StringComparison.Ordinal))
                return (new MigrationBundlePreview { Ok = false, Error = "不是有效的 ProxyPicker 7.0 加密迁移包格式。" }, null);

            using var doc = JsonDocument.Parse(text[V7BundlePrefix.Length..]);
            var r = doc.RootElement;
            byte[] salt = Convert.FromBase64String(r.GetProperty("salt").GetString() ?? "");
            byte[] nonce = Convert.FromBase64String(r.GetProperty("nonce").GetString() ?? "");
            byte[] tag = Convert.FromBase64String(r.GetProperty("tag").GetString() ?? "");
            byte[] cipher = Convert.FromBase64String(r.GetProperty("cipher").GetString() ?? "");
            byte[] key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(passphrase), salt, 120_000, HashAlgorithmName.SHA256, 32);
            byte[] plain = new byte[cipher.Length];
            using (var aes = new AesGcm(key, 16))
                aes.Decrypt(nonce, cipher, tag, plain);

            var payload = JsonSerializer.Deserialize<V7MigrationPayload>(Encoding.UTF8.GetString(plain), JsonOpt);
            if (payload == null)
                return (new MigrationBundlePreview { Ok = false, Error = "迁移包内容损坏。" }, null);

            var preview = new MigrationBundlePreview
            {
                Ok = true,
                ProfileCount = payload.State.Sources.Count,
                AppRuleCount = payload.State.AppBindings.Count,
                FixedIpCount = payload.State.Routes.Count(x => x.IsFixedExit),
                IncludesFixedIpPasswords = payload.StaticPlainPasswords.Count > 0,
                ExportedAtUtc = payload.ExportedAtUtc
            };
            return (preview, payload);
        }
        catch (CryptographicException)
        {
            return (new MigrationBundlePreview { Ok = false, Error = "解密口令错误或迁移包已被篡改。" }, null);
        }
        catch (Exception ex)
        {
            return (new MigrationBundlePreview { Ok = false, Error = $"解析迁移包失败：{ex.Message}" }, null);
        }
    }

    private static bool TryDeserialize(string path, out V7PersistedState? val)
    {
        val = null;
        try
        {
            var text = File.ReadAllText(path, Encoding.UTF8);
            val = JsonSerializer.Deserialize<V7PersistedState>(text, JsonOpt);
            return val != null;
        }
        catch { return false; }
    }
}
