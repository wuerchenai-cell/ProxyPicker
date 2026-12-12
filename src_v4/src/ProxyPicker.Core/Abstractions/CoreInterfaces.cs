using System;
using System.Collections.Generic;
using System.Threading;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Abstractions
{
    public sealed class MihomoJsonResult
    {
        public bool Ok { get; set; }
        public int StatusCode { get; set; }
        public Dictionary<string, object> Data { get; set; }
        public string Error { get; set; } = "";
    }

    public sealed class MihomoWriteResult
    {
        public bool Ok { get; set; }
        public int StatusCode { get; set; }
        public string Error { get; set; } = "";
    }

    /// <summary>官方 Clash/mihomo 控制 API 客户端抽象（纯内存操作，零磁盘侵入）。</summary>
    public interface IMihomoClient
    {
        ClientEnvironment CurrentEnvironment { get; }
        ClientEnvironment RefreshEnvironment(bool force = false);
        MihomoJsonResult GetJson(string path, int timeoutMs = 3500, CancellationToken ct = default);
        MihomoWriteResult PutConfigPayload(string yamlPayload, int timeoutMs = 8000, CancellationToken ct = default);
        MihomoWriteResult SwitchProxyGroup(string groupName, string targetName, int timeoutMs = 4000, CancellationToken ct = default);
        [Obsolete("T59 已退役通用解固定组 API 在生产中的使用，任何模式解固定请求必须为 0")]
        MihomoWriteResult UnfixProxyGroup(string groupName, int timeoutMs = 4000, CancellationToken ct = default);
        MihomoWriteResult PatchMode(string mode, int timeoutMs = 4000, CancellationToken ct = default);
        MihomoWriteResult CloseConnection(string connectionId, int timeoutMs = 2500, CancellationToken ct = default);
        /// <summary>通过内核测量指定节点/通道对指定目标 URL 的延迟（支持 expected=200-499 避免对 API 端点 401/404 误判不通）。</summary>
        ServiceProbeResult ProbeProxyDelay(string proxyName, ConnectivityProbeTarget target, int timeoutMs = 5000, CancellationToken ct = default);
    }

    /// <summary>T60 可选多代理客户端发现与显式选择接口（保持对现有 IMihomoClient 测试替身 100% 向后兼容）。</summary>
    public interface IMultiClientDiscoveryClient
    {
        List<ClientEnvironment> GetAvailableClients(bool force = false);
        void SetPreferredClientKey(string clientKey);
    }

    /// <summary>本地安全持久化仓库抽象。</summary>
    public interface IConfigStore
    {
        string DataDir { get; }
        bool HasActiveRoutingIntent { get; }
        bool HasSavedRulesFile { get; }
        IntentLoadState LastRulesLoadState { get; }
        string LastRulesError { get; }
        SettingsLoadState LastSettingsLoadState { get; }
        string LastSettingsError { get; }
        bool LastVaultCorrupted { get; }
        string LastVaultError { get; }
        AppSettingsData LoadSettings();
        bool SaveSettings(AppSettingsData settings, out string error);
        List<AppRouteRule> LoadRules();
        bool SaveRules(IList<AppRouteRule> rules, out string error);
        bool DeleteRules(out string error);
        StaticChannelVault LoadVault();
        bool SaveVault(StaticChannelVault vault, out string error);
        bool UpdateStaticChannelAtomic(string channelId, Func<StaticChannelProfile, StaticChannelProfile> transform, out string error);
        bool ExportPortableVault(string passphrase, out byte[] encryptedBlob, out string error);
        bool ImportPortableVault(byte[] encryptedBlob, string passphrase, out string error);
    }

    /// <summary>Windows 进程树与已安装应用探测抽象。</summary>
    public interface IProcessTreeScanner
    {
        List<ProcessSnapshot> CaptureProcessTree();
        Dictionary<string, string> ScanInstalledApps();
        bool IsProcessRunning(string exeName);
        List<int> GetProcessIdsByName(string exeName);
    }

    /// <summary>可选通用桌面软件元数据提供接口（快捷方式 .lnk / 卸载注册表 / PE 产品名），保持对现有测试替身 100% 向后兼容。</summary>
    public interface IInstalledAppMetadataProvider
    {
        Dictionary<string, InstalledAppDescriptor> ScanInstalledAppDescriptors(bool forceRefresh = false);
        string TryGetPeFriendlyName(string exeFullPath);
    }

    /// <summary>窗口前置唤醒与应用拉起抽象（严格遵守铁律：永不向代理客户端发送关闭消息）。</summary>
    public interface IWindowActivator
    {
        bool ActivateRunningProcessWindow(string exeName, string exePath = "");
        bool LaunchProcess(string exePath, string args = "", string workingDir = "");
    }

    public interface IAutostartStore
    {
        bool IsMainAutostartEnabled();
        bool SetMainAutostart(bool enable, string exePath);
        bool IsCompanionWatcherEnabled();
        bool SetCompanionWatcher(bool enable, string exePath);
        bool IsCompanionWatcherRunning();
        bool EnsureCompanionWatcherRunning(string exePath);
        void StopCompanionWatcher();
    }

    public interface IAuditSink
    {
        void Record(string category, string message);
        void RecordError(Exception ex, string context);
        List<AuditEntry> ReadRecent(int maxCount = 200);
    }

    public interface IClock
    {
        DateTime UtcNow { get; }
        DateTime Now { get; }
    }
}
