using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Abstractions;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Engine
{
    /// <summary>单条内核写操作可追溯审计记录（满足 T59 第 2 节单一分流控制入口审计要求）。</summary>
    public sealed class KernelWriteAuditRecord
    {
        public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
        public string Caller { get; set; } = "";
        public string Action { get; set; } = "";
        public string Target { get; set; } = "";
        public string Reason { get; set; } = "";
        public long Revision { get; set; }
        public bool IsAutomatic { get; set; }
        public bool BlockedByPause { get; set; }
        public bool Ok { get; set; }
        public int StatusCode { get; set; }
        public string Error { get; set; } = "";
    }

    /// <summary>
    /// T59 单一分流控制写入网关：
    /// 所有会改变 Clash 内核状态的写操作（PutConfig / SwitchGroup / PatchMode / CloseVerifiedConnection）
    /// 必须唯一经由本网关串行执行并登记审计；彻底收敛写权限并物理阻断暂停态自动写入与已退役的 UnfixProxyGroup。
    /// </summary>
    public sealed class KernelControlGateway : IDisposable
    {
        readonly IMihomoClient _mihomo;
        readonly KernelWriteQueue _queue;
        readonly Func<bool> _isPausedProvider;
        readonly object _logGate = new object();
        readonly List<KernelWriteAuditRecord> _writeLog = new List<KernelWriteAuditRecord>();

        public KernelControlGateway(IMihomoClient mihomo, KernelWriteQueue queue, Func<bool> isPausedProvider)
        {
            _mihomo = mihomo ?? throw new ArgumentNullException(nameof(mihomo));
            _queue = queue ?? throw new ArgumentNullException(nameof(queue));
            _isPausedProvider = isPausedProvider ?? (() => false);
        }

        public List<KernelWriteAuditRecord> GetWriteLogSnapshot()
        {
            lock (_logGate) { return _writeLog.ToList(); }
        }

        public int TotalPutConfigCalls
        {
            get { lock (_logGate) { return _writeLog.Count(x => x.Action == "PUT_CONFIG" && !x.BlockedByPause); } }
        }

        public int TotalSwitchGroupCalls
        {
            get { lock (_logGate) { return _writeLog.Count(x => x.Action == "SWITCH_GROUP" && !x.BlockedByPause); } }
        }

        public int TotalPatchModeCalls
        {
            get { lock (_logGate) { return _writeLog.Count(x => x.Action == "PATCH_MODE" && !x.BlockedByPause); } }
        }

        public int TotalCloseConnectionCalls
        {
            get { lock (_logGate) { return _writeLog.Count(x => x.Action == "CLOSE_CONN" && !x.BlockedByPause); } }
        }

        /// <summary>在唯一串行写队列中执行受控复合事务（供编排器在读-编-写-核闭环中使用）。</summary>
        public Task<KernelOpResult> RunSerializedAsync(string opName, Func<CancellationToken, KernelOpResult> work, CancellationToken ct = default)
            => _queue.RunAsync(opName, work, ct);

        /// <summary>唯一允许提交 PUT /configs?force=true 的生产入口。</summary>
        public MihomoWriteResult PutConfigInsideQueue(
            string caller,
            string reason,
            long revision,
            string yamlPayload,
            bool isAutomatic,
            bool allowWhilePaused,
            int timeoutMs = 9000,
            CancellationToken ct = default)
        {
            if (isAutomatic && !allowWhilePaused && _isPausedProvider())
            {
                Record(caller, "PUT_CONFIG", "/configs?force=true", reason, revision, isAutomatic, blocked: true, ok: false, status: 0, error: "暂停态已阻断自动写入");
                return new MihomoWriteResult { Ok = false, StatusCode = 0, Error = "当前处于暂停态，已阻断自动写入" };
            }
            var r = _mihomo.PutConfigPayload(yamlPayload, timeoutMs, ct);
            Record(caller, "PUT_CONFIG", "/configs?force=true", reason, revision, isAutomatic, blocked: false, ok: r.Ok, status: r.StatusCode, error: r.Error);
            return r;
        }

        /// <summary>唯一允许切换指定策略组目标的生产入口（严禁触碰自动组解固定）。</summary>
        public MihomoWriteResult SwitchGroupInsideQueue(
            string caller,
            string reason,
            long revision,
            string groupName,
            string targetName,
            bool isAutomatic,
            bool allowWhilePaused = false,
            int timeoutMs = 4000,
            CancellationToken ct = default)
        {
            if (isAutomatic && !allowWhilePaused && _isPausedProvider())
            {
                Record(caller, "SWITCH_GROUP", groupName + "->" + targetName, reason, revision, isAutomatic, blocked: true, ok: false, status: 0, error: "暂停态已阻断自动切组");
                return new MihomoWriteResult { Ok = false, StatusCode = 0, Error = "当前处于暂停态，已阻断自动切组" };
            }
            var r = _mihomo.SwitchProxyGroup(groupName, targetName, timeoutMs, ct);
            Record(caller, "SWITCH_GROUP", groupName + "->" + targetName, reason, revision, isAutomatic, blocked: false, ok: r.Ok, status: r.StatusCode, error: r.Error);
            return r;
        }

        /// <summary>唯一允许用户显式切换 Clash 运行模式的生产入口（绝不允许后台自动切换）。</summary>
        public MihomoWriteResult PatchModeInsideQueue(
            string caller,
            string reason,
            long revision,
            string mode,
            int timeoutMs = 4000,
            CancellationToken ct = default)
        {
            var r = _mihomo.PatchMode(mode, timeoutMs, ct);
            Record(caller, "PATCH_MODE", mode, reason, revision, isAuto: false, blocked: false, ok: r.Ok, status: r.StatusCode, error: r.Error);
            return r;
        }

        /// <summary>唯一允许关闭单条已确证归属连接的生产入口（T59 已退役按主组批量掐连接）。</summary>
        public MihomoWriteResult CloseVerifiedConnectionInsideQueue(
            string caller,
            string reason,
            long revision,
            string connectionId,
            string verifiedAppExe,
            int timeoutMs = 2000,
            CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(connectionId) || string.IsNullOrWhiteSpace(verifiedAppExe))
            {
                Record(caller, "CLOSE_CONN", connectionId ?? "", "拒绝无归属连接关闭", revision, false, true, false, 0, "缺少确证应用归属");
                return new MihomoWriteResult { Ok = false, Error = "拒绝关闭归属未确证的连接" };
            }
            var r = _mihomo.CloseConnection(connectionId, timeoutMs, ct);
            Record(caller, "CLOSE_CONN", verifiedAppExe + ":" + connectionId, reason, revision, isAuto: false, blocked: false, ok: r.Ok, status: r.StatusCode, error: r.Error);
            return r;
        }

        void Record(string caller, string action, string target, string reason, long rev, bool isAuto, bool blocked, bool ok, int status, string error)
        {
            lock (_logGate)
            {
                _writeLog.Add(new KernelWriteAuditRecord
                {
                    TimestampUtc = DateTime.UtcNow,
                    Caller = caller ?? "",
                    Action = action ?? "",
                    Target = target ?? "",
                    Reason = reason ?? "",
                    Revision = rev,
                    IsAutomatic = isAuto,
                    BlockedByPause = blocked,
                    Ok = ok,
                    StatusCode = status,
                    Error = error ?? ""
                });
                if (_writeLog.Count > 500)
                    _writeLog.RemoveRange(0, _writeLog.Count - 500);
            }
        }

        public void Dispose()
        {
            _queue.Dispose();
        }
    }
}
