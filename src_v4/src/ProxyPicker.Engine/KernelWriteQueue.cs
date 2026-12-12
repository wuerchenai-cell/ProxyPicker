using System;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Engine
{
    /// <summary>
    /// 全系统唯一串行内核写队列：
    /// 保证任何时刻只有 1 个写操作修改 Clash 内存配置或策略组，彻底杜绝并发推送打架与状态撕裂。
    /// </summary>
    public sealed class KernelWriteQueue : IDisposable
    {
        readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
        volatile bool _disposed;

        public async Task<KernelOpResult> RunAsync(string name, Func<CancellationToken, KernelOpResult> work, CancellationToken ct = default)
        {
            if (_disposed)
                return new KernelOpResult { Ok = false, Message = "引擎已停止" };

            try
            {
                await _gate.WaitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return new KernelOpResult { Ok = false, Message = "操作已取消" };
            }
            catch (ObjectDisposedException)
            {
                return new KernelOpResult { Ok = false, Message = "引擎已停止" };
            }

            try
            {
                if (_disposed || ct.IsCancellationRequested)
                    return new KernelOpResult { Ok = false, Message = "操作已取消" };
                return work(ct);
            }
            catch (Exception ex)
            {
                return new KernelOpResult { Ok = false, Message = name + " 失败：" + ex.Message };
            }
            finally
            {
                try { _gate.Release(); }
                catch (ObjectDisposedException) { /* 停机并发释放期间允许忽略 */ }
                catch (SemaphoreFullException) { /* 保护性防重复释放 */ }
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _gate.Dispose(); }
            catch (ObjectDisposedException) { }
        }
    }
}
