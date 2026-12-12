using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyPicker.Core.Abstractions;

namespace ProxyPicker.Engine
{
    /// <summary>后台调度器显式生命周期状态机（替代多个并发 async void Timer）。</summary>
    public enum SchedulerLifecyclePhase
    {
        Idle = 0,
        Running = 1,
        Stopping = 2,
        Stopped = 3
    }

    /// <summary>单个周期任务的显式健康与退避遥测状态。</summary>
    public sealed class ScheduledJobTelemetry
    {
        public string Name { get; set; } = "";
        public TimeSpan Interval { get; set; }
        public DateTime? LastSuccessUtc { get; set; }
        public DateTime? LastFailureUtc { get; set; }
        public int ConsecutiveFailures { get; set; }
        public string LastError { get; set; } = "";
    }

    /// <summary>
    /// 单一异步状态机调度器：
    /// 1) 彻底取代 4 个独立 System.Threading.Timer（消除 async void 回调与多路并发状态覆写）；
    /// 2) 严格显式生命周期（Idle -&gt; Running -&gt; Stopping -&gt; Stopped），StopAsync 保证停机时零残留并发；
    /// 3) 任何周期任务抛出的异常绝不静默丢弃：记录 ConsecutiveFailures / LastError，首次或变更时记入审计日志，并按指数退避防止故障空转。
    /// </summary>
    public sealed class RuntimeScheduler : IDisposable
    {
        sealed class JobEntry
        {
            public string Name;
            public TimeSpan Interval;
            public TimeSpan MaxBackoff;
            public Func<CancellationToken, Task> Action;
            public DateTime NextRunUtc;
            public DateTime? LastSuccessUtc;
            public DateTime? LastFailureUtc;
            public int ConsecutiveFailures;
            public string LastError = "";
            public string LastLoggedError = "";
        }

        readonly object _gate = new object();
        readonly List<JobEntry> _jobs = new List<JobEntry>();
        readonly IAuditSink _audit;
        readonly int _tickMs;

        CancellationTokenSource _loopCts;
        Task _loopTask;
        int _phase = (int)SchedulerLifecyclePhase.Idle;

        public SchedulerLifecyclePhase Phase => (SchedulerLifecyclePhase)Volatile.Read(ref _phase);

        public RuntimeScheduler(IAuditSink audit = null, int tickMs = 250)
        {
            _audit = audit;
            _tickMs = Math.Max(20, Math.Min(1000, tickMs));
        }

        /// <summary>注册一个周期任务（仅在启动前调用）。</summary>
        public void RegisterJob(string name, TimeSpan initialDelay, TimeSpan interval, Func<CancellationToken, Task> action, TimeSpan? maxBackoff = null)
        {
            if (string.IsNullOrWhiteSpace(name)) throw new ArgumentNullException(nameof(name));
            if (action == null) throw new ArgumentNullException(nameof(action));
            lock (_gate)
            {
                _jobs.Add(new JobEntry
                {
                    Name = name,
                    Interval = interval < TimeSpan.FromMilliseconds(50) ? TimeSpan.FromMilliseconds(50) : interval,
                    MaxBackoff = maxBackoff ?? TimeSpan.FromMinutes(2),
                    Action = action,
                    NextRunUtc = DateTime.UtcNow + (initialDelay < TimeSpan.Zero ? TimeSpan.Zero : initialDelay)
                });
            }
        }

        public void Start(CancellationToken externalToken = default)
        {
            if (Interlocked.CompareExchange(ref _phase, (int)SchedulerLifecyclePhase.Running, (int)SchedulerLifecyclePhase.Idle) != (int)SchedulerLifecyclePhase.Idle)
                return;

            _loopCts = externalToken.CanBeCanceled
                ? CancellationTokenSource.CreateLinkedTokenSource(externalToken)
                : new CancellationTokenSource();
            var ct = _loopCts.Token;
            _loopTask = Task.Run(() => RunLoopAsync(ct), CancellationToken.None);
        }

        async Task RunLoopAsync(CancellationToken ct)
        {
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    DateTime now = DateTime.UtcNow;
                    List<JobEntry> dueJobs;
                    lock (_gate)
                    {
                        dueJobs = _jobs.Where(j => now >= j.NextRunUtc).ToList();
                    }

                    foreach (var job in dueJobs)
                    {
                        if (ct.IsCancellationRequested) break;
                        await ExecuteJobSafeAsync(job, ct).ConfigureAwait(false);
                    }

                    if (ct.IsCancellationRequested) break;
                    await Task.Delay(_tickMs, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // 正常取消退出
            }
            catch (ObjectDisposedException)
            {
                // 停机释放期间正常结束
            }
            finally
            {
                Volatile.Write(ref _phase, (int)SchedulerLifecyclePhase.Stopped);
            }
        }

        async Task ExecuteJobSafeAsync(JobEntry job, CancellationToken ct)
        {
            try
            {
                await job.Action(ct).ConfigureAwait(false);
                lock (_gate)
                {
                    job.LastSuccessUtc = DateTime.UtcNow;
                    if (job.ConsecutiveFailures > 0)
                        _audit?.Record("SCHED", "后台任务恢复正常：" + job.Name + "（此前连续失败 " + job.ConsecutiveFailures + " 次）");
                    job.ConsecutiveFailures = 0;
                    job.LastError = "";
                    job.LastLoggedError = "";
                    job.NextRunUtc = DateTime.UtcNow + job.Interval;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // 正常停机取消
            }
            catch (Exception ex)
            {
                string errMsg = ex.GetType().Name + ": " + ex.Message;
                TimeSpan delay;
                bool shouldLog;
                int failCount;
                lock (_gate)
                {
                    job.ConsecutiveFailures++;
                    failCount = job.ConsecutiveFailures;
                    job.LastFailureUtc = DateTime.UtcNow;
                    job.LastError = errMsg;
                    shouldLog = failCount == 1 || !string.Equals(job.LastLoggedError, errMsg, StringComparison.Ordinal) || failCount % 10 == 0;
                    if (shouldLog) job.LastLoggedError = errMsg;

                    // 指数退避（最大不超过 MaxBackoff），防止异常时无界空转消耗 CPU
                    double mult = Math.Pow(2, Math.Min(4, failCount - 1));
                    long backoffTicks = (long)Math.Min(job.MaxBackoff.Ticks, Math.Max(job.Interval.Ticks, job.Interval.Ticks * mult));
                    delay = TimeSpan.FromTicks(backoffTicks);
                    job.NextRunUtc = DateTime.UtcNow + delay;
                }

                if (shouldLog)
                    _audit?.Record("SCHED_ERR", "后台任务异常 [" + job.Name + "]（第 " + failCount + " 次，退避 " + (int)delay.TotalSeconds + "s）：" + errMsg);
            }
        }

        public List<ScheduledJobTelemetry> GetTelemetrySnapshot()
        {
            lock (_gate)
            {
                return _jobs.Select(j => new ScheduledJobTelemetry
                {
                    Name = j.Name,
                    Interval = j.Interval,
                    LastSuccessUtc = j.LastSuccessUtc,
                    LastFailureUtc = j.LastFailureUtc,
                    ConsecutiveFailures = j.ConsecutiveFailures,
                    LastError = j.LastError
                }).ToList();
            }
        }

        public async Task StopAsync(int timeoutMs = 2000)
        {
            int prev = Interlocked.Exchange(ref _phase, (int)SchedulerLifecyclePhase.Stopping);
            if (prev == (int)SchedulerLifecyclePhase.Idle || prev == (int)SchedulerLifecyclePhase.Stopped)
            {
                Volatile.Write(ref _phase, (int)SchedulerLifecyclePhase.Stopped);
                return;
            }

            try { _loopCts?.Cancel(); }
            catch (ObjectDisposedException) { }

            var task = _loopTask;
            if (task != null)
            {
                try
                {
                    await Task.WhenAny(task, Task.Delay(Math.Max(100, timeoutMs))).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { }
            }
            Volatile.Write(ref _phase, (int)SchedulerLifecyclePhase.Stopped);
        }

        public void Dispose()
        {
            Volatile.Write(ref _phase, (int)SchedulerLifecyclePhase.Stopping);
            try { _loopCts?.Cancel(); }
            catch (ObjectDisposedException) { }
            try { _loopCts?.Dispose(); }
            catch (ObjectDisposedException) { }
            Volatile.Write(ref _phase, (int)SchedulerLifecyclePhase.Stopped);
        }
    }
}
