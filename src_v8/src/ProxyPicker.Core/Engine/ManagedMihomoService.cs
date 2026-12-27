using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using ProxyPicker.Core.Models;
using ProxyPicker.Core.Storage;

namespace ProxyPicker.Core.Engine;

/// <summary>
/// 独立受管 Mihomo 进程守护宿主（根治 P1-03、P1-07、P1-13、P2-02）：
/// - 监听子进程 Exited 事件，区分主动停机与意外崩溃并通知上层自动回收系统代理租约；
/// - AllocatePorts 支持显式 forceReallocate 实现运行中可靠重绑定三个端口；
/// - 取消磁盘 .bak 明文副本残留，停止/退出时立刻清理 runtime config.yaml；
/// - 日志与 stderr 队列均设硬上限并统一脱敏。
/// </summary>
public sealed class ManagedMihomoService : IDisposable
{
    private readonly ConfigStore _store;
    private readonly string _runtimeDir;
    private readonly object _gate = new();
    private readonly Queue<KernelLogItem> _logs = new();
    private const int MaxLogEntries = 500;
    private const int MaxStderrTail = 200;

    private IntPtr _jobHandle = IntPtr.Zero;
    private Process? _process;
    private bool _intentionalStop;
    private int _activeMixedPort;
    private int _activeControllerPort;
    private int _activeProbePort;
    private string _secret;
    private string _coreVersion = "";
    private string _lastAppliedYaml = "";

    public event Action<KernelLogItem>? LogReceived;
    public event Action<int, string>? UnexpectedExited;

    public bool IsRunning
    {
        get
        {
            lock (_gate) return _process != null && !_process.HasExited;
        }
    }

    public int RunningPid
    {
        get
        {
            lock (_gate) return _process != null && !_process.HasExited ? _process.Id : 0;
        }
    }

    public int ActiveMixedPort => _activeMixedPort;
    public int ActiveControllerPort => _activeControllerPort;
    public int ActiveProbePort => _activeProbePort;
    public string ControllerSecret => _secret;
    public string CoreVersion => _coreVersion;
    public string RuntimeConfigPath => Path.Combine(_store.KernelWorkDir, "config.yaml");

    public ManagedMihomoService(ConfigStore store, string? customRuntimeDir = null)
    {
        _store = store;
        _runtimeDir = !string.IsNullOrWhiteSpace(customRuntimeDir) ? customRuntimeDir : ResolveDefaultRuntimeDir();
        _secret = GenerateSecret();
        CleanupStaleRuntimeConfigFiles();
        EnsureJobObject();
    }

    public string ResolveMihomoBinaryPath()
    {
        var candidate = Path.Combine(_runtimeDir, "mihomo.exe");
        return File.Exists(candidate) ? candidate : "";
    }

    public string ResolveGeoDirectory()
    {
        if (File.Exists(Path.Combine(_runtimeDir, "Country.mmdb"))) return _runtimeDir;
        return _store.KernelWorkDir;
    }

    public List<KernelLogItem> GetRecentLogs()
    {
        lock (_gate) return _logs.ToList();
    }

    public void AppendLog(string level, string source, string message)
    {
        if (string.IsNullOrWhiteSpace(message)) return;
        var clean = SecretRedactor.RedactText(message.Trim());
        var entry = new KernelLogItem
        {
            Timestamp = DateTime.Now,
            Level = level,
            Source = source,
            Message = clean
        };
        lock (_gate)
        {
            _logs.Enqueue(entry);
            while (_logs.Count > MaxLogEntries) _logs.Dequeue();
        }
        LogReceived?.Invoke(entry);
    }

    /// <summary>
    /// 分配无冲突的混合端口、控制端口与探针基址端口。
    /// forceReallocate=true 时忽略当前运行端口，严格按新请求重新校验并分配（根治 P1-13）。
    /// </summary>
    public (bool Ok, string Error, int MixedPort, int ControllerPort, int ProbePort) AllocatePortsStrict(
        AppSettings settings,
        bool forceReallocate = false)
    {
        if (!forceReallocate && IsRunning && _activeMixedPort > 0 && _activeControllerPort > 0 && _activeProbePort > 0)
            return (true, "", _activeMixedPort, _activeControllerPort, _activeProbePort);

        if (settings.MixedPort is < 1025 or > 65000)
            return (false, $"混合代理端口 {settings.MixedPort} 超出允许范围 (1025–65000)。", 0, 0, 0);
        if (settings.ControllerPort is < 1025 or > 65000)
            return (false, $"控制接口端口 {settings.ControllerPort} 超出允许范围 (1025–65000)。", 0, 0, 0);
        if (settings.ProbePort is < 1025 or > 65000)
            return (false, $"探针起始端口 {settings.ProbePort} 超出允许范围 (1025–65000)。", 0, 0, 0);

        if (forceReallocate)
        {
            // 用户显式改端口：若请求端口已被外部程序占用，必须明确报错而不是偷偷换号
            if (settings.MixedPort == settings.ControllerPort ||
                settings.MixedPort == settings.ProbePort ||
                settings.ControllerPort == settings.ProbePort)
            {
                return (false, "混合代理端口、控制接口端口与探针起始端口不能相同。", 0, 0, 0);
            }
            if (!IsPortReusableOrFree(settings.MixedPort, _activeMixedPort))
                return (false, $"混合代理端口 {settings.MixedPort} 已被本机其他程序占用，请更换端口。", 0, 0, 0);
            if (!IsPortReusableOrFree(settings.ControllerPort, _activeControllerPort))
                return (false, $"控制接口端口 {settings.ControllerPort} 已被本机其他程序占用，请更换端口。", 0, 0, 0);
            if (!IsPortReusableOrFree(settings.ProbePort, _activeProbePort))
                return (false, $"探针端口 {settings.ProbePort} 已被本机其他程序占用，请更换端口。", 0, 0, 0);

            return (true, "", settings.MixedPort, settings.ControllerPort, settings.ProbePort);
        }

        int mixed = FindAvailablePort(settings.MixedPort);
        int ctrl = FindAvailablePort(settings.ControllerPort, mixed);
        int probe = FindAvailablePort(settings.ProbePort, mixed, ctrl);
        return (true, "", mixed, ctrl, probe);
    }

    /// <summary>保留旧签名，默认支持向新设置分配端口。</summary>
    public (int MixedPort, int ControllerPort, int ProbePort) AllocatePorts(AppSettings settings)
    {
        bool requestedChanged = IsRunning &&
            (settings.MixedPort != _activeMixedPort ||
             settings.ControllerPort != _activeControllerPort ||
             settings.ProbePort != _activeProbePort);

        var res = AllocatePortsStrict(settings, forceReallocate: requestedChanged);
        if (res.Ok) return (res.MixedPort, res.ControllerPort, res.ProbePort);
        return (_activeMixedPort, _activeControllerPort, _activeProbePort);
    }

    public async Task<OperationResult> ValidateConfigAsync(string yamlContent, CancellationToken ct = default)
    {
        var bin = ResolveMihomoBinaryPath();
        if (string.IsNullOrEmpty(bin))
            return OperationResult.Fail("未找到内置 Mihomo 内核文件 (runtime/mihomo.exe)。");

        EnsureGeoDataCopied();
        var testPath = Path.Combine(_store.KernelWorkDir, $"validate_{Guid.NewGuid():N}.yaml");
        try
        {
            await File.WriteAllTextAsync(testPath, yamlContent, new UTF8Encoding(false), ct).ConfigureAwait(false);
            var psi = new ProcessStartInfo
            {
                FileName = bin,
                Arguments = $"-t -d \"{_store.KernelWorkDir}\" -f \"{testPath}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            using var p = Process.Start(psi);
            if (p == null) return OperationResult.Fail("无法启动 mihomo 预检进程。");

            var stdoutTask = p.StandardOutput.ReadToEndAsync(ct);
            var stderrTask = p.StandardError.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct).ConfigureAwait(false);
            var combined = (await stdoutTask.ConfigureAwait(false) + "\n" + await stderrTask.ConfigureAwait(false)).Trim();

            if (p.ExitCode == 0)
                return OperationResult.Success("配置通过 Mihomo 内核预检", detail: SecretRedactor.RedactText(combined));

            return OperationResult.Fail("配置未通过 Mihomo 内核校验", SecretRedactor.RedactText(ExtractReadableKernelError(combined)));
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("执行内核校验异常", SecretRedactor.RedactText(ex.Message));
        }
        finally
        {
            TryDeleteFile(testPath);
        }
    }

    public async Task<OperationResult> StartAsync(
        string yamlContent,
        int mixedPort,
        int controllerPort,
        int probePort,
        MihomoClient client,
        CancellationToken ct = default)
    {
        var bin = ResolveMihomoBinaryPath();
        if (string.IsNullOrEmpty(bin))
            return OperationResult.Fail("缺少随包内置 Mihomo 内核 (runtime/mihomo.exe)，无法启动代理引擎。");

        EnsureGeoDataCopied();

        var valid = await ValidateConfigAsync(yamlContent, ct).ConfigureAwait(false);
        if (!valid.Ok) return valid;

        Stop();

        await File.WriteAllTextAsync(RuntimeConfigPath, yamlContent, new UTF8Encoding(false), ct).ConfigureAwait(false);

        var psi = new ProcessStartInfo
        {
            FileName = bin,
            Arguments = $"-d \"{_store.KernelWorkDir}\" -f \"{RuntimeConfigPath}\"",
            WorkingDirectory = _store.KernelWorkDir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        Process proc;
        try
        {
            proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            if (!proc.Start()) throw new InvalidOperationException("Process.Start 返回 false");
        }
        catch (Exception ex)
        {
            TryDeleteFile(RuntimeConfigPath);
            return OperationResult.Fail("启动 Mihomo 内核进程失败", ex.Message);
        }

        if (!AssignProcessToJob(proc))
            AppendLog("warning", "host", "未能将内核进程绑定到 Win32 JobObject，异常退出时将依赖租约自愈机制清理。");

        var stderrTail = new Queue<string>();
        proc.OutputDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data)) AppendLog("info", "mihomo", e.Data);
        };
        proc.ErrorDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                var redacted = SecretRedactor.RedactText(e.Data);
                lock (stderrTail)
                {
                    stderrTail.Enqueue(redacted);
                    while (stderrTail.Count > MaxStderrTail) stderrTail.Dequeue();
                }
                AppendLog("error", "mihomo", redacted);
            }
        };

        proc.Exited += (_, _) =>
        {
            bool wasIntentional;
            int code = -1;
            try { code = proc.ExitCode; } catch { }
            lock (_gate)
            {
                wasIntentional = _intentionalStop;
                if (ReferenceEquals(_process, proc))
                {
                    _process = null;
                    _activeMixedPort = 0;
                    _activeControllerPort = 0;
                    _activeProbePort = 0;
                }
            }
            if (!wasIntentional)
            {
                string tail;
                lock (stderrTail) tail = ExtractReadableKernelError(string.Join("\n", stderrTail));
                TryDeleteFile(RuntimeConfigPath);
                AppendLog("error", "host", $"内置 Mihomo 内核意外退出 (退出码 {code})：{tail}");
                UnexpectedExited?.Invoke(code, tail);
            }
        };

        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();

        lock (_gate)
        {
            _intentionalStop = false;
            _process = proc;
            _activeMixedPort = mixedPort;
            _activeControllerPort = controllerPort;
            _activeProbePort = probePort;
        }

        client.Configure(controllerPort, _secret);

        var deadline = DateTime.UtcNow.AddSeconds(8);
        while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
        {
            if (proc.HasExited)
            {
                string errText;
                lock (stderrTail) errText = string.Join("\n", stderrTail);
                Stop();
                return OperationResult.Fail($"Mihomo 内核启动后异常退出 (退出码 {proc.ExitCode})", ExtractReadableKernelError(errText));
            }

            var (ok, version) = await client.GetVersionAsync(ct).ConfigureAwait(false);
            if (ok)
            {
                _coreVersion = version;
                _lastAppliedYaml = yamlContent;
                AppendLog("info", "host", $"内置 Mihomo ({version}) 启动成功，代理端口 127.0.0.1:{mixedPort}，控制端口 127.0.0.1:{controllerPort}");
                return OperationResult.Success($"代理内核已启动 ({version})");
            }
            await Task.Delay(150, ct).ConfigureAwait(false);
        }

        Stop();
        return OperationResult.Fail("等待 Mihomo 控制接口就绪超时", "请检查是否被杀毒软件拦截或端口冲突。");
    }

    /// <summary>在服务托管模式下同步记录已成功生效的内存 YAML 快照。</summary>
    public void RecordAppliedYaml(string yamlContent)
    {
        _lastAppliedYaml = yamlContent ?? "";
    }

    /// <summary>向运行中的 Mihomo 执行预检 + 热重载；优先通过 payload 内存直传绕过 SAFE_PATHS，失败时绝不破坏磁盘旧配置。</summary>
    public async Task<OperationResult> HotReloadAsync(
        string yamlContent,
        MihomoClient client,
        CancellationToken ct = default,
        bool allowExternalServiceKernel = false)
    {
        if (!IsRunning && !allowExternalServiceKernel)
            return OperationResult.Fail("内核未运行，无法热重载");

        var valid = await ValidateConfigAsync(yamlContent, ct).ConfigureAwait(false);
        if (!valid.Ok) return valid;

        string prevYaml = _lastAppliedYaml;
        var res = await client.ReloadConfigPayloadAsync(yamlContent, ct).ConfigureAwait(false);

        if (res.Ok)
        {
            _lastAppliedYaml = yamlContent;
            if (File.Exists(RuntimeConfigPath))
            {
                try { await File.WriteAllTextAsync(RuntimeConfigPath, yamlContent, new UTF8Encoding(false), CancellationToken.None).ConfigureAwait(false); }
                catch { }
            }
            return res;
        }

        // 仅在自托管模式且极端旧内核不支持 payload 时回退为磁盘文件重载
        if (!allowExternalServiceKernel)
        {
            await File.WriteAllTextAsync(RuntimeConfigPath, yamlContent, new UTF8Encoding(false), ct).ConfigureAwait(false);
            var fileRes = await client.ReloadConfigFileAsync(RuntimeConfigPath, ct).ConfigureAwait(false);
            if (fileRes.Ok)
            {
                _lastAppliedYaml = yamlContent;
            }
            else if (!string.IsNullOrEmpty(prevYaml))
            {
                try { await File.WriteAllTextAsync(RuntimeConfigPath, prevYaml, new UTF8Encoding(false), CancellationToken.None).ConfigureAwait(false); }
                catch { }
            }
            return fileRes;
        }

        return res;
    }

    public void Stop()
    {
        Process? toStop;
        lock (_gate)
        {
            _intentionalStop = true;
            toStop = _process;
            _process = null;
            _activeMixedPort = 0;
            _activeControllerPort = 0;
            _activeProbePort = 0;
        }

        if (toStop != null)
        {
            try
            {
                if (!toStop.HasExited)
                {
                    toStop.Kill(entireProcessTree: true);
                    toStop.WaitForExit(2000);
                }
            }
            catch { }
            finally
            {
                toStop.Dispose();
            }
            AppendLog("info", "host", "内置 Mihomo 内核已停止");
        }

        // 停止内核后立即清除磁盘运行配置，减少明文副本暴露（根治 P1-07）
        CleanupStaleRuntimeConfigFiles();
    }

    private void CleanupStaleRuntimeConfigFiles()
    {
        TryDeleteFile(RuntimeConfigPath);
        TryDeleteFile(RuntimeConfigPath + ".bak");
        try
        {
            foreach (var f in Directory.GetFiles(_store.KernelWorkDir, "validate_*.yaml"))
                TryDeleteFile(f);
        }
        catch { }
    }

    private void EnsureGeoDataCopied()
    {
        string[] geoFiles = { "Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb" };
        foreach (var file in geoFiles)
        {
            var src = Path.Combine(_runtimeDir, file);
            var dst = Path.Combine(_store.KernelWorkDir, file);
            if (File.Exists(src) && (!File.Exists(dst) || new FileInfo(dst).Length != new FileInfo(src).Length))
            {
                try { File.Copy(src, dst, overwrite: true); } catch { }
            }
        }
    }

    private static string ResolveDefaultRuntimeDir()
    {
        var baseDir = AppContext.BaseDirectory;
        var direct = Path.Combine(baseDir, "runtime");
        if (File.Exists(Path.Combine(direct, "mihomo.exe"))) return direct;

        var cur = new DirectoryInfo(baseDir);
        for (int i = 0; i < 6 && cur != null; i++)
        {
            var p = Path.Combine(cur.FullName, "runtime");
            if (File.Exists(Path.Combine(p, "mihomo.exe"))) return p;
            cur = cur.Parent;
        }
        return direct;
    }

    private static bool IsPortReusableOrFree(int requested, int currentlyOwnedBySelf)
    {
        if (currentlyOwnedBySelf > 0 && requested == currentlyOwnedBySelf) return true;
        return IsTcpPortAvailable(requested);
    }

    private static int FindAvailablePort(int preferred, params int[] excluded)
    {
        var ex = new HashSet<int>(excluded);
        for (int p = preferred; p < Math.Min(preferred + 64, 65000); p++)
        {
            if (ex.Contains(p)) continue;
            if (IsTcpPortAvailable(p)) return p;
        }
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static bool IsTcpPortAvailable(int port)
    {
        try
        {
            var l = new TcpListener(IPAddress.Loopback, port);
            l.Start();
            l.Stop();
            return true;
        }
        catch { return false; }
    }

    private static string ExtractReadableKernelError(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "内核未返回详细错误信息。";
        var lines = raw.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(l => l.Trim())
            .Where(l => l.Length > 0)
            .ToList();
        var errLines = lines.Where(l =>
            l.Contains("level=error", StringComparison.OrdinalIgnoreCase) ||
            l.Contains("level=fatal", StringComparison.OrdinalIgnoreCase) ||
            l.Contains("failed", StringComparison.OrdinalIgnoreCase) ||
            l.Contains("error", StringComparison.OrdinalIgnoreCase)).TakeLast(4).ToList();
        return errLines.Count > 0 ? string.Join("\n", errLines) : string.Join("\n", lines.TakeLast(4));
    }

    private static void TryDeleteFile(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    private static string GenerateSecret() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();

    #region Win32 JobObject
    private void EnsureJobObject()
    {
        try
        {
            _jobHandle = CreateJobObject(IntPtr.Zero, null);
            if (_jobHandle == IntPtr.Zero) return;
            var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            int length = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            IntPtr ptr = Marshal.AllocHGlobal(length);
            try
            {
                Marshal.StructureToPtr(info, ptr, false);
                if (!SetInformationJobObject(_jobHandle, 9, ptr, (uint)length))
                {
                    CloseHandle(_jobHandle);
                    _jobHandle = IntPtr.Zero;
                }
            }
            finally { Marshal.FreeHGlobal(ptr); }
        }
        catch { }
    }

    private bool AssignProcessToJob(Process proc)
    {
        if (_jobHandle == IntPtr.Zero) return false;
        try { return AssignProcessToJobObject(_jobHandle, proc.Handle); }
        catch { return false; }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll")]
    private static extern bool SetInformationJobObject(IntPtr hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public long Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
        public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }
    #endregion

    public void Dispose()
    {
        Stop();
        if (_jobHandle != IntPtr.Zero)
        {
            CloseHandle(_jobHandle);
            _jobHandle = IntPtr.Zero;
        }
    }
}
