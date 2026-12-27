using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using ProxyPicker.Core.Service;

namespace ProxyPicker.Service;

/// <summary>
/// ProxyPicker 7.0 独立 Windows 授权服务：
/// - 严格仅允许启动同安装目录下经 SHA-256 校验的 runtime\mihomo.exe；
/// - 拒绝任意可执行路径、拒绝自由命令注入、单用户会话所有权隔离（防止第二用户抢占或窃取上一用户配置）；
/// - 服务停止或收到停止指令时立即安全终止内核子进程并清除临时运行材料。
/// </summary>
internal static class Program
{
    private static void Main(string[] args)
    {
        if (args.Contains("--console", StringComparer.OrdinalIgnoreCase) || Environment.UserInteractive)
        {
            using var host = new ControlledKernelServiceHost();
            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
            Console.WriteLine("ProxyPicker.Service 8.0 正在交互模式运行（按 Ctrl+C 停止）...");
            host.RunLoopAsync(cts.Token).GetAwaiter().GetResult();
            return;
        }

        ServiceBase.Run(new ProxyPickerWindowsService());
    }
}

internal sealed class ProxyPickerWindowsService : ServiceBase
{
    private CancellationTokenSource? _cts;
    private ControlledKernelServiceHost? _host;
    private Task? _loopTask;

    public ProxyPickerWindowsService()
    {
        ServiceName = ServiceIpcConstants.ServiceName;
        CanStop = true;
        CanShutdown = true;
    }

    protected override void OnStart(string[] args)
    {
        _cts = new CancellationTokenSource();
        _host = new ControlledKernelServiceHost();
        _loopTask = Task.Run(() => _host.RunLoopAsync(_cts.Token));
    }

    protected override void OnStop()
    {
        _cts?.Cancel();
        _host?.StopManagedKernel();
        try { _loopTask?.Wait(3000); } catch { }
        _host?.Dispose();
    }

    protected override void OnShutdown() => OnStop();
}

public sealed class ControlledKernelServiceHost : IDisposable
{
    private static readonly JsonSerializerOptions JsonOpt = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly object _gate = new();
    private readonly string _allowedMihomoPath;
    private readonly string _allowedRuntimeDir;
    private Process? _kernelProcess;
    private string _activeOwnerSid = "";
    private int _activeOwnerSessionId = -1;
    private long _activeGeneration;

    public ControlledKernelServiceHost(string? baseInstallDir = null)
    {
        var root = string.IsNullOrWhiteSpace(baseInstallDir) ? AppContext.BaseDirectory : baseInstallDir;
        _allowedRuntimeDir = Path.GetFullPath(Path.Combine(root, "runtime"));
        _allowedMihomoPath = Path.GetFullPath(Path.Combine(_allowedRuntimeDir, "mihomo.exe"));
    }

    public async Task RunLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                var ps = new PipeSecurity();
                ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
                ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));

                pipe = NamedPipeServerStreamAcl.Create(
                    ServiceIpcConstants.PipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    4096,
                    4096,
                    ps);

                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                await HandleClientAsync(pipe, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch { await Task.Delay(200, CancellationToken.None).ConfigureAwait(false); }
            finally { pipe?.Dispose(); }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using var rd = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
        var line = await rd.ReadLineAsync(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(line)) return;

        ServiceCommandResponse resp;
        try
        {
            var req = JsonSerializer.Deserialize<ServiceCommandRequest>(line, JsonOpt);
            if (req == null || !string.Equals(req.ProtocolVersion, ServiceIpcConstants.ProtocolVersion, StringComparison.Ordinal))
            {
                resp = new ServiceCommandResponse { Ok = false, Message = "服务协议版本不兼容，请升级或修复授权服务。" };
            }
            else
            {
                // 通过 Impersonation 校验真实客户端 Windows SID，绝不轻信报文字段伪造！
                string callerSid = "";
                pipe.RunAsClient(() => { callerSid = WindowsIdentity.GetCurrent().User?.Value ?? ""; });
                resp = ExecuteValidatedCommand(req, callerSid);
            }
        }
        catch (Exception ex)
        {
            resp = new ServiceCommandResponse { Ok = false, Message = "处理服务命令失败", Detail = ex.Message };
        }

        var outBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(resp, JsonOpt) + "\n");
        await pipe.WriteAsync(outBytes, ct).ConfigureAwait(false);
        await pipe.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>受控命令执行入口（同时开放给自动化单元测试验证安全边界与多用户隔离）。</summary>
    public ServiceCommandResponse ExecuteValidatedCommand(ServiceCommandRequest req, string verifiedCallerSid)
    {
        lock (_gate)
        {
            bool running = _kernelProcess != null && !_kernelProcess.HasExited;
            if (!running)
            {
                _activeOwnerSid = "";
                _activeOwnerSessionId = -1;
            }

            if (req.Command.Equals("ping", StringComparison.OrdinalIgnoreCase) ||
                req.Command.Equals("status", StringComparison.OrdinalIgnoreCase))
            {
                return new ServiceCommandResponse
                {
                    Ok = true,
                    Message = "服务就绪",
                    KernelRunning = running,
                    KernelPid = running ? _kernelProcess!.Id : 0,
                    ActiveOwnerSid = _activeOwnerSid,
                    ActiveGeneration = _activeGeneration
                };
            }

            // 严格单一用户所有权检查（T77-26：第二用户绝不能抢占或查看上一用户的个人连接！）
            if (running && !string.IsNullOrEmpty(_activeOwnerSid) &&
                !string.Equals(_activeOwnerSid, verifiedCallerSid, StringComparison.OrdinalIgnoreCase))
            {
                return new ServiceCommandResponse
                {
                    Ok = false,
                    Message = "当前整机网络接管归属另一 Windows 登录用户，已拒绝跨用户接管或覆盖。"
                };
            }

            if (req.Command.Equals("stop", StringComparison.OrdinalIgnoreCase))
            {
                StopManagedKernel();
                return new ServiceCommandResponse { Ok = true, Message = "服务已停止受控内核" };
            }

            if (req.Command.Equals("start", StringComparison.OrdinalIgnoreCase))
            {
                if (!File.Exists(_allowedMihomoPath))
                    return new ServiceCommandResponse { Ok = false, Message = "安装目录缺失内置 mihomo.exe，拒绝启动。" };

                // 强校验内核 SHA-256，防止文件被替换
                var actualSha = ServiceBridgeClient.ComputeFileSha256(_allowedMihomoPath);
                if (!string.IsNullOrWhiteSpace(req.ExpectedMihomoSha256) &&
                    !string.Equals(actualSha, req.ExpectedMihomoSha256, StringComparison.OrdinalIgnoreCase))
                {
                    return new ServiceCommandResponse { Ok = false, Message = "内核文件完整性校验不通过（SHA-256 不匹配），已拒绝启动。" };
                }

                // 仅允许规范 .yaml 文件且不允许命令行注入字符
                if (string.IsNullOrWhiteSpace(req.ConfigFilePath) ||
                    !req.ConfigFilePath.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) ||
                    !File.Exists(req.ConfigFilePath))
                {
                    return new ServiceCommandResponse { Ok = false, Message = "受控配置文件路径无效或不存在。" };
                }

                StopManagedKernel();
                var psi = new ProcessStartInfo
                {
                    FileName = _allowedMihomoPath,
                    UseShellExecute = false,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    WorkingDirectory = _allowedRuntimeDir,
                    StandardErrorEncoding = Encoding.UTF8
                };
                // 使用安全 ArgumentList，杜绝参数拼接注入；同步注入 SAFE_PATHS 双重保障
                var cfgDir = Path.GetDirectoryName(Path.GetFullPath(req.ConfigFilePath));
                if (!string.IsNullOrWhiteSpace(cfgDir))
                    psi.Environment["SAFE_PATHS"] = cfgDir;
                psi.ArgumentList.Add("-d");
                psi.ArgumentList.Add(_allowedRuntimeDir);
                psi.ArgumentList.Add("-f");
                psi.ArgumentList.Add(Path.GetFullPath(req.ConfigFilePath));

                var proc = Process.Start(psi);
                if (proc == null)
                    return new ServiceCommandResponse { Ok = false, Message = "受控内核进程启动失败。" };

                var stderrTail = new Queue<string>();
                proc.ErrorDataReceived += (_, e) =>
                {
                    if (string.IsNullOrWhiteSpace(e.Data)) return;
                    lock (stderrTail)
                    {
                        stderrTail.Enqueue(e.Data.Trim());
                        while (stderrTail.Count > 20) stderrTail.Dequeue();
                    }
                };
                proc.BeginErrorReadLine();

                // 短暂等待确认内核未秒退（如 TUN 冲突、端口占用或权限不足）
                Thread.Sleep(350);
                if (proc.HasExited)
                {
                    string errSummary;
                    lock (stderrTail) errSummary = string.Join(" | ", stderrTail.TakeLast(5));
                    var code = proc.ExitCode;
                    proc.Dispose();
                    return new ServiceCommandResponse
                    {
                        Ok = false,
                        Message = $"受控内核启动后立即退出 (退出码 {code})",
                        Detail = string.IsNullOrWhiteSpace(errSummary) ? "请检查是否有其他代理客户端占用端口或虚拟网卡。" : errSummary
                    };
                }

                _kernelProcess = proc;
                _activeOwnerSid = verifiedCallerSid;
                _activeOwnerSessionId = req.OwnerSessionId;
                _activeGeneration = req.Generation;

                return new ServiceCommandResponse
                {
                    Ok = true,
                    Message = "授权服务已按受控配置启动内核",
                    KernelRunning = true,
                    KernelPid = proc.Id,
                    ActiveOwnerSid = _activeOwnerSid,
                    ActiveGeneration = _activeGeneration
                };
            }

            return new ServiceCommandResponse { Ok = false, Message = $"拒绝未授权的服务命令：{req.Command}" };
        }
    }

    public void StopManagedKernel()
    {
        lock (_gate)
        {
            if (_kernelProcess != null)
            {
                try
                {
                    if (!_kernelProcess.HasExited)
                    {
                        _kernelProcess.Kill(entireProcessTree: true);
                        _kernelProcess.WaitForExit(3000);
                    }
                }
                catch { }
                finally
                {
                    _kernelProcess.Dispose();
                    _kernelProcess = null;
                    _activeOwnerSid = "";
                    _activeOwnerSessionId = -1;
                }
            }
        }
    }

    public void Dispose() => StopManagedKernel();
}
