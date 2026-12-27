using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using ProxyPicker.Core.Models;

namespace ProxyPicker.Core.Service;

/// <summary>
/// ProxyPicker 8.0 受控独立目录 Windows 授权服务 IPC 协议与生命周期管理客户端：
/// - 彻底解决 7.0 服务指向便携解压目录导致文件夹无法删除的问题：
///   服务永远安装部署在独立受控目录 %ProgramData%\ProxyPicker\Service\，绝不注册便携运行目录！
/// - 完整区分便携运行态与安装服务态；无论服务处于运行中、已停止还是旧版路径失效，均提供一键停止、卸载与文件清理能力；
/// - 服务端绝不接受任意可执行路径或自由命令，强校验受控目录 runtime\mihomo.exe SHA-256 与调用者 Windows SID 所有权。
/// </summary>
public static class ServiceIpcConstants
{
    public const string ServiceName = "ProxyPickerNetworkService";
    public const string ServiceDisplayName = "ProxyPicker 8.0 网络分流授权服务";
    public const string PipeName = "ProxyPicker_Service_v8";
    public const string ProtocolVersion = "8.0";

    /// <summary>受控独立系统服务部署根目录（绝不占用用户的桌面/便携解压目录！）。</summary>
    public static string ManagedServiceRootDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ProxyPicker", "Service");

    public static string ManagedServiceExePath =>
        Path.Combine(ManagedServiceRootDir, "ProxyPicker.Service.exe");
}

public sealed class ServiceCommandRequest
{
    public string ProtocolVersion { get; set; } = ServiceIpcConstants.ProtocolVersion;
    public string Command { get; set; } = "";        // ping | start | reload | stop | status
    public string OperationId { get; set; } = "";
    public long Generation { get; set; }
    public string OwnerUserSid { get; set; } = "";
    public int OwnerSessionId { get; set; }
    public string ConfigFilePath { get; set; } = "";
    public string ExpectedMihomoSha256 { get; set; } = "";
    public int ControllerPort { get; set; }
    public string ControllerSecret { get; set; } = "";
}

public sealed class ServiceCommandResponse
{
    public bool Ok { get; set; }
    public string Message { get; set; } = "";
    public string Detail { get; set; } = "";
    public string ServiceVersion { get; set; } = ServiceIpcConstants.ProtocolVersion;
    public bool KernelRunning { get; set; }
    public int KernelPid { get; set; }
    public string ActiveOwnerSid { get; set; } = "";
    public long ActiveGeneration { get; set; }
}

/// <summary>桌面宿主用于检测、通信、向独立受控目录部署及彻底卸载 Windows 授权服务的客户端。</summary>
public sealed class ServiceBridgeClient
{
    private static readonly JsonSerializerOptions JsonOpt = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly bool _dryRunNoHostMutation;

    public ServiceBridgeClient(bool dryRunNoHostMutation = false)
    {
        _dryRunNoHostMutation = dryRunNoHostMutation;
    }

    public (bool Installed, bool Running) QueryWindowsServiceState()
    {
        if (_dryRunNoHostMutation) return (false, false);
        try
        {
            using var sc = new ServiceController(ServiceIpcConstants.ServiceName);
            var st = sc.Status;
            return (true, st == ServiceControllerStatus.Running);
        }
        catch
        {
            return (false, false);
        }
    }

    /// <summary>查询完整服务状态（包含已停止态、当前注册 binPath、是否属于旧便携路径占用及是否可卸载）。</summary>
    public ServiceRuntimeDetail QueryServiceRuntimeDetail()
    {
        var currentDir = Path.GetFullPath(AppContext.BaseDirectory).TrimEnd('\\');
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        bool isPortable = string.IsNullOrEmpty(programFiles) ||
                          !currentDir.StartsWith(programFiles, StringComparison.OrdinalIgnoreCase);

        var detail = new ServiceRuntimeDetail
        {
            ExpectedManagedDir = ServiceIpcConstants.ManagedServiceRootDir,
            IsRunningPortable = isPortable
        };

        if (_dryRunNoHostMutation)
        {
            detail.ServiceStatusText = "隔离验证模式（未接触系统服务）";
            return detail;
        }

        string regImagePath = ReadServiceImagePathFromRegistry();
        detail.RegisteredBinaryPath = regImagePath;

        try
        {
            using var sc = new ServiceController(ServiceIpcConstants.ServiceName);
            var st = sc.Status;
            detail.Installed = true;
            detail.Running = st == ServiceControllerStatus.Running;
            detail.CanUninstall = true;
            detail.ServiceStatusText = st switch
            {
                ServiceControllerStatus.Running => "已安装并运行中（正常连接免 UAC）",
                ServiceControllerStatus.Stopped => "已安装但已停止（可启动、修复或直接卸载）",
                ServiceControllerStatus.StartPending => "正在启动",
                ServiceControllerStatus.StopPending => "正在停止",
                _ => $"已安装 ({st})"
            };

            if (!string.IsNullOrWhiteSpace(regImagePath))
            {
                var cleanReg = regImagePath.Trim().Trim('"');
                var expectedExe = ServiceIpcConstants.ManagedServiceExePath;
                detail.IsLegacyPortablePath = !cleanReg.StartsWith(ServiceIpcConstants.ManagedServiceRootDir, StringComparison.OrdinalIgnoreCase);
                if (detail.IsLegacyPortablePath)
                    detail.ServiceStatusText += " · 检测到旧版路径指向程序目录，建议重新部署至独立系统目录或卸载";
                else if (!File.Exists(expectedExe))
                    detail.ServiceStatusText += " · 受控目录文件缺失，建议修复或卸载";
                else
                {
                    // 对比受控目录内的服务程序与内置 Mihomo SHA-256，防止升级客户端后服务端仍停留在旧版本导致诊断/热重载不一致
                    var localSvc = Path.Combine(AppContext.BaseDirectory, "ProxyPicker.Service.exe");
                    var localCore = Path.Combine(AppContext.BaseDirectory, "runtime", "mihomo.exe");
                    var managedCore = Path.Combine(ServiceIpcConstants.ManagedServiceRootDir, "runtime", "mihomo.exe");
                    if (File.Exists(localSvc))
                    {
                        detail.ServiceBinaryOutdated = !string.Equals(
                            ComputeFileSha256(localSvc), ComputeFileSha256(expectedExe), StringComparison.OrdinalIgnoreCase);
                    }
                    if (File.Exists(localCore) && File.Exists(managedCore))
                    {
                        detail.MihomoHashMismatch = !string.Equals(
                            ComputeFileSha256(localCore), ComputeFileSha256(managedCore), StringComparison.OrdinalIgnoreCase);
                    }
                    if (detail.ServiceBinaryOutdated || detail.MihomoHashMismatch)
                    {
                        var reasons = new List<string>();
                        if (detail.ServiceBinaryOutdated) reasons.Add("受控服务主程序版本落后");
                        if (detail.MihomoHashMismatch) reasons.Add("受控内核与当前客户端版本不一致");
                        detail.OutdatedSummary = string.Join("，", reasons) + "，建议点击「同步更新受控服务」。";
                    }
                }
            }
        }
        catch
        {
            // 若注册表仍有残余键但 SCM 未响应，同样允许触发清理
            detail.Installed = !string.IsNullOrEmpty(regImagePath);
            detail.CanUninstall = detail.Installed || Directory.Exists(ServiceIpcConstants.ManagedServiceRootDir);
            detail.ServiceStatusText = detail.CanUninstall ? "存在残留服务文件（可一键清理）" : "未安装（便携目录零占用）";
        }

        return detail;
    }

    public async Task<ServiceCommandResponse> SendCommandAsync(ServiceCommandRequest req, int timeoutMs = 4000, CancellationToken ct = default)
    {
        if (_dryRunNoHostMutation)
            return new ServiceCommandResponse { Ok = false, Message = "当前处于隔离无变更模式，未连接系统服务。" };

        req.OwnerUserSid = WindowsIdentity.GetCurrent().User?.Value ?? "";
        req.OwnerSessionId = Process.GetCurrentProcess().SessionId;

        try
        {
            using var pipe = new NamedPipeClientStream(".", ServiceIpcConstants.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);
            await pipe.ConnectAsync(timeoutCts.Token).ConfigureAwait(false);

            var payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(req, JsonOpt) + "\n");
            await pipe.WriteAsync(payload, timeoutCts.Token).ConfigureAwait(false);
            await pipe.FlushAsync(timeoutCts.Token).ConfigureAwait(false);

            using var rd = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
            var line = await rd.ReadLineAsync(timeoutCts.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line))
                return new ServiceCommandResponse { Ok = false, Message = "授权服务返回空响应。" };

            return JsonSerializer.Deserialize<ServiceCommandResponse>(line, JsonOpt)
                   ?? new ServiceCommandResponse { Ok = false, Message = "无法解析授权服务响应。" };
        }
        catch (System.TimeoutException)
        {
            return new ServiceCommandResponse { Ok = false, Message = "连接授权服务超时（服务可能未启动或未安装）。" };
        }
        catch (Exception ex)
        {
            return new ServiceCommandResponse { Ok = false, Message = "授权服务暂不可用", Detail = ex.Message };
        }
    }

    public static string ComputeFileSha256(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return "";
        using var fs = File.OpenRead(filePath);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    /// <summary>
    /// 将服务与内置内核部署复制到受控独立系统目录 (%ProgramData%\ProxyPicker\Service\) 再注册服务：
    /// 彻底解除对用户便携解压目录的文件锁定，便携目录退出后随时可改名、移动和整目录删除！
    /// </summary>
    public OperationResult InstallServiceWithUserConsent(string sourceAppDir)
    {
        if (_dryRunNoHostMutation)
            return OperationResult.Fail("当前处于隔离测试模式，已阻止修改系统 Windows 服务。");

        var srcDir = File.Exists(sourceAppDir) ? (Path.GetDirectoryName(sourceAppDir) ?? "") : sourceAppDir;
        var srcSvcExe = Path.Combine(srcDir, "ProxyPicker.Service.exe");
        var srcMihomo = Path.Combine(srcDir, "runtime", "mihomo.exe");
        if (!File.Exists(srcSvcExe) || !File.Exists(srcMihomo))
            return OperationResult.Fail("未找到随包附带的 ProxyPicker.Service.exe 或 runtime\\mihomo.exe。", srcDir);

        try
        {
            var targetDir = ServiceIpcConstants.ManagedServiceRootDir;
            var targetExe = ServiceIpcConstants.ManagedServiceExePath;

            // 通过一次性提权 PowerShell 脚本：先停删旧服务 → 镜像部署必要运行时到受控目录 → 注册新服务指向受控目录 → 启动
            // 原便携目录只作为只读拷贝源，拷贝结束即彻底释放，绝不被服务进程占用！
            string scriptPath = Path.Combine(Path.GetTempPath(), $"pp8_install_svc_{Guid.NewGuid():N}.ps1");
            string ps = $$"""
                $ErrorActionPreference = 'Stop'
                $svcName = '{{ServiceIpcConstants.ServiceName}}'
                $srcDir  = '{{srcDir.Replace("'", "''")}}'
                $dstDir  = '{{targetDir.Replace("'", "''")}}'
                $dstExe  = '{{targetExe.Replace("'", "''")}}'

                sc.exe stop $svcName 2>$null | Out-Null
                Start-Sleep -Milliseconds 600
                sc.exe delete $svcName 2>$null | Out-Null
                Start-Sleep -Milliseconds 500

                New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
                # 仅复制服务运行所需的托管文件与 runtime 内核，不带走前端静态资源或用户数据
                robocopy $srcDir $dstDir /E /XD wwwroot Assets /NFL /NDL /NJH /NJS /NC /NS | Out-Null
                if ($LASTEXITCODE -gt 7) { throw "部署受控服务目录失败: $LASTEXITCODE" }

                sc.exe create $svcName binPath= "`"$dstExe`"" start= auto DisplayName= "{{ServiceIpcConstants.ServiceDisplayName}}" | Out-Null
                sc.exe description $svcName "ProxyPicker 8.0 独立受控网络分流与虚拟网卡托管服务（不占用便携目录）" | Out-Null
                sc.exe start $svcName | Out-Null
                """;
            File.WriteAllText(scriptPath, ps, Encoding.UTF8);

            try
            {
                var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -ExecutionPolicy Bypass -File \"{scriptPath}\"")
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using var p = Process.Start(psi);
                if (p == null) return OperationResult.Fail("未启动服务部署程序。");
                p.WaitForExit(30000);
                var detail = QueryServiceRuntimeDetail();
                return detail.Installed && detail.Running && !detail.IsLegacyPortablePath
                    ? OperationResult.Success($"授权服务已部署至独立受控目录 ({targetDir}) 并运行，当前便携目录零占用。")
                    : OperationResult.Fail("授权服务未能正常启动，请检查系统权限策略。", $"ExitCode={p.ExitCode}");
            }
            finally
            {
                try { File.Delete(scriptPath); } catch { }
            }
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return OperationResult.Fail("您已取消管理员授权，未对系统网络或服务做出任何修改。");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("安装授权服务失败", ex.Message);
        }
    }

    /// <summary>无论服务处于运行中、已停止还是路径损坏，均彻底停止、删除服务并清理独立受控目录残留。</summary>
    public OperationResult UninstallServiceWithUserConsent()
    {
        if (_dryRunNoHostMutation)
            return OperationResult.Fail("当前处于隔离测试模式，已阻止修改系统 Windows 服务。");
        try
        {
            var targetDir = ServiceIpcConstants.ManagedServiceRootDir;
            string scriptPath = Path.Combine(Path.GetTempPath(), $"pp8_uninstall_svc_{Guid.NewGuid():N}.ps1");
            string ps = $$"""
                $ErrorActionPreference = 'Continue'
                $svcName = '{{ServiceIpcConstants.ServiceName}}'
                $dstDir  = '{{targetDir.Replace("'", "''")}}'
                sc.exe stop $svcName 2>$null | Out-Null
                Start-Sleep -Milliseconds 900
                sc.exe delete $svcName 2>$null | Out-Null
                Start-Sleep -Milliseconds 600
                if (Test-Path $dstDir) { Remove-Item -Recurse -Force $dstDir -ErrorAction SilentlyContinue }
                """;
            File.WriteAllText(scriptPath, ps, Encoding.UTF8);

            try
            {
                var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -ExecutionPolicy Bypass -File \"{scriptPath}\"")
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using var p = Process.Start(psi);
                p?.WaitForExit(20000);
                var detail = QueryServiceRuntimeDetail();
                return !detail.Installed
                    ? OperationResult.Success("已彻底停止并卸载 ProxyPicker 授权服务，并清理独立服务目录。")
                    : OperationResult.Fail("服务卸载尚未完成，可能需等待系统释放句柄或重启。");
            }
            finally
            {
                try { File.Delete(scriptPath); } catch { }
            }
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return OperationResult.Fail("您已取消卸载授权。");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("卸载服务失败", ex.Message);
        }
    }

    private static string ReadServiceImagePathFromRegistry()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{ServiceIpcConstants.ServiceName}");
            return key?.GetValue("ImagePath")?.ToString() ?? "";
        }
        catch { return ""; }
    }
}
