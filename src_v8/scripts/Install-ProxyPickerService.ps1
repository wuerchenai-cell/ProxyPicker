<#
.SYNOPSIS
    ProxyPicker 8.0 独立受控系统目录授权服务安装脚本（支持离线/便携包一键部署，绝不锁定便携文件夹）
#>
[CmdletBinding()]
param(
    [string]$SourceDir = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'

# 核验管理员权限（若未提权则触发 UAC 仅执行本脚本）
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "需要管理员权限以部署受控网络服务至独立系统目录，正在请求 UAC 授权..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-SourceDir', "`"$SourceDir`""
    )
    exit 0
}

$serviceName = 'ProxyPickerNetworkService'
$managedRoot = Join-Path $env:ProgramData 'ProxyPicker\Service'
$managedRuntime = Join-Path $managedRoot 'runtime'

$srcSvc = Join-Path $SourceDir 'ProxyPicker.Service.exe'
$srcCore = Join-Path $SourceDir 'runtime\mihomo.exe'
if (-not (Test-Path $srcSvc)) { throw "未找到服务程序：$srcSvc" }
if (-not (Test-Path $srcCore)) { throw "未找到内置 Mihomo 内核：$srcCore" }

# 若已存在旧服务（含旧版指向便携目录的服务），先安全停止再迁移
$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 600
    }
    sc.exe delete $serviceName | Out-Null
    Start-Sleep -Milliseconds 500
}

New-Item -ItemType Directory -Force -Path $managedRoot | Out-Null
New-Item -ItemType Directory -Force -Path $managedRuntime | Out-Null

Copy-Item -Force $srcSvc (Join-Path $managedRoot 'ProxyPicker.Service.exe')
Copy-Item -Force $srcCore (Join-Path $managedRuntime 'mihomo.exe')

$srcGeo = Join-Path $SourceDir 'runtime\Country.mmdb'
if (Test-Path $srcGeo) {
    Copy-Item -Force $srcGeo (Join-Path $managedRuntime 'Country.mmdb')
}

$managedExe = Join-Path $managedRoot 'ProxyPicker.Service.exe'
$binArg = "`"$managedExe`""
$createOut = sc.exe create $serviceName binPath= $binArg start= auto DisplayName= "ProxyPicker Network Service"
if ($LASTEXITCODE -ne 0) { throw "注册服务失败：$createOut" }
sc.exe description $serviceName "ProxyPicker 8.0 受控后台网络服务（托管独立系统目录内置 Mihomo，用于增强接管/TUN，不占用便携程序目录）" | Out-Null

Start-Service -Name $serviceName
Write-Host ""
Write-Host "[完成] ProxyPicker 8.0 受控服务已部署并启动。"
Write-Host "  服务名称：$serviceName"
Write-Host "  托管目录：$managedRoot"
Write-Host "  说明：当前便携程序文件夹零服务句柄占用，退出 ProxyPicker 后可随时重命名、移动或删除。"
