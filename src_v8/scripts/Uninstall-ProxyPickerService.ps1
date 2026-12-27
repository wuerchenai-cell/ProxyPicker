<#
.SYNOPSIS
    ProxyPicker 8.0 受控网络服务一键停止、卸载与残留清理脚本
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "需要管理员权限以停止并彻底卸载受控网络服务，正在请求 UAC 授权..."
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`""
    )
    exit 0
}

$serviceName = 'ProxyPickerNetworkService'
$managedRoot = Join-Path $env:ProgramData 'ProxyPicker\Service'

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($existing) {
    Write-Host "正在停止服务 $serviceName ..."
    if ($existing.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 800
    }
    Write-Host "正在删除 Windows 服务注册项 $serviceName ..."
    sc.exe delete $serviceName | Out-Null
    Start-Sleep -Milliseconds 600
} else {
    Write-Host "未检测到已注册的 $serviceName 服务。"
}

if (Test-Path $managedRoot) {
    Write-Host "正在清理独立服务托管目录：$managedRoot ..."
    Remove-Item -Recurse -Force $managedRoot -ErrorAction SilentlyContinue
}

# 同时清理旧版可能残留的 ProxyPicker 高权限计划任务（只清理确属 ProxyPicker 的任务名）
$legacyTasks = @('ProxyPickerTunElevation', 'ProxyPickerNextElevation')
foreach ($tn in $legacyTasks) {
    $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
    if ($t) {
        Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "已清理旧版计划任务：$tn"
    }
}

Write-Host ""
Write-Host "[完成] 服务与受控托管目录已清理干净。您现在可以随时删除 ProxyPicker 程序文件夹。"
