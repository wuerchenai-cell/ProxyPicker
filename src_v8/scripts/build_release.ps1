<#
.SYNOPSIS
    ProxyPicker 8.2.1 一键可复现构建与发布脚本
    - 自动构建 React+Vite 8.x 蓝灰前端 -> Host wwwroot
    - 自包含发布 ProxyPicker.Host (win-x64)
    - 单文件自包含发布 ProxyPicker.Service.exe (win-x64，拷贝至 %ProgramData%\ProxyPicker\Service\ 零外部依赖独立运行！)
    - 复制生命周期脚本与使用说明，打包便携 ZIP 并生成全量 SHA256SUMS.txt
#>
[CmdletBinding()]
param(
    [string]$OutRoot = '',
    [string]$Version = '8.2.1'
)

$ErrorActionPreference = 'Stop'
$srcRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutRoot)) {
    $OutRoot = Join-Path $srcRoot 'dist'
}
$uiDir = Join-Path $srcRoot 'ui'
$hostProj = Join-Path $srcRoot 'src\ProxyPicker.Host\ProxyPicker.Host.csproj'
$svcProj = Join-Path $srcRoot 'src\ProxyPicker.Service\ProxyPicker.Service.csproj'
$wwwDir = Join-Path $srcRoot 'src\ProxyPicker.Host\wwwroot'

$pkgName = "ProxyPicker-$Version-win-x64"
$pkgDir = Join-Path $OutRoot $pkgName
$zipPath = Join-Path $OutRoot "$pkgName.zip"
$svcStage = Join-Path $env:TEMP ("pp8_svc_single_" + [Guid]::NewGuid().ToString('N').Substring(0,8))

Write-Host "[1/6] 清理并构建前端 (ui -> Host/wwwroot)..."
if (Test-Path $wwwDir) { Remove-Item -Recurse -Force $wwwDir }
Push-Location $uiDir
try {
    cmd /c "npm run build"
    if ($LASTEXITCODE -ne 0) { throw "前端构建失败" }
} finally { Pop-Location }

Write-Host "[2/6] 清理输出目录并发布自包含 ProxyPicker.Host (win-x64)..."
New-Item -ItemType Directory -Force -Path $OutRoot | Out-Null
if (Test-Path $pkgDir) { Remove-Item -Recurse -Force $pkgDir }
dotnet publish $hostProj -c Release -r win-x64 --self-contained true -p:DebugType=None -p:DebugSymbols=false -o $pkgDir
if ($LASTEXITCODE -ne 0) { throw "Host 发布失败" }

Write-Host "[3/6] 单文件自包含发布 ProxyPicker.Service.exe (独立系统目录零依赖运行)..."
New-Item -ItemType Directory -Force -Path $svcStage | Out-Null
try {
    dotnet publish $svcProj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:DebugSymbols=false -o $svcStage
    if ($LASTEXITCODE -ne 0) { throw "Service 单文件发布失败" }
    Copy-Item -Force (Join-Path $svcStage 'ProxyPicker.Service.exe') (Join-Path $pkgDir 'ProxyPicker.Service.exe')
} finally {
    if (Test-Path $svcStage) { Remove-Item -Recurse -Force $svcStage -ErrorAction SilentlyContinue }
}

Write-Host "[4/6] 复制受控服务安装/卸载脚本与用户说明..."
Copy-Item -Force (Join-Path $PSScriptRoot 'Install-ProxyPickerService.ps1') (Join-Path $pkgDir 'Install-ProxyPickerService.ps1')
Copy-Item -Force (Join-Path $PSScriptRoot 'Uninstall-ProxyPickerService.ps1') (Join-Path $pkgDir 'Uninstall-ProxyPickerService.ps1')
Copy-Item -Force (Join-Path $PSScriptRoot '使用与卸载说明.txt') (Join-Path $pkgDir '使用与卸载说明.txt')

# 移除不需要的 .pdb / 测试残留
Get-ChildItem -Path $pkgDir -Filter '*.pdb' -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "[5/6] 打包便携 ZIP：$zipPath ..."
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path $pkgDir -DestinationPath $zipPath -CompressionLevel Optimal

Write-Host "[6/6] 生成关键产物与发布包 SHA256SUMS.txt ..."
$sumLines = New-Object System.Collections.Generic.List[string]
$keyFiles = @(
    $zipPath,
    (Join-Path $pkgDir 'ProxyPicker.exe'),
    (Join-Path $pkgDir 'ProxyPicker.Core.dll'),
    (Join-Path $pkgDir 'ProxyPicker.Service.exe'),
    (Join-Path $pkgDir 'runtime\mihomo.exe'),
    (Join-Path $pkgDir 'runtime\Country.mmdb'),
    (Join-Path $pkgDir 'Install-ProxyPickerService.ps1'),
    (Join-Path $pkgDir 'Uninstall-ProxyPickerService.ps1')
)
foreach ($kf in $keyFiles) {
    if (Test-Path $kf) {
        $h = (Get-FileHash -Algorithm SHA256 $kf).Hash.ToLowerInvariant()
        $rel = $kf.Replace("$OutRoot\", '')
        $sumLines.Add("$h  $rel")
    }
}
$sumPath = Join-Path $OutRoot 'SHA256SUMS.txt'
$sumLines | Set-Content -Encoding UTF8 -Path $sumPath

Write-Host ""
Write-Host "[构建成功] 候选目录：$pkgDir"
Write-Host "[构建成功] 便携压缩包：$zipPath"
Get-Content $sumPath
