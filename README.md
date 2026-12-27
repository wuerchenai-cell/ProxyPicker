# ProxyPicker

> **独立内置 Mihomo 内核的 Windows 桌面应用级分流客户端** —— 只需选择软件，自由组合多份订阅、地区、节点与固定出口，开箱即用，无需外部代理客户端。

便携压缩包 **`ProxyPicker-8.2.1-win-x64.zip`**（约 **131 MB**，内置 `.NET 8` 自包含运行时 + `Mihomo v1.19.33` 内核 + 地理数据库 + 蓝灰双主题现代界面），解压双击即可使用。支持「系统代理（免服务）」与「增强接管（独立受控后台服务 + TUN）」双模式无缝切换。

[**下载最新版 (v8.2.1)**](https://github.com/wuerchenai-cell/ProxyPicker/releases/latest) ·
[下载便携包 ProxyPicker-8.2.1-win-x64.zip](https://github.com/wuerchenai-cell/ProxyPicker/releases/latest/download/ProxyPicker-8.2.1-win-x64.zip) ·
[校验清单 SHA256SUMS.txt](https://github.com/wuerchenai-cell/ProxyPicker/releases/latest/download/SHA256SUMS.txt) ·
[完整更新日志](CHANGELOG.md) ·
[使用、升级与卸载说明](docs/使用说明.md)

---

> ### v8.2.1（2026-12-27）核心更新
> 1. **彻底修复服务模式热重载 HTTP 400 `SAFE_PATHS`**：`MihomoClient` 与 `ManagedMihomoService` 升级为通过 `PUT /configs?force=true` 内存直传 YAML `payload`，绕过 Mihomo home directory 限制、免破坏磁盘旧配置，100% 兼容既有已安装的后台服务（无需重装或弹 UAC），并在服务启动时同步注入 `SAFE_PATHS` 环境变量双重保障。
> 2. **零硬编码拦截 `ShellExecute` 独立第三方桌面软件误报**：新增通用归属守卫 `IsIndependentThirdPartyDesktopApp`，结合 PE 数字签名发布者/公司名归一化比对与本机已注册独立桌面应用只读索引缓存，避免从已代理软件内打开文档拉起的第三方软件（如办公软件、浏览器等）被误划归父软件规则或写入待确认弹窗，并启动自动清理历史误报残留。
> 3. **跨地区轮询均衡抽样与真实连接观测优化**：新增 `SelectRegionDiverseCandidates`，按地区分桶轮询抽样节点，解决前排单一地区节点占满测速名额导致错过其他地区低延迟健康节点的问题；实时状态统计同步计入独占安装目录与独占 `PP_ROUTE_*` 策略组命中的动态子进程连接，并支持 10 分钟内短连接近期观测记忆；修改软件订阅或国家/地区时自动精准刷新该软件自身的旧错区/直连连接。

| 浅色主题（软件分流主页） | 深色主题（软件分流主页） |
|---|---|
| ![ProxyPicker v8 浅色主题](docs/img/main_v8_light.png) | ![ProxyPicker v8 深色主题](docs/img/main_v8_dark.png) |

---

## 核心特性（v8.x 架构）

- **独立内置内核，零外部客户端依赖**：自带 `Mihomo` 内核与 GeoIP/GeoSite 数据库，不再要求预先安装或启动 Clash Verge Rev / FlClash 等外部代理客户端。
- **真正自由的多订阅并行**：可同时导入多份订阅链接、本地 YAML、分享链接与独立静态 SOCKS5/HTTP 固定出口；每款软件均可自由选择订阅、直连、国家/地区、锁定节点或自动换线策略，同一订阅亦可同时服务多款软件且彼此隔离。
- **一次选软件，自动托管多进程与深层组件**：统一聚合 Windows 已注册 MSIX/AppX 应用包、开始菜单快捷方式、卸载注册表与实时运行实例，自动获取原生图标、识别深层伴随组件与专属目录正则；支持 2.5s 实时父子进程树动态仲裁（Tauri/WebView2/Node/CLI 等），共享运行时宿主自动附加国内直连保护（`GEOSITE,cn` / `GEOIP,cn`）。
- **双模式网络接管与便携目录解耦**：支持「系统代理（无需管理员权限）」与「增强接管（独立受控服务 + TUN，覆盖桌面软件与终端）」；授权服务镜像部署至 `%ProgramData%\ProxyPicker\Service\`，退出主程序后便携目录零句柄占用，可直接移动或删除。
- **真实自动换线与固定出口保护**：内置 `LiveAutoSwitchMonitor` 后台常驻监测，支持故障切换、持续变慢切换、跨地区均衡抽样、一键撤销换线与长连接隔离；固定出口不可用或实测出口变化时严格暂停受保护新连接，绝不静默降级直连。
- **四段式分流模式**：支持「按软件 / 规则分流 / 全局代理 / 全局直连」，内置「防全局覆盖」保护、单软件 5 维一键诊断、命名工作区、跨机加密迁移与只读脱敏审计报告。

---

## 快速开始

1. 前往 [**Releases**](https://github.com/wuerchenai-cell/ProxyPicker/releases/latest) 下载 `ProxyPicker-8.2.1-win-x64.zip` 与 `SHA256SUMS.txt` 并核对哈希。
2. 解压至任意可写目录，双击运行 `ProxyPicker.exe`。
3. 在「订阅」页添加订阅链接、本地 YAML 或静态 SOCKS5/HTTP 出口。
4. 在「软件分流」页选择需要分流的软件（支持直接选未启动软件、搜索别名、窗口拾取或手选 `.exe`），按需配置订阅/地区/切换方式，点击左上角大按钮「连接」。
5. 详细操作、独立服务安装/卸载及故障恢复说明，请参阅 [docs/使用说明.md](docs/使用说明.md)。

---

## 仓库目录说明

- `src_v8/`：**当前最新 8.x 主线源码**（`.NET 8` Core + WPF/WebView2 Host + 独立 Windows Service + React/Vite 前端 + 自动化测试套件）。
- `src_v4/`：历史 `v4.0.x` 四层架构源码（依赖外部 Clash/mihomo 客户端，完整保留供查阅与追溯）。
- `src_v3/`：历史 `v3.x` 源码。
- `src/`：早期 `v1.x–v2.x` 源码。

---

## 从源码构建与运行测试

环境要求：Windows 10/11、`.NET 8 SDK`、`Node.js 20+`（构建前端）。

```powershell
# 1. 将官方 mihomo.exe 及 Country.mmdb / geoip.dat / geosite.dat / ASN.mmdb 放入 src_v8\runtime\
# 详见 src_v8\runtime\README.md

# 2. 运行全量 Release 自动化测试（33 项，含真 Mihomo 内核回归）
cd src_v8
dotnet test -c Release

# 3. 一键构建前端、发布自包含 Host 与单文件 Service、打包便携 ZIP 并生成 SHA256SUMS.txt
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build_release.ps1 -Version 8.2.1
```

---

## 安全与隐私边界

- **零遥测、本地优先**：配置、活动记录与诊断报告默认仅保存在本机 `%LocalAppData%\ProxyPickerNext\`；静态代理密码使用 Windows DPAPI 当前用户隔离加密；导出的诊断 JSON 自动脱敏隐藏凭据与订阅地址。
- **服务权限最小化**：授权服务仅允许启动受控安装目录内经 SHA-256 校验的 `runtime\mihomo.exe`，严格单用户会话所有权隔离。
- **仓库不包含二进制内核与私人数据**：`mihomo.exe`、地理数据库、前端依赖与构建产物均不进入 Git 源码树，请通过 Releases 附件获取预编译发行包。
