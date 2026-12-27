# 更新记录

## v8.2.1（2026-12-27）— 服务模式 payload 热重载、第三方独立软件防误报与跨地区抽样优化

### 一、彻底修复服务模式热重载 HTTP 400 `SAFE_PATHS`
- `MihomoClient.ReloadConfigPayloadAsync` 改为通过 `PUT /configs?force=true` 直接下发内存 YAML `payload`，绕过 Mihomo home directory 限制、免破坏磁盘旧配置，100% 兼容既有已安装后台服务（无需重装或弹 UAC）。
- `ManagedMihomoService.HotReloadAsync` 优先走内存 `payload` 直传，`V7Coordinator.ConnectAsync` 在服务就绪时同步记录 `_lastAppliedYaml`；`ProxyPicker.Service` 启动内核时同步注入 `SAFE_PATHS` 环境变量作为双重保障。

### 二、零硬编码拦截 `ShellExecute` 独立第三方桌面软件误报
- 在 `SoftwareIdentityService` 新增通用守卫 `IsIndependentThirdPartyDesktopApp`：结合 PE 数字签名发布者/公司名归一化比对与本机已注册独立桌面应用只读索引缓存（MSIX 包、开始菜单 `.lnk`、卸载注册表），防止从已代理软件内打开文档拉起的第三方软件被误划归父软件规则或弹窗误报，同时保留同厂商组件、共享运行时宿主与未注册私有 sidecar/CLI。
- 新增 `CleanupInvalidPendingMembers`，在启动与连接前自动清理历史误报残留。

### 三、跨地区轮询抽样、动态连接观测与改区刷新
- 在 `LiveAutoSwitchMonitor` 新增 `SelectRegionDiverseCandidates`，按地区分桶轮询抽样候选节点（启动择优 14 / 故障自愈 12 / 周期探测 10 / 一键最快 18），解决前排单一地区节点占满名额的问题。
- `EnrichBindingsWithLiveState` 同步计入独占安装目录与独占 `PP_ROUTE_*` 策略组命中的动态子进程连接，并新增 10 分钟内短连接近期观测记忆（无观测记录仍如实显示待新连接）。
- `UpdateAppFreePolicyAsync` 在软件更换订阅或国家/地区后，仅精准刷新该软件自身的旧错区/直连连接，不影响其他软件长连接。

### 四、验证记录
- 前端 `npx tsc --noEmit` 零错误通过；全量 `dotnet test -c Release` **33 / 33** 全部通过（含新增 `T82_11` 异目录真实 `mihomo.exe` `payload` 热重载、独立第三方拦截、5 地区轮询抽样与动态子进程观测回归）。

## v8.0.0 – v8.2.0（2026-12）— 独立内置 Mihomo 架构与自由多订阅软件分流

- **独立内核与双接管模式**：完整内置 `Mihomo v1.19.33` 与 GeoIP/GeoSite 数据库，零外部代理客户端依赖；提供「系统代理（免服务）」与「增强接管（独立受控服务 + TUN）」双模式，授权服务镜像部署至 `%ProgramData%\ProxyPicker\Service\`，便携目录退出即释放。
- **自由多订阅与四段式模式**：任意软件自由分配任意订阅/直连、独立国家地区、锁定节点/固定出口与自动换线策略；取消固定用途分类限制，支持「按软件 / 规则分流 / 全局代理 / 全局直连」。
- **一次选软件通用多进程覆盖**：统一聚合 MSIX 包、开始菜单与卸载注册表（原生图标、别名回定位、升级换目录续航）；内置 2.5s 实时父子进程树动态仲裁器（穿透 `cmd`/`powershell` 包装层，共享运行时自动附加 `GEOSITE,cn` / `GEOIP,cn` 直连保护）与独占安装目录 `PROCESS-PATH-REGEX`。
- **真实自动换线与防返工保障**：上线常驻 `LiveAutoSwitchMonitor` 后台监测器（故障切换、持续变慢切换、启动极速验活、一键撤销与长连接隔离）、公告假节点过滤、外部死代理冲突检测与一键清理、单软件 5 维一键诊断、行内快切地区与跨机加密迁移。
## v4.0.0（2026-12-05 · Build T60-rc1-20261205）— 四层架构重构、四维真实状态观测与正式发布整改

本版从 src_v4 四层单向依赖架构（Core / Platform / Engine / App + 独立 Tests 工程）重构交付，保持真正单文件绿色便携 ProxyPicker.exe（1,373,112 字节，内置 .NET Framework 4.8 零外部运行库依赖），并完成 T59 核心重构与 T60 产品体验及发布整改：

### 一、四维状态分离与反假成功核验
- **四维状态独立判定**：彻底拆分「用户选择」「规则执行」「实际连接走向」「公网出口已核实」，新增 ConnectionAgeRelation（BeforePolicyChange / AfterPolicyChange / Unknown）与 AppObservationVerdict。
- **真实建连时序核对**：解析代理内核 /connections 原生 start（RFC3339）字段，并在规则应用前快照同实例既有连接 ID；仅观察到建立时间未知的直连或旧连接时，绝不再误报“新连接已生效”。首页列表、连接与诊断页、托盘与脱敏故障报告消费单一事实源。

### 二、统一操作语义与失联诚实恢复
- **白名单 vs 兼容模式清空口径彻底对齐**：白名单模式清空后「未设置的应用默认直连（DIRECT）」；兼容模式清空后「未设置的应用将跟随订阅」。弹窗、Toast、状态栏与故障报告 100% 一致。
- **失联暂停与恢复核验**：控制接口不可达时保存暂停意图并进入 RestorePending，诚实提示恢复未确认，提供一键「重新检查恢复结果」；客户端重启恢复连接后自动或手动核实交还。
- **多代理客户端发现与切换**：自动发现本机多个兼容代理客户端（Clash Verge Rev / Mihomo Party / Clash Nyanpasu / FlClash）并支持显式切换。

### 三、重做首页层级与解除场景绑定
- **按普通用户使用顺序重排首页**：状态条（是否启用、模式、一键暂停/恢复）→ 告警与下一步引导横幅 → 搜索/筛选/添加 → 宽敞软件列表（含搜索无结果与无规则引导）；网速折线图、业务测试明细与带建立时序列的连接表迁移至「连接与诊断」页。
- **通用业务测试预设与默认手动控线**：删除按 chrome.exe 等浏览器进程名硬编码映射 AI 服务的逻辑，新增「通用办公（默认）」「开发协作」「AI 服务预设」「自定义目标（1–6 条 https:// URL）」；新用户默认手动控制线路（关闭自动换线），全面清理无法证明的宣传用语。

### 四、隔离与跨版本升级回退加固
- **OS 原生进程归属与零重推风暴**：基于 Windows 会话、Token SID、AppxManifest.xml MSIX 包清单、.lnk 解析与可见窗口识别软件安装根；修正发现路径写盘后内存同步消除高频重推风暴；固定出口不可用时自动 REJECT 阻断受保护应用新连接，修改 A 路线不断开 B 长连接。
- **统一 BuildId 与自动升级留档**：--version、--diag、设置页「关于与版本回退」与故障报告统一输出 T60-rc1-20261205；首次写入旧配置前自动创建 upgrade_backups/<时间戳>_from_<来源版本>/ 及 manifest.json（含 SHA-256），实测支持从 3.4.6 与早期 4.0.0 升级并真实启动旧版无损回退。

### 五、同包验证记录
- Clean Release -p:TreatWarningsAsErrors=true 0 警告 0 错误；58/58 单元与契约测试、16/16 独立复审、3/3 隔离走查、14/14 真 WPF 交互检验、18 张 100%/150% 浅深色视觉复核、3/3 隔离真 erge-mihomo.exe + 3 独立本机接收端端到端实测（A02/A04 10 次切线 B 零掉线/A05 5/5 阻断零泄漏）及 3/3 真实旧版二进制跨版本回退全部通过。

---
## v3.0.0（2026-11-26）— 企业级五层架构全系统重构与原生 WPF 双主题工作台

本版为架构级重大版本升级：彻底告别单一 6,800 行 WinForms 窗体与静态类环状耦合，采用严格五层单向依赖多工程方案重构（`Domain` / `Platform.Windows` / `Infrastructure` / `Application` / `App` + 独立 `Tests` 工程），同时通过 MSBuild 内部程序集资源嵌入保持**真正单文件绿色便携 `ProxyPicker.exe`**（1,246,232 字节），100% 自动兼容并无损迁移 v2.x 全部磁盘配置与 DPAPI 加密固定 IP 保险箱。

### 一、底层企业级架构升级
- **全系统唯一内核事务协调器（`KernelCoordinator`）**：所有写内核操作收口到严格串行优先级队列（`P0` 退出还原 > `P1` 用户操作 > `P2` 联动同步 > `P3` 看守补回 > `P4` 后台优选），配合 `ConfigRevision` 乐观锁 CAS 彻底根除并发覆盖与竞态乱序。
- **单一不可变状态仓库（`AppStateStore`）+ 休眠唤醒防风暴守卫（`PowerResumeGuard`）**：统一单向数据流驱动 WPF MVVM；系统休眠唤醒或检测到墙钟跳变 `>=60s` 自动进入 12 秒静默宽限窗，消除唤醒瞬间假超时告警与误触发退出。
- **独立自动化测试工程（`ProxyPicker.Tests`）**：测试代码与生产二进制物理分离，零外部 NuGet 依赖，覆盖内核协调 CAS、休眠防风暴、多固定 IP 规则编译、UDP/QUIC 防穿透、实时三路流量、四向联动退出顺序、Mihomo 安全闸门、节点风控评分与实机 mihomo 规则对账等 19 项核心自动化用例（100% PASS）。

### 二、企业级原生 WPF 双主题工作台（6 大一级工作区 + 迷你浮窗）
- **Fluent Design System 深/浅/跟随系统双主题热切换**：全套语义 Design Tokens 与深浅自适应自定义控件（含深色 ComboBox、通栏细线 DataGrid、滑动 ToggleSwitch、水印输入框与自绘矢量三色实时走势曲线 `SparklineChart`），100%–150% DPI 全矢量锐利显示零重叠裁切。
- **六大一级工作区**：① 应用分流（双独立通道延迟卡 + 三色实时吞吐曲线 + `[直连 | 主代理 | 固定IP]` 三态直切胶囊）；② 节点与多固定 IP 通道池；③ 实时连接白盒监视器；④ 链路与 DNS 体检；⑤ 四向对称联动与命名场景预设；⑥ 系统设置与全链路脱敏审计时间线。

### 三、核心增量与闭环修复
- **真正四向对称软件联动**：修复旧版默认未开守望及缺少方向 4 问题——勾选跟随主软件默认立即开启后台守望保存即生效；主动退出 ProxyPicker 时强制**先 P0 还原内核，再按「业务软件 → 代理客户端」优雅关闭联动软件**。
- **多固定 IP 通道池**：默认通道完全兼容 v2.x `PP-STATIC-OUT`/`PP-STATIC-HOP`，支持新增多条独立住宅/静态 IP 通道，保留每 10 分钟零干扰旁路 3 次复核稳态优选与 UDP/QUIC 防穿透保护。
- **实时连接监视器 + DNS 防泄漏只读体检 + 命名场景预设 + 跨机认证加密迁移**：新增实时连接明细与一键断错路、只读 TUN/DNS 体检建议、命名预设一键切换，以及 `PBKDF2-SHA256 (100k) + AES-256-CBC + HMAC-SHA256` 加密配置包导入导出。

---
版本号规则：主版本.次版本.修订号。功能或规则生成逻辑变了升次版本，只修 bug 升修订号。
程序里的「检查更新」读的是 GitHub Releases API 的 `tag_name`，不是本文件里的条目；
本文件只是给人看的变更记录。

## v2.6.1（2026-11-26）

针对第三方独立全仓深度审查（T51）检出的 **12 项实锤缺陷（1 P0 + 5 P1 + 4 P2 + 2 P3）** 全部完成根治收口，离线自检扩至 **362 项（0 失败）**：

- **[P0-01] 固定 IP 跳板优选防旧快照覆盖（`Core/StaticProxy.cs`、`UI/MainForm.cs`）**：新增 `TryMergeAutoHopConfig` / `TryMergeAndSaveAutoHopResult`，旁路测速完成后重读最新持久化配置再合并回写；测速期间用户若停用固定 IP、修改主机/端口/凭据/UDP 或切走跳板模式，一律安全丢弃旧测速结果，绝不覆盖最新设置（新增 `SP46`）。
- **[P1-01] 联动按序拉起强门禁防抢跑直连（`Core/AppCompanion.cs`、`UI/MainForm.cs`）**：新增 `ShouldLaunchBusinessAppsAfterSync`；等待内核就绪后若启动期 `_busy` 正在运行则耐心排队等待而非跳过 `WatchAsync()`，并实地经 `Guard.Audit` + `Guard.Judge` 核验规则已一致后才放行浏览器等业务软件，超时则安全暂缓并提示（新增 `AC9`）。
- **[P1-02] 静默守望读设置失败不自杀退出（`Core/Settings.cs`、`Core/AppCompanion.cs`）**：新增 `TryReloadCompanionFromDisk`，精确区分「文件明确关闭」与「`File.Replace` 窗口/瞬时 IO 冲突/解析失败」，读失败时保留上一份有效配置且不推进时间戳，下轮自动重试（新增 `AC10`）。
- **[P1-03] 同生共死进程探测全面精准化（`Core/Scanner.cs`、`Core/AppCompanion.cs`、`UI/MainForm.cs`）**：新增三态探测 `ProcessProbeState` 与完整路径精确比对（`QueryFullProcessImageNameW`，同名不同路径不算活）、Chrome/Edge 等多进程浏览器可见顶层窗口判定（防后台 helper 驻留漏退）、代理客户端防抖提至 6 轮≈15 秒（抵御热更新重启），以及枚举/权限 `Unknown` 保持计数不误退（新增 `AC11`）。
- **[P1-04] 守望器拉起失败自动退避重试（`Core/AppCompanion.cs`）**：将 `CompanionWatchStateMachine` 拆分为 `ShouldLaunch` / `CommitLaunchSucceeded` / `RecordLaunchFailed`，仅在 `Process.Start` 成功后占锁；失败时脱敏记日志并进入 20 秒退避重试，同时保留手动退出后的同周期严格抑制（新增 `AC12`）。
- **[P1-05] 主实例已在线时 `--follow` 快捷方式自动跨进程交接（`Program.cs`、`Core/AppCompanion.cs`、`UI/TrayContext.cs`、`UI/MainForm.cs`）**：第二实例不再静默丢弃同生共死目标，通过 `CompanionHandoff` 事件+原子文件交接给主实例立即接入守护；若已在跟随其他软件则气泡明确告知不静默覆盖（新增 `AC13`）。
- **[P2-01] 注册表自启路径精确第 0 参数相等并清搬家孤儿（`Core/AppCompanion.cs`、`UI/TrayContext.cs`）**：以 `ExtractCommandExePath` + `CommandPointsToExe` 替代 `StartsWith`（杜绝 `.bak` 前缀假阳性）；取消开机守望时自动清理曾搬家的旧 `--watch-companion` 注册表值（新增 `AC14`）。
- **[P2-02] 旁路探针私有目录化与过期残留自动覆写清扫（`Core/ProbeSidecar.cs`、`UI/MainForm.cs`）**：临时探针目录迁至当前用户私有目录 `LocalAppData\ProxyPicker\probe_tmp\`，`Dispose` 延长等待与 6 轮零字节覆写删除，启动与每次探测前自动清扫超过 10 分钟的异常残留 `pp_probe_*`（新增 `PS6`）。
- **[P2-03] 节点页批量测速防异常卡死标志位（`UI/MainForm.cs`）**：将 `_batchDelayRunning = true`、UI 状态更新与 `Paths.ClashYaml` 读取全部收入 `try/catch/finally`，任意位置异常均可完整复位按钮。
- **[P2-04] 干净还原前先剥离残留 `# PP-STATIC-BEGIN..END` 块（`Core/Profile.cs`）**：抽出 `BuildCleanRollbackFromText`，调用 `Discovery.BuildPayload` 前先 `StaticProxy.StripStaticMarkedBlocks`，彻底消除源配置含静态标记时还原残留 `PP-STATIC-OUT` 凭据节点的可能（新增 `SP47`）。
- **[P3-01] 短于 4 字符固定 IP 口令按字段/URL 上下文精准脱敏（`Core/Redactor.cs`、`Core/StaticProxy.cs`）**：新增 `RegisterStaticCredentials`，对 1–3 字符口令按 `password=`/`密码:`/`socks5://u:p@` 上下文精准打码且不破坏正文词句（新增 `SP48`）。
- **[P3-02] `Unknown` 监听者防盲发 Bearer（`Core/Mihomo.cs`）**：系统 TCP 表不可用返回 `Unknown` 时，必须先通过无密钥首探确认符合 mihomo JSON 特征（`LooksLikeMihomoVersion` 或无 Basic 质询的 `{"message":"Unauthorized"}`），否则拒绝发送 `Authorization: Bearer`。

## v2.6.0（2026-11-25）

### 双向软件联动同步启停（跟随指定软件同生共死 + 打开一键拉起配套软件）
- **跟随指定软件同生共死（`Core/AppCompanion.cs`、`UI/CompanionDialog.cs`、`Program.cs`、`UI/TrayContext.cs`）**：
  - 支持任选电脑上已安装/运行中或手动浏览的 `.exe` 程序（自动识别并置顶 `Clash Verge`、`FlClash` 等代理客户端）。
  - **开机静默守望（`--watch-companion`）**：仅写当前用户 `HKCU\...\Run`（零管理员权限、无窗口、无托盘图标），平时直接点击原软件图标即可在 2.5 秒内自动后台启动 ProxyPicker 并快速套用白名单与固定 IP 规则。
  - **一键生成桌面原生图标联动快捷方式（`--follow "<目标exe>"`）**：通过 Windows 原生 COM `IShellLinkW` 生成保留原软件图标的 `<软件名> (联动分流).lnk`，零后台常驻、双击即双启。
  - **同生共死 + 防流氓防误判**：通过 `FollowExitTracker` 防抖状态机连续 2 轮确认目标软件关闭后，自动静默还原内核配置并退出；若用户本轮手动退出 ProxyPicker，通过命名事件通知守望器 `CompanionWatchStateMachine` 抑制本周期重复拉起，直到目标软件重启再恢复联动。
- **打开 ProxyPicker 时自动同步开启勾选软件（`UI/MainForm.cs`、`Core/Settings.cs`）**：
  - 首页标题栏新增「`联动`」按钮（激活时亮绿点，466px–2400px 零碰撞），托盘菜单同步新增「软件联动同步启停…」与「立即拉起配套软件」。
  - 启动顺序自动将代理客户端置顶优先拉起并快检等待内核与规则就绪，再拉起浏览器等业务软件以防抢跑直连；已在运行的软件跳过不重复多开；严禁将 ProxyPicker 自身或系统核心进程设为联动目标。
- **离线自检扩至 351 项（0 失败）**：新增 `AppCompanion.SelfTest()` 共 8 项（`AC1–AC8`），完整覆盖安全拦截、代理优先排序、同生共死防抖、守望防反复拉起、`Settings` 持久化往返、COM `.lnk` 实生成与回读、标题栏全断点几何边界与启动参数白名单。

## v2.5.1（2026-11-25）

### 首页独立固定 IP 实时延迟胶囊 + 每 10 分钟稳态定期刷新优选跳板
- **首页直接展示固定 IP 实时端到端延迟（`UI/MainForm.cs`、`UI/NodesPage.cs`、`Program.cs`）**：
  - 启用独立固定 IP 后，首页摘要卡左侧与蓝色主中转节点胶囊上下对称新增绿色「`● 固定IP 优选:<跳板> · <ms>`」胶囊（466px 极窄侧栏至 2400px 宽屏全断点零截断，`FitPillLabel` 永保毫秒尾缀；`>=450ms` 或劣化标琥珀、超时标红、刷新中标蓝）。
  - 启动、保存规则、主节点测速后及每 45 秒后台独立自动探测 `PP-STATIC-OUT` 真实端到端延迟并即时重绘首页与节点页，不再依赖主节点测速成功或必须先绑定软件。
  - 胶囊左键点击立即实测当前固定 IP 延迟；右键弹出快捷菜单（「立即测固定 IP 实时延迟」「立即刷新优选前置跳板」「打开独立固定 IP 设置…」）；`2. 节点策略` 固定 IP 横条同步支持点击测速；CLI `--delay` 同步附加 `staticEnabled` / `staticHopMode` / `staticHop` / `staticOk` / `staticDelayMs` 输出。
- **定期稳速刷新 + 3 次稳态复核防抖优选（`Core/StaticProxy.cs`、`UI/MainForm.cs`）**：
  - 智能优选模式（`HopAuto`）下，后台定时看守每隔 **10 分钟**自动在零干扰旁路静默复测候选跳板池（收进托盘照常巡检），避免长时间运行后跳板节点拥堵掉速。
  - `BenchmarkBestHopsThroughSidecar` 升级为两阶段实测：16 路并发全量初筛后，对 Top 5 与当前活跃跳板在旁路执行 **2 轮连续复测（共 3 次采样）**，按综合稳态分 `ComputeStabilityScore = avgMs + jitterMs / 2` 且 3 次全通优先进行排序，淘汰偶快但高抖动/掉线的假稳节点。
  - 新增延迟劣化提前自愈（`IsStaticDelayDegraded`：连续 2 轮 `>=420ms` 且较基线涨 `>=65%`，或 `>=750ms` 时满足 3 分钟冷却即提前刷新；超时满足 2 分钟急救冷却即切备用跳板）；平稳期保持 15%/60ms 防抖不来回横跳，对外固定 IP 地址全程保持绝对不变。
- **离线自检扩至 343 项（0 失败）**：新增 `SP43`（首页固定 IP 延迟胶囊全态格式化、窄屏保尾缀与三行摘要卡 466–880px 全断点零碰撞）、`SP44`（10 分钟定时巡检/2 轮劣化提前触发/超时急救冷却/稳态抖动惩罚分）与 `SP45`（3 次稳态复核排序）。

## v2.5.0 — 2026-11-25（彻底封死固定 IP UDP/QUIC 穿透直连 + 独立端到端最低延迟前置跳板自动优选）

- **修复：彻底封死固定 IP 绑定进程的 UDP / HTTP/3 QUIC / WebRTC 穿透直连漏洞（Core/Discovery.cs、Core/Profile.cs、Core/Guard.cs、Core/Traffic.cs）**
  - 修复在静态 SOCKS5 节点默认 udp: false 时，mihomo 遇到浏览器 HTTP/3（QUIC UDP:443）或 WebRTC UDP 请求会跳过 PROCESS-NAME 规则、直接穿透至 MATCH,DIRECT 导致暴露本地真实 IP 的问题。
  - 启用固定 IP 且未勾选「允许 SOCKS5 UDP」时，自动在所有进程/目录规则之后、兜底 MATCH,DIRECT 之前为每个固定 IP 目标注入 AND,((NETWORK,UDP),(PROCESS-NAME/PROCESS-PATH-REGEX,...)),REJECT 防穿透规则，强迫浏览器毫秒级无感回落 HTTP/2 TCP 继续走固定 IP，并同步封堵 WebRTC UDP 直连。
  - 完整接入推送回读校验、看守缺失自动补回（MissingStaticUdpGuards）、老内核精准降级安全网（AndRulesRejected）、退出干净还原（IsOwnRule）及固定 IP 预期 REJECT 连接不误报链路未知（Traffic.TryVerdict）。
- **新增：独立固定 IP「智能优选最低延迟跳板」模式（与主 VPN 完全解耦）（Core/StaticProxy.cs、Core/ProbeSidecar.cs、UI/StaticProxyDialog.cs、UI/NodesPage.cs、UI/MainForm.cs）**
  - 新增 HopAuto（「智能优选最低延迟跳板」）连接方式：在零干扰旁路内核（unified-delay: true）中 16 路并发实测订阅全量物理节点经由固定 IP 的**端到端真实双跳延迟**，自动选出最快前置跳板与 Top 12 备选池；支持纯 proxy-providers 订阅自动回退读取。
  - PP-STATIC-HOP 独立维护优选跳板并与主 VPN 节点（PP-FIXED）完全分离：主 VPN 手动选任何地区均不影响固定 IP 的最快通道；支持通过 PUT /proxies/PP-STATIC-HOP 毫秒热切跳板不断连、节点页「优选跳板」一键实测、后台超时自动急救换跳板以及 25 分钟周期低频平滑复优（>=15% 且 >=60ms 防抖门槛），外部出口 IP 始终保持不变。
- **自检扩展**
  - 新增 SP37–SP42 覆盖 UDP 防穿透规则生成与内核解析、Guard 审计与越位拦截、Traffic 预期 REJECT 判定、HopAuto DPAPI 持久化与 DAG 注入、切换防抖阈值及旁路测速/节点页双按钮全断点几何边界，离线自检扩展至 **340 项**（通用 201 + 安全 52 + 流量 20 + 节点 7 + 风控 13 + 侧车 5 + 独立固定 IP 42，全部 0 失败）；同步升级版本号至 2.5.0。

## v2.4.0 — 2026-11-25（独立固定 IP 实时上下行网速与三色实时流量曲线）

- **新增：三通道实时流量独立统计（Core/Traffic.cs）**
  - Traffic.Sample 新增 StaticDown / StaticUp / StaticCount，基于 /connections 真实链路（HasStaticChain / PP-STATIC-OUT）将「独立固定 IP 通道」与「普通高速代理」「直连」独立计量、互不混算。
- **新增：主摘要卡「固定 IP」实时网速与三色实时曲线（UI/MainForm.cs）**
  - 启用独立固定 IP 时，摘要卡右侧同步显示「🔵 代理 / 🟢 固定IP / ⚪ 直连」三路实时上下行速率（466px 窄侧栏胶囊紧凑展示代理与固定 IP 双行速率），并在下方折线图区同框叠加三色趋势曲线与渐变填充（蓝=代理、绿=固定 IP、灰=直连），开启或停用时自动无碰撞重排界面布局。
- **自检扩展**
  - 新增 Traffic 三通道速率隔离单元测试 T20 与摘要卡全断点无碰撞单元测试 SP36，离线自检扩展至 **334 项**（通用 201 + 安全 52 + 流量 20 + 节点 7 + 风控 13 + 侧车 5 + 独立固定 IP 36，全部 0 失败）；同步升级版本号至 2.4.0。

## v2.3.1 — 2026-11-25（固定 IP 停用默认切回高速防误关 + 跨洋抖动双轮复检加固）

- **修复：停用独立固定 IP 不再误关高速代理（UI/StaticProxyDialog.cs）**
  - 将停用确认弹窗由容易误触的系统 YesNoCancel 提示框升级为自适应高 DPI 的清晰三按钮对话框 DisableConfirmPrompt：
    - 默认主按钮（AcceptButton）改为 **「切回高速代理」**，保留这些软件的代理开启并平滑恢复为 PP-FIXED 高速代理；
    - **「改为直连(防风控)」** 设为独立次按钮，仅显式点击时才关闭代理开关；
    - **「取消」** 设为 CancelButton，无误操作风险。
- **优化：独立固定 IP 健康检查抗瞬态抖动防误报（Core/StaticProxy.cs、UI/MainForm.cs）**
  - 双跳跨洋链路的单次健康检测超时上限由 7000 ms 放宽至 10000 ms（StaticProxy.HealthTimeoutMs）。
  - 引入 _staticTimeoutStreak 与 StaticProxy.ShouldAlertStaticTimeout：后台定时体检首次遇到超时时先保持底层 PP-STATIC-OUT 规则锁死防漂移并在 12 秒后静默复检一次；仅当手动测速失败或连续两轮仍不可达（且满足 120 秒冷却）时触发红字弹窗与托盘告警，消除几秒内可自愈波动带来的误报警。
- **工程与自检收口**
  - 新增静态代理单元测试 SP34–SP35（2 项），离线自检扩展至 **332 项**（201 + 52 + 19 + 7 + 13 + 5 + 35，全部 0 失败）；同步更新版本号至 2.3.1（ProxyPicker.csproj、pp.manifest）。

## v2.3.0 — 2026-11-24（可选独立固定 IP 多渠道分流与进程列表无损自动刷新）

- **新增：独立固定 IP（静态 SOCKS5）多渠道分流（可选）**
  - 支持在主窗口配置独立的静态 SOCKS5 出口代理，支持多种常用连接格式与表格一键粘贴自动识别（StaticProxy.cs / StaticProxyDialog.cs），并兼容手动填写及高级中转模式（跟随当前代理节点链式跳转 ollow、锁定前置节点 pin、或直连 direct）。
  - 自动在内核配置中以有向无环图（DAG）安全注入 dialer-proxy 链式出站（支持与订阅侧链式节点兼容共存），对已勾选关联软件生成最高优先级独立 PROCESS-NAME 规则并遵循「宁断不漂」原则，同时在内核热重载及停止时自动同步 hop 与清理孤儿规则。
  - **严格本机隐私隔离**：SOCKS5 主机、端口与账号密码采用当前用户 Windows DPAPI（crypt32.dll）加密存放在 %LOCALAPPDATA%\ProxyPicker\static_proxy.dat，不进入 settings.json 与分享包，日志与诊断快照亦全面脱敏。
  - 支持按软件勾选独立分流、停用时安全确认收口，以及通过零干扰侧车真实探测静态链路的延迟与出口连通性。
- **新增：进程列表无损自动刷新**
  - 主窗口显示后每 5 秒及重新切回窗口时自动增量合并新启动进程（MergeScannedProcesses），在用户交互或滚动浏览时自动礼让，刷新全程保持滚动条位置及现有勾选不变。
- **工程与自检收口**
  - 新增静态代理单元测试 SP1–SP33（33 项），离线自检全量扩展至 **330 项**（通用性 201 + 控制接口安全 52 + 流量对账 19 + 节点管理 7 + 网络质量与风控 13 + 零干扰侧车探测 5 + 独立固定 IP 33，全部 0 失败）。
  - 同步更新 pp.manifest（2.3.0.0）、文档清单及全仓中立化扫描，保持公开源码仓库与离线使用说明一致性。

## v2.2.7 — 2026-11-21（真实日志自检 5 项加固：全场景节点脱敏、更新 302 限流回退与零卡顿收口）

基于两天实机运行日志与全套只读自检审计，彻底修补 5 项实锤问题；单文件 exe 1,309,208 字节，离线自检增至 297 项全部通过：
- **全场景节点名脱敏加固（Core/Redactor.cs、Core/Discovery.cs）**：
  - 补齐 `Redactor.Apply()` 对新版 `FAILOVER` 文案（`自动切至已验证备选节点：` 且兼容含空格与括号的真实节点名）、原节点恢复（`复检原节点已恢复可用...`）、切换未成功（`...切换后实测仍超时`）及行中 `outbound=`（`AUTOFIX`/`FIX`）的脱敏覆盖，彻底堵住机场节点名写入 `actions.log` 及「复制诊断信息」带出风险。
- **更新检查 403/429 限流网页重定向回退与响应释放（Core/Updater.cs）**：
  - `Updater.Check()` 捕获 `WebException` 时用 `using` 及时关闭 `HttpWebResponse` 防止连接泄漏；当共享代理出口命中 `api.github.com` 匿名 `403/429` 限流时，自动回退向 `https://github.com/wuerchenai-cell/ProxyPicker/releases/latest` 发起 `HEAD`（禁自动重定向）并经 `TryParseRedirectRelease()` + `IsSafeReleaseUrl()` 白名单校验提取最新版本号。
- **降噪防高频重载、UI 线程零阻塞与干净审计日志（Core/Scanner.cs、UI/MainForm.cs、Core/Mihomo.cs、Core/AuditLog.cs、Program.cs）**：
  - `Catalog.Noise` 补充 `codex-command-runner.exe`、`rg.exe`、`fd.exe`、`fzf.exe`、`openconsole.exe`，`SharedRuntimes` 补充 `rg.exe`、`fd.exe`、`esbuild.exe`、`tsc.exe`，避免瞬态命令行子工具触发后台看守频繁重载 Clash 内核；
  - `MainForm.RepairAsync()` 补齐 `_shuttingDown` 拦截并将 `ComposeWithHelpers()` 移入后台 `Task.Run`；`PathMap()` 仅读 UI 内存快照，托盘态路径在后台直接复用本次 `Scanner.Scan()`，彻底移除 UI 线程同步全系统扫描；
  - `Mihomo` 引入 `_lastAuditedBoundPath` 仅在真正切换不同配置文件时记录 `BIND`，消除断线重连同配置刷屏；`AuditLog` 新增 `SuppressForTest` 并在 `--selftest` 全程静音，杜绝自检测试数据污染用户真实 `actions.log`。

## v2.2.6 — 2026-11-19（根治「先关 Clash 再关 ProxyPicker」报错与退出卡死）

彻底修复用户先关闭 Clash 客户端后再退出 ProxyPicker 时，因循环探测未监听回环端口与误把内核离线当成还原失败而引发的「提示规则未改回、界面冻灰卡死、只能重开 Clash 才能退出」缺陷；单文件 exe 1,305,624 字节，离线自检增至 296 项全部通过：
- **本机监听表毫秒预检与离线状态精准区分（Core/Mihomo.cs、Core/Discovery.cs、Core/Profile.cs、Program.cs）**：
  - 复用 `GetExtendedTcpTable` 抽取 `ScanTcpTableAf()` 与 `IsLoopbackPortListening()`，在 `ProbeVersion()` 入口毫秒级跳过无进程监听的回环端口（实测跳过延迟 `0ms`，彻底消除 Windows loopback 对 6 个候选端口串行超时约 5.6 秒造成的 `ChannelGate` 堵塞）；
  - 新增 `ResolveClientHint()`，避免便携或非缓存路径在 `TryPipe` / `CheckControlOffline` 时误连其他客户端命名管道；
  - 新增 `Mihomo.ShouldSkipPushWhenControlOffline()` 与 `CheckControlOffline()` 及 `Discovery.HasRunningClientProcess()`；`Profile.LeaveNoTraceCore()` 在确认代理内核控制面离线（无控制管道、无回环控制端口在听、`Status == 0` 且无任何 401/500 或安全阻止）时，鉴于本工具从未修改磁盘订阅文件、内存规则已随内核关闭自动清除，直接清理恢复基线并返回成功（实测离线核验耗时 `2ms`），不再无效调用 `PushConfig` 撞死墙；同步保留 `--restore` 真实消息输出；
  - 新增 2 项控制接口安全自检回归（`IsLoopbackPortListening` 命中活跃端口并毫秒跳过关闭端口、`ShouldSkipPushWhenControlOffline` 与 `CheckControlOffline` 精准区分离线态与 401 鉴权报错）。
- **退出防假死、立刻停定时器与直觉弹窗（UI/MainForm.cs、UI/TrayContext.cs）**：
  - `MainForm.BeginShutdown()` 立即停止 `_trafficTimer` / `_watchTimer` 并为 `PollTraffic`、`CheckOutbound`、`WatchTick`、`WatchAsync`、`RunDelayTestAsync`、`RefreshAsync`、`AllDirect` 等入口全面补齐 `_shuttingDown` 拦截，阻断退出期间每秒抢锁；
  - 不再对顶层窗体执行 `Enabled = false` 整窗灰死冻结（仅禁用子控件并保留标题栏拖动），避免 Windows 无响应假死感；
  - `TrayContext.ExitApp()` 仅在内核确实运行但发生鉴权/写入/安全阻止或锁超时等异常时才弹窗，并传入有效主窗体 `owner` 防止对话框沉底遮挡，同时将按钮语义顺应直觉改为「点『是』＝立即退出 / 点『否』＝暂不退出」。

## v2.2.5 — 2026-11-18（双独立审查 P2/P3 实锤收口与副屏 DPI/休眠基线加固）

基于独立审查报告（`第四轮30视角审查_WorkBuddy.md` 与 Grok 系列多视角评审）核对源码、剔除假阳性后，落地全部实锤 P2 及高价值 P3 修复，单文件 exe 1,301,528 字节，离线自检增至 294 项全部通过：
- **更新链接白名单与安全启动（Core/Updater.cs、UI/MainForm.cs、Core/Discovery.cs）**：
  - 新增 `Updater.SafeReleasesPageUrl` 与 `Updater.IsSafeReleaseUrl()`，严格限定仅允许 `https://github.com/wuerchenai-cell/ProxyPicker` 官方路径前缀，在 `Updater.Check()`、`VersionClick()` 与 `StartAutoUpdateCheck()` 中校验通过后再通过 `ProcessStartInfo { UseShellExecute = true }` 启动，防止恶意 URL 执行与重定向注入；新增 `v2.2.5` 自检断言；
- **冷启动副屏 DPI 即时自适应与交互热区同步（UI/Theme.cs、UI/MainForm.cs）**：
  - `Theme` 新增 `GetDpiForWindow` 与 `DetectWindowScale(IntPtr hwnd)`，在 `MainForm.OnHandleCreated()` 启动时即主动检测窗口所在显示器 DPI 缩放，无需拖动触发 `WM_DPICHANGED`；
  - `MainForm.OnResize()` 清理失效的 `_mismatchRect`、`_delayRect`、`_modeChipRect` 缓存，对齐回退热区偏移（`174f`/`186f`）；`TryAutoFailoverAsync()` 明确标注自动切换仅在内核内存生效、客户端重启将再次自动优选；
- **绿色便携配置探测、解析精度与休眠恢复（Core/Discovery.cs、Core/NodeManager.cs、Core/Traffic.cs、Core/Json.cs、Core/ProbeSidecar.cs、Core/Redactor.cs）**：
  - `Discovery.CandidateDirs()` 进程目录兜底追加 `data`、`config`、`profiles` 常见便携子目录；
  - `NodeManager` 将 `SEA`（西雅图 IATA）拆分为独立 `RxSeaIata` 并在 `SG` 之后匹配，解决 `Singapore SEA-01` 误判美国，保持 `SEA-01` 归属美国并更新 `NM1` 校验；
  - `Traffic.AnalyzeConnections` 在 `seconds <= 0.05 || seconds > 15.0`（如系统休眠唤醒）时重建基线并清零瞬时速率，避免累计字节被数小时长间隔稀释，新增 `T19` 自检（19/19 通过）；
  - `Json.Parse` 跳过首部 UTF-8 BOM `\uFEFF`；`ProbeSidecar` 显式核查 `AssignProcessToJobObject` 返回结果与异常并写入 `AuditLog.Record("SIDECAR", ...)` 审计；`Redactor` 补充注释使其与 `EndsWith("ProxyPicker")` 实现一致。

## v2.2.4 — 2026-11-18（测速防误判与自动切换切后验真 + 深度审查收口修复）

彻底修复在节点正常可用时因偶发抖动/HTTP 503 被误切，以及自动切换反而切进超时假活节点的问题，并一并消化第四/五轮深度审查实锤发现的边界缺陷：
- **测速精确性与抗抖动重试（Core/Profile.cs、Core/ProbeSidecar.cs、UI/MainForm.cs）**：
  - BuildDelayRequestPath 为 204 测速链接默认附带 &expected=204（并在遇到老版本内核返回 HTTP 400 时自动无缝回退），拦截只返回 502/503 错误页却伪装成低延迟的假活节点；
  - MeasureDelayConfirmed 在主探测遇到 HTTP 503 / 502 / 504 / 单次超时等瞬态抖动时，短暂停顿后自动进行交叉复测（使用默认 gstatic 地址时顺带以 cp.cloudflare.com/generate_204 复核防单站抽风误杀）；
  - 定时自动巡检引入连续确认计数 _delayTimeoutStreak，首次异常安排 ~6 秒后快速复检、连续两轮确认超时才触发自动切换，且批量测速期间禁止与后台定时巡检并发抢跑；
  - CheckOutbound 在同一出口下优先保留最新实时测速结果（超时期保持 -1），不再被 /proxies 的陈旧历史延迟覆写。
- **自动故障切换选优、并发预筛与切后实地验真（Core/NodeManager.cs、UI/MainForm.cs）**：
  - BatchMeasureFailoverPool 改为受控 4 路并发预筛备选池；切换前先复检原节点是否已自行恢复，恢复即保留原节点与现有连接；
  - RankFailoverCandidates 对低延迟前列候选做「切前二次确认 -> 切换 -> MeasureDelayConfirmed 切后实地验真」，仅有实测通过者才更新为实测新延迟，若候选用尽切后均超时则尽量恢复原选并清晰警示。
- **深度审查实锤加固（Core/NodeManager.cs、Core/Traffic.cs、Core/Mihomo.cs、Core/Discovery.cs、Core/ProbeSidecar.cs、Core/Updater.cs、Core/Json.cs、UI/TrayContext.cs）**：
  - NodeManager 修复 RxDe 含 FRA 导致「法国 FRA」/ FRA-01 被先判成德国 DE 的歧义，同时正确保持「德国 FRA / 法兰克福」为 DE；BatchMeasureNodes 内核失联时同步将当前项 LiveDelayMs 置 -2 与 Alive = false 并向界面反馈中断原因（按局部副本更新进度）；
  - Traffic.AnalyzeConnections 首见新连接只写入基线、当拍增量记 （计数回绕同样置 ），消除长期连接暴露时的虚假封顶尖峰，并为 Poll 透传当前配置路径；
  - Mihomo 对通用 mihomo / mihomo-* 命名管道（含 TryPipe 与 RequestRaw）发送 Bearer Secret 前追加实时 PidProvesConfig 配置归属证明，并令 CommandLineProvesConfig 拒绝无法核对工作目录的相对 -f/-d 路径；
  - Discovery.BuildPayload 放行 
ules: 段内的缩进与 <<: 合并键不截断后续规则，收紧 IsClientRunning 非品牌兜底匹配；
  - MainForm.ToggleBatchQualityScanAsync inally 为逐项恢复节点与 origMode 加独立异常保护和返回值提示；ProbeSidecar 启用纯内核内部标准 DNS（无本地监听）并校验相对 path: 防越界；Profile.LeaveNoTraceCore 全量还原前复核指纹防替换新订阅；Updater 禁用自动重定向并约束 Release URL 主机；Json 支持 UTF-16 代理对转义校验；TrayContext.ExitApp 弹窗异常时保守留在托盘；pp.manifest 同步版本号 2.2.4.0。
- 离线自检增至 **292 项**（通用性 199 + 控制接口安全 50 + 流量对账 18 + 节点管理 7 + 网络质量与风控 13 + 零干扰侧车探测 5，全部 0 失败）。

## v2.2.3 — 2026-11-18（全窗口宽度实时流量折线图与中小窗摘要卡对称双栏优化）

修复在中小窗口（含默认偏窄常见尺寸如 `599px`）下摘要卡明明右侧留有充足空间却整块隐藏实时流量折线图与直连速率的问题：
- **摘要卡全宽度流量折线图统一展示（`UI/MainForm.cs`）**：
  - 引入单一布局计算函数 `MainForm.ComputeSummaryLayoutBounds`，将对称双栏流量面板（中间竖线 + 代理/直连双行速率 + 宽幅实时折线图）的触发门槛由 `640px` 下调至 `520px`，释放 `520px–639px` 中小窗右侧整片空白，并按紧致宽度动态分配标签与 `↓/↑` 栏宽；
  - 对 `< 520px`（`466px–519px`）极窄屏，在右上角迷你速率胶囊正下方同步嵌入 `122×29` 紧凑型实时折线图并约束左排状态胶囊安全右界，实现 **`466px–2400px` 全尺寸实时折线图无死角展示**；
  - 摘要卡增绘淡灰基准底线并提前在 `PollTraffic` 首轮建立基线种子点（打开后第 1 秒即起绘曲线），断连/读流期间给出轻量化等待提示。
- 离线自检增至 **290 项**（通用性 198 + 控制接口安全 50 + 流量对账 17 + 节点管理 7 + 网络质量与风控 13 + 零干扰侧车探测 5，全部 0 失败；含 `466/519/520/577/639/640/706/880px` 全宽度折线图防碰撞与留白断言）。

## v2.2.2 — 2026-11-17（独立 30 视角深度审查 P1/P2/P3 全量修复与安全收口）

逐条消化第三轮独立 30 视角审查全部发现（`0` P0、`2` P1、`8` P2、`5` P3），重点补强控制通道跨端隔离、异步状态一致性与链路体检诚实度：
- **安全与控制通道收敛（`Core/Mihomo.cs`、`Core/ProbeSidecar.cs`）**：
  - `Endpoint` 在配置无显式 `external-controller` 且 `secret` 为空时，仅当唯一 127.x 精确回环端口的监听 PID 命令行 `-f`（或针对 `config.yaml` 的 `-d`）实证指向当前配置才升级为可写，否则严格保持只读并拒绝一切 `PUT`/`PATCH`/`DELETE`/`POST` 写操作；
  - `FindPipe` 枚举全部合法 REST 控制管道后再按客户端家族强筛选（`PipeMatchesClient` 默认拒绝），防止残留 `verge-mihomo-*`/`mihomo-*` 短路跳过 `nyanpasu-mihomo`；`TryPipe` 在身份校验失败且尚未写入密钥前清空不可信管道缓存并返回 `null`，允许回退至经独立核实的可信回环 HTTP 控制器；
  - `IsKernelExecutable` 统一复用 `ProbeSidecar.IsLikelyKernelExe` 精确内核文件名名单，彻底排除 `FlClash.exe`、`clash-verge.exe`、`clash-verge-service.exe` 等 GUI/服务外壳；`Forget()` 改为 `_forgetEpoch` + `TryEnter(0)` 非阻塞同步，不再因后台慢请求阻塞界面线程。
- **异步时序、发现与路径保护（`UI/MainForm.cs`、`Core/Discovery.cs`、`Core/Profile.cs`、`Core/AppGroup.cs`、`Core/Redactor.cs`）**：
  - `LoadNodesCatalogAsync` 校验 `_revision` 与单调 `_catalogSeq`（及当前配置路径）防止断连或切换客户端后的迟到回包回写过期在线状态；`RefreshAsync` 离线与切换分支统一清理 `_delayMs` / `_delayTimedOut`；
  - `Discovery.IsClientRunning` 不再因通用 `mihomo`/`mihomo-alpha` 进程同时给 Sparkle / Clash Party / Mihomo Party 误加 `+300` 运行分；`LooksLikeConfig` 分块读完整个上限范围再判结果，兼容 `rules:` 在前、`proxies:` 在后或跨 256 KB 边界的配置；
  - `Profile.ReadSystemProxyState` 识别有效 PAC（`AutoConfigURL`）并拦截非法无端口 `ProxyServer` 串；`AppGroup` 屏蔽 `nodejs`/`Python`/`Java`/`JDK`/`Scoop` 等共享运行时安装树整树规则（保留软件子目录 `language_server.exe`）；`Redactor.MaskProxyEndpoint` 在诊断输出中脱敏非回环企业代理/PAC 域名。
- **链路体检与 UI 收尾（`Core/NodeQuality.cs`、`Core/ProbeSidecar.cs`、`UI/Draw.cs`、`UI/NodesPage.cs`、`UI/QualityPage.cs`）**：
  - `NodeQuality` 显式区分 `Ipv6LeakChecked`：宿主模式（含系统代理与 TUN）真实执行直连 IPv6 探测；旁路隔离侧车与快速评估跳过宿主直连探测时，界面灰底诚实提示「未核验」，不再误标「无泄漏」；
  - `ProbeSidecar` 为独立内核绑定 Win32 Job Object（`KILL_ON_JOB_CLOSE`）并加入启动端口冲突自动重试；`Draw.CleanEmoji` 改为按 UTF-32 码点精准过滤 Emoji 代理对，完整保留生僻 CJK 扩展汉字且纯 Emoji 节点名不再变空；`NodesPage`/`QualityPage` 订阅重载时修剪已删除节点的旧缓存，布局自检补全 `639px` 与双子页全宽断言。
- 离线自检增至 **289 项**（通用性 197 + 控制接口安全 50 + 流量对账 17 + 节点管理 7 + 网络质量与风控 13 + 零干扰侧车探测 5，全部 0 失败）。

## v2.2.1 — 2026-11-17（小窗与中小宽度排版精细修复 + 全页面 Emoji 方框乱码消除）

针对 `466px–759px` 小尺寸及中等偏小窗口体验继续打磨：
- **第 1 页摘要卡紧致动态对齐**：按「N 个软件走代理」实测宽度动态摆放副提示区，彻底消除 `466px–639px` 中间无谓空白与文字右侧被省略裁切；收缩底座胶囊最小底宽释放更多节点名显示空间；
- **偏小宽窗（`640px–759px`）工具栏重排单行**：将搜索/标签两行折行门槛从 `< 760px` 优化为 `< 640px`，让 `640px+` 偏小窗恢复紧凑单行工具条并多释出一整行列表空间；
- **列表滚底柔边渐隐（`UI/AppList.cs`）**：在可滚动列表顶部与底端绘制渐隐蒙版与圆角内裁剪，消除小窗下末行文本与开关被硬裁一半的锯齿感；
- **节点策略 & 链路体检小窗加固（`UI/Draw.cs`、`UI/NodesPage.cs`、`UI/QualityPage.cs`）**：统一使用 `Draw.CleanEmoji` 清理代理对 Emoji 与变体选择符，彻底消除 `□□` / `♻□` 方框乱码；扩充 `466px` 下 `矩阵(47)` 页签及返回按钮宽裕度防文字挤压；紧致单节点报告在 `466×540` 最小窗口下双中卡排版，确保首屏完整显示安全核验与边缘 POP；
- 离线自检增至 **276 项**（通用性 190 + 控制接口安全 46 + 流量对账 17 + 节点管理 7 + 网络质量与风控 12 + 零干扰侧车探测 4，全部 0 失败）。

## v2.2.0 — 2026-11-17（连接真实状态核准 + 全软件链路 Bug 修复 + FlClash / Sparkle 多客户端深度适配）

全面审计连接感知链路与跨客户端兼容性，彻底解决「VPN 没开或未开代理仍显示已连接」及多 VPN 软件切换/控制通道错配问题：

**一、修复「未连接却显示已连接」的核心 Bug（零误报连接态）**
- **接入 Windows 系统代理实时检测（`Profile.ReadSystemProxyState`）**：不仅读内核 `tun.enable`，同步核查当前用户 `ProxyEnable` 与 `ProxyServer` 与运行模式（`mode != direct`）；若 TUN 与系统代理均关闭，明确认定为「代理未开启（`ProxyActive=false`）」，彻底消除假连通展示；
- **断线实时清零与自动重置（`CheckOutbound` / `WatchAsync` / `PollTraffic` / `LoadNodesCatalogAsync`）**：内核退出、断开或处于离线状态时不再沿用最后一次节点名称、延迟 ms、蓝底胶囊或实时网速；断流 1 秒内清空四项速率并立即重检状态，同步更新顶栏副标题、摘要卡、「`2. 节点策略`」顶栏与卡片 1；
- **修复离线误报错模式与盲区弹窗**：离线（`ConfigOk=false`）时不再把未知模式 `?` 提示成「当前为「?」模式」；未开启系统代理时不触发「软件不读系统代理」提示弹窗（且提示端口动态取实际 `mixed-port`）；离线期间自动暂停定期节点延迟巡检，避免无谓超时报错；
- **修复配置校验头边界（`Discovery.LooksLikeConfig`）**：正确兼容 UTF-8 BOM 头、`proxies:` / `proxy-groups:` / `proxy-providers:` 位于文件首行的现代订阅配置。

**二、适配多种 VPN 客户端（重点强化 FlClash / Sparkle / Clash Party 等）**
- **完善安装目录与配置探测（`Discovery`）**：新增 **FlClash**（`%APPDATA%\com.follow\flclash` 及其 `profiles\`、`%LOCALAPPDATA%\Programs\FlClash`）、**Sparkle** / **Clash Party** 等目录与进程识别；`PickConfig` 对 `profiles\` 等订阅目录按最新修改时间排序优先选中当前生效订阅；严格跳过 `*service*` 与 `*helper*` 进程（如 `FlClashHelperService`、`clash-verge-service`），防服务驻留误判运行中；
- **彻底隔离非 REST 与跨客户端控制管道（`Mihomo`）**：排除 Windows 服务/Helper RPC 管道及 **FlClash** 原生 JSON-RPC 管道，且即使系统仅存 1 根他家管道（如 `verge-mihomo-*`），选用 FlClash/Sparkle 时也会严格拒绝借用；
- **安全扩展无显式配置控制端点的回环发现**：支持 `FlClash` 等把运行端口设于命令行或内部设置的无密内核实例——通过 TCP 监听表 + 进程链核实唯一归属目标客户端的本地回环控制端口，在保证全部安全边界（`SecuritySelfTest`）前提下直接支持读取与写入/切节点；
- **旁路沙箱全客户端核心兼容（`ProbeSidecar` / `NodeQuality`）**：支持识别 `FlClashCore.exe`、`nyanpasu-mihomo.exe`、`mihomo-windows-amd64-v1/v2/v3.exe` 及默认安装位置；旁路沙箱执行质量检测时直连独立代理参数而不阻塞等待宿主 `/configs`。
- 离线自检增至 **275 项**（通用性 189 + 控制接口安全 46 + 流量对账 17 + 节点管理 7 + 网络质量与风控 12 + 零干扰侧车探测 4，全部 0 失败）。

## v2.1.0 — 2026-11-16（企业级交互重塑：最初版 `466px` 最小窄侧栏回归 + 显式返回栈 + 全断点自适应排版）

彻底梳理三页交互动线与视觉层次，消除「找不到返回、按 `Esc` 误收起窗口、窄宽下按钮碰撞」的体验问题：

**一、最小尺寸回归最初版 `466px` 宽度，从窄侧栏到全屏工作台零重叠**
- `MinWinW` 下探并回归最初版 `466px`（最小高度 `540px`，完全支持拉至经典 `466×700` 侧边栏停靠形态）；默认初始窗口改为 **`880×600`** 宽屏工作台（记住用户调整的 `winW`/`winH`）；
- 三大页签全面实现双断点响应式重排：
  - **`1. 应用分流`**：`< 640px` 时摘要卡右上角自动转成精致实时网速药丸、下方满宽展露分流模式与当前节点胶囊；`< 760px` 时自动切为「搜索 + 排序 / 4 枚等宽标签」两行工具条；
  - **`2. 节点策略`**：`< 640px` 时第 1 卡自动分两行避免操作键压字，第 2 卡分「开关行 / 筛选行 / 快捷选池行」，每行节点卡片转双行排版并完整保留风险微徽章与测速/体检/切换；
  - **`3. 链路体检`**：彻底拆除单行 6 钮拥挤排布，升级为 **双层企业级控制台**（上栏导航与主动作，下栏目标节点 + 期望地区 + 旁路隔离提示）；单节点报告 `< 640px` 自动竖向叠放双卡与 **`2×2` 主流服务网格**，评估矩阵 `< 690px` 自动切换双行精简卡片行（含 `G✓ Ge✓ O✓ C✓` 徽标）。

**二、建立清晰的上下文返回体系与 `Esc` 防误退出机制**
- 引入窗体跳转历史栈 `_pageHistory` 与 `QualityPage` 内部子视图回退标识：
  - 在「评估矩阵」中点击某行详情后，单节点报告左上角亮起显式 **`← 返回评估矩阵`**；从「节点策略」或「应用分流」跳转而来时，顶栏左侧显示精确面包屑按钮 **`← 返回节点策略`** / **`← 返回应用分流`**；
  - 彻底修正以前子页面按 `Esc` 直接隐进托盘的误退问题：`Esc` 现在按「关闭帮助 → 清空搜索 → 详情退回矩阵 → 返回来源页」逐级有序回退；收进托盘统一通过标题栏「`—`」或 `Ctrl+W` 执行。

**三、统一企业级 Surface 与语义配色（`Theme.cs`）**
- 引入 `SubCard`、`OkSoft`、`WarnSoft`、`Danger`、`DangerSoft` 统一表面与状态胶囊色板，优化浅/深色主题视觉呼吸感与边框精细度。

## v2.0.0 — 2026-11-16（自由缩放流式工作台 + 零干扰独立旁路探测引擎 ProbeSidecar + 通用四门主流服务评估）

全面重构界面交互、底层探测架构与跨平台通用性，迈入完整桌面产品级体验：

**一、比例可调的自由缩放桌面工作台与正式产品文案**
- 主窗体默认升级为 **`840×580` 宽屏工作台比例**，彻底解除固定死宽高限制：
  - 支持 **8 向边缘与四角自由拖拽缩放**（最小 `660×480` 至全屏工作区），右上角新增正式 **「`□` 最大化 / 还原」**按钮与标题栏双击最大化，并将最后窗口尺寸持久化于 `settings.json`（`winW`/`winH`）；
  - 全页签（**`1. 应用分流` / `2. 节点策略` / `3. 链路体检`**）实现真流式响应式排版：`LogicalW < 760` 窄屏下自动将筛选标签折行避让防遮挡；拉宽后摘要卡、节点延迟、评估矩阵同步舒展展开；
  - 全面规范产品界面术语：采用「`单节点检测`」「`全量节点评估`」「`评估矩阵`」「`功能说明与环境诊断`」替代旧版口语化文案。

**二、零干扰独立旁路探测引擎（`Core/ProbeSidecar.cs`）**
- 解决评估未选用节点或批量全测时影响正在浏览网页、下载或软件连接的问题：
  - 探测未切换节点或执行「`全量节点评估`」时，优先复用本机客户端同源 mihomo 内核（支持 `SYSTEM` 服务下从前端安装目录及常见安装目录智能定位），在系统临时目录启动 **无 TUN、无规则集、仅监听 `127.0.0.1` 随机空闲端口** 的轻量只读旁路实例（实测启动约 `560ms`）；
  - **测试全程不切换主客户端出站节点、不重载规则、不断开现有连接**；全量评估第 1 阶段并发 6 路预筛连通性，第 2 阶段通过旁路开关快速评测，任务结束或退出时 100% 释放子进程与临时目录，无任何残留；
  - 过滤订阅中的信息提示行（如「剩余流量」「套餐到期」「官网」），避免无效测速与干扰。

**三、通用可移植主流服务评估矩阵（Google / Gemini / OpenAI / Claude / Cloudflare）**
- 去除窄化的单一客户端标签限定，面向所有跨境办公与开发者提供统一评估视图：
  - 第 3 页「`链路体检`」与 CLI `--nodecheck` 新增 **`Claude (api.anthropic.com)`** 独立实测（`EvaluateClaudeResponse`），与 **`Google 搜索`**、**`Google AI (Gemini)`**、**`OpenAI / ChatGPT`**、**`Cloudflare CDN`** 构成标准四门评估卡及响应矩阵；
  - 支持响应式列表（宽屏直展 4 项通断列，窄屏精简展示 `X/4 通`）、三态筛选（`全部结果` / `中低风控` / `四项全通`）及一键将达标低风控节点纳入第 2 页自动故障切换备选池。
- 离线自检增至 **270 项**（通用性 186 + 控制接口安全 45 + 流量对账 17 + 节点管理 7 + 网络质量与风控 12 + 零干扰侧车探测 3，全部 0 失败）。

## v1.7.0 — 2026-11-16（黄金 4:3 工作台重构 + 全部节点一键风控体检 + 跨电脑可移植引擎）

根据实机体验，将窗口比例、风控能力与跨设备可移植性推至完整闭环：

**一、`740×560` 黄金 4:3 桌面比例与专业双模式仪表盘**
- 修正上一版 `600×688` 在 150% DPI 下近正方形、高度顶屏、右栏竖排偏局促的问题，改为 **`740×560` 横向舒展工作台**：
  - `150% DPI` 下占 `1110×840 px`（上下各有优雅留白），在 `1366×768` 老笔记本亦无需缩放即可完整展现；
  - **第 1 页「软件分流」**：搜索框与 4 个筛选 Tab / 排序按钮合并于同一横行，列表左右边框精确对齐 `x=20..WinW-20`；摘要卡左侧改为两行紧致排版（同行显示软件计数与异常提示）；
  - **第 2 页「节点切换」**：增设独立风控徽章列展示已测节点的风险分与 AI 状态；
  - **第 3 页「质量与风控」（`UI/QualityPage.cs`）**：升级为单节点深度详情仪表盘（裁决横幅 + IP/风控与 TUN 品质对称双卡 + 4 等宽 AI/站点连卡片）与「全测榜」双视图切换。

**二、新增「全部节点测风控一遍」+ 明确内置探测零第三方依赖**
- 第 3 页右上新增蓝色主按钮 **「`全部节点测一遍`」**：自动先筛除明显超时的死节点，再逐个快速测量每个连通节点的落地 IP、风控分、家宽/机房属性与 Antigravity/Google/OpenAI 可用性，按 **Antigravity 可用 > 低风险 > 低延迟** 实时排序呈现榜单，并支持 **「`仅看AI可用`」** 与 **「`一键把可用低风控节点设为备选池`」**；
- 内置同轮同落地 IP 情报缓存（`BatchIpCache`）与第 3 备源 `ipwho.is`，避免批量全测时免费接口限流 `429`，同时全程显式标注「内置探测，无需借助任何其他风控软件」。

**三、跨电脑 100% 可移植性突破（陌生电脑 & 订阅兼容同样能测风控）**
- 取消白名单下 `ProxyPicker.exe` 自走代理受「自动更新 / 自动切换」开关限制的条件；
- `NodeQuality.ResolveOutboundProxy` 完整兼容 `mixed-port`、`http port` 与合法 `bind-address`（如 `*`/`127.0.0.x`），端口受限且开 TUN 时自动回退走 TUN 默认通道；
- 新增 `NodeManager.InspectProbeRouting` 与内存临时全局隔离通道：在**未保存白名单的新机器 / 「订阅兼容」模式 / 节点不在默认 Selector 组**下测风控时，征得确认后仅在 Clash 内存临时切换 `mode=global` 测真实节点，并在 `finally` 内无条件还原原 `mode` 与原节点，绝不改动磁盘配置。
- 自检扩至 **266 项**（新增 `NM7`、`NQ10`、`NQ11` 并更新 4:3 黄金比例几何断言，全过）。

## v1.6.0 — 2026-11-16（三大独立功能分页 UI 重构 + 上手体验优化 + 自动切换全状态通知）

根据实机体验反馈，彻底重构界面信息架构，告别窗口局促、入口混杂与通知易漏的问题：

**一、独立三大一级功能分页与 `600×688` 舒展布局（`MainForm` / `NodesPage` / `QualityPage`）**
- 主窗口宽度从 `466px` 拓宽至 **`600×688` 逻辑像素**，内置 `ClampLogicalClientSize` 自适应显示器 `WorkingArea`（在 150% DPI 1080p 屏幕零裁剪），彻底解决元素拥挤问题。
- 顶部引入清晰的三段式一级导航栏（支持鼠标点击及 `Ctrl+1` / `Ctrl+2` / `Ctrl+3` 快捷键）：
  1. **`1. 软件分流`**：摘要卡片加宽双栏排布（左侧分流软件数 / 异常状态 / 可直接弹出切换的「`白名单 / 订阅兼容`」快捷胶囊 / 跳转节点的胶囊，中间细分隔线，右侧网速与 30s 实时走势图），列表与保存操作集中于本页。
  2. **`2. 节点切换`**（`UI/NodesPage.cs`）：专注读取策略组全部物理节点、搜索、一键全测延迟、自定义备选节点池（快捷选低延迟 / 同地区）以及开关「当前节点超时自动切换备选池最低延迟节点」，页面展示新手提示及最近切换日志横幅。
  3. **`3. 质量与风控`**（`UI/QualityPage.cs`）：专注出口体检——可选择当前节点或预检任意节点（支持「临时切过去测 3 秒后自动切回原节点」）、切换期望地区、展示绿色/橙色/红色裁决横幅与风控 0–100 进度条、出口 IP/运营商/ASN 复制、TUN 延迟/抖动/丢包与 IPv6 泄漏状态，以及 `Antigravity / Gemini`、`Google /sorry`、`OpenAI`、`Cloudflare` 专项预检结论（高风控直接提供「`去换低风险节点 →`」一键跳第 2 页）；同时移除了只有单页时冗余的保存按钮。
- 托盘菜单细分为「`节点切换与备选池…`」与「`网络质量与 AI 风控体检…`」，新手引导（`?`）与键盘焦点联动全面改写。

**二、超时自动切换通知彻底打通（不再遗漏）**
- 修正以前 `TrayBalloon` 仅在最小化（`!Visible`）触发且页内 `Toast` 只绘于软件列表页导致打开节点页/窗口被遮挡时收不到通知的问题：
  - **系统托盘通知（`TrayBalloon`）**：无论面板打开还是缩在托盘，只要发生节点超时自动切换（成功或备选池失败/空池），立即发送 Windows 系统气泡通知；
  - **跨页面浮动 Toast**：3 个一级页面统一绑定 `ToastHost` 与 60fps 动画时钟；
  - **页面 2 持久状态横幅**：`NodesPage` 顶部持久显示「`最近自动切换 HH:mm:ss：A 超时 → 已切至 B（XXms）`」，离开电脑回来一眼可见。
- 离线自检增至 **263 项**（新增 `ClampLogicalClientSize`、`NavSegmentRect`、`BuildFailoverNotifyText` 三项 UI 布局与通知回归测试，全部通过）。

## v1.5.0 — 2026-11-16（节点质量/IP 风控/AI 预检 + 自选备选池超时自动切换 + 全局模式不抢控制权）

根据实机反馈新增三大能力并修正全局模式同步逻辑：

**一、TUN 网络质量 + 真实出口 IP 归属地核验 + IP 风控值与 Antigravity 专项预检（`Core/NodeQuality.cs`）**
- 点击标题栏「`节点·风控`」（或点击摘要卡节点胶囊、托盘菜单「`节点与风控检测…`」）即可一键体检当前代理出口：
  - **网络质量**：连续 3 次节点探测计算平均延迟、抖动（Jitter）与丢包率，结合 `/configs` 读取 TUN 栈与 DNS 状态，并独立直连探针核查本地是否存在公网 IPv6 直连泄漏（已核对国家归属，不误伤真双栈代理节点）。
  - **IP 归属地与地区漂移校对**：自动识别节点名预期地区（`ParseRegionFromNodeName`，带单词边界防子串误判），亦支持在面板顶部切换「`期望地区`」（`跟节点名` / `不限` / `JP` / `US` / `SG` / `TW` / `HK` / `KR` / `GB` / `DE`），检出「写日本却落地新加坡」的地区漂移及误走本地直连（`RoutedDirect`）。
  - **双源风控评估与 AI 预检**：交叉查询 `api.ipquery.io` 与 `proxycheck.io`（`risk` 分数、住宅/商业/机房/VPN/Tor 属性，干净机房给 ≥25 保底以区分家宽），并实测 Google Search（拦截 302 `/sorry` 人机挑战与 429）、Google Gemini/Antigravity API（识别 `location is not supported` 地区封禁）、OpenAI 与 Cloudflare `colo` 边缘节点；支持对任意尚未切换的备选节点「提前临时切过去预检约 3 秒再自动恢复原节点」。
- 新增只读命令行 `--nodecheck <输出.txt>`，完整报告走 `Redactor.Apply` 脱敏。

**二、全量节点读取 + 自选备选节点池 + 超时自动切换最低延迟节点（`Core/NodeManager.cs`、`UI/NodeOverlay.cs`）**
- 沿当前策略链路自动定位含真实物理节点的 `Selector` 策略组（过滤 `DIRECT`/`REJECT`/`PASS` 等内置虚节点，标记 `URLTest` 等自动子组），展示全量节点列表、协议类型、历史/实时延迟及已测风控摘要；支持一键批量测速（可随时取消）与按延迟排序。
- 支持每行复选框勾选加入「备选节点池」（持久化于 `settings.json` 的 `candidateNodes` / `autoFailover` / `desiredRegion`），并提供「`选低延迟`」「`选期望地`」「`清空`」快捷选择。
- 勾选开启「**节点超时自动切换备选池最低延迟节点**」后，定时或手动测速确认当前节点超时（不含内核失联）时，自动测速备选池中其他节点并调用 `PUT /proxies/{group}` 切到延迟最低的可用节点（同延迟优先匹配期望地区），同时精确断开还挂在超时旧节点链路上的代理连接（保留 `DIRECT` 连接不断）。

**三、修复「明明在 Clash 切了全局，ProxyPicker 仍显示规则且强制切回」问题**
- `CheckOutbound()` 每 10 秒同步拉取 `/configs` 与 `/proxies`（全局模式直接沿 `GLOBAL` 解析实际出口），实时在左下角标黄显示 `TUN · 全局` / `TUN · 直连` / `系统代理 · 全局`。
- `WatchAsync`、`RefreshAsync` 与 `ApplyCoverage` 不再在用户切换到 `global`/`direct` 时自动触发 `PatchKernelConfigsForRules` 强抢回 `rule`，并跳过该模式下的按软件错路判定，摘要卡如实提示「`当前为全局模式 · 软件名单暂停`」；仅当用户在界面主动点击「`保存并生效`」并弹窗确认时，才将 Clash 切回 `rule` 并应用勾选名单。
- 离线自检扩至 **260 项**（通用 183 + 控制接口安全 45 + 流量对账 17 + 节点管理 `NM1–NM6` 6 + 网络质量与风控 `NQ1–NQ9` 9），并通过 `MutantH–K` 四项真实变异验证（先红后绿）。

## v1.4.0 — 2026-11-15（深度审查全修复 + Clash 深度接入 + 定时测速超时提醒 + 分流异常一键修复）

新增核心功能并一次性修复深度审查中核实的全量问题（不留遗留项）：

**一、分流异常免点击自动修复 + 误报根除（不再「只报异常不给修 / 一直点不停」）**
- 消除实机反复误报的两个根因：`Traffic.AnalyzeConnections` 补全 `Profile.Normalize` 对无 `.exe` 后缀进程名标准化，并通过 `EffectiveRules` 把界面/保存下发的 `PROCESS-PATH-REGEX` 目录规则一并纳入预期判定（不再把目录内合法 helper 子进程误判成「没勾选却走代理」；同一进程后条命中目录规则也会提升预期）。
- 真正免点击全自动修复：`ApplyCoverage` 在白名单模式下连续 2 秒检测到真实异常（或 `WatchAsync` 30 秒对账发现内核 `mode` 偏离 `rule` / `find-process-mode=off`）时，自动调用 `RepairMismatchAsync(true)`（带 45 秒冷却、连续 3 次自动熔断上限、用户手动点「保存并生效」/「点这里修复」清零、以及暂停看守/未保存模式切换保护，防止无休止循环）。同时保留摘要卡红字入口（`自动修复中` / `点这里修复`）与托盘菜单「`一键修复分流异常`」。
- 修复动作在跨进程保存锁内执行：自动检查并修回被客户端脚本或用户误改的 `/configs` 运行模式（切回 `rule`，并在紧随的全量配置推送保留 `mode: rule` 不被磁盘旧值覆盖）与进程识别（`find-process-mode=off` 时恢复并记录原值），按当前勾选名单与手改策略重推并校验规则（支持 `--tray` 后台无行缓存状态从磁盘名单安全回退且读取失败 fail-closed），通过 `Profile.CaptureWrongRouteConnections` 标准化无 `.exe` 进程名后精确断开异常清单内错路连接（`Traffic.ChainOf` 优先校验 `chains[0]` 末级出站，防止策略组切换直连/拦截穿透误判；`REJECT` 与已正常连接不动），仅修复确认成功才重设流量基线、清理异常标记并恢复后台看守；若策略组指向 `DIRECT`/`REJECT` 则提示切节点并熔断无效自动重试。

**二、实时延迟显示 + 摘要卡排版修复 + 定期测速超时提醒**
- 摘要卡全面修正实机反馈的视觉与语义细节：「`代理`」与「`直连`」标签左缘统一对齐于 `rx=244`，上下行速率拆为固定双栏右对齐（不再因数字位数参差偏移）；左下角状态改为反映真实内核底座与当前模式（如 `TUN · 规则`，偏离时标黄提示 `TUN · 全局` 等，系统代理标黄 `系统代理 · 规则`）；右侧胶囊文案改名「`节点 名称 · 48ms`」（含切换 Toast 与测速失败提示，原「`出口`」只在诊断与底层保留严谨术语），并引入 `FitPillLabel` 按实际像素宽度自适应截断中间节点名称，彻底解决「` · 203ms`」后缀被边缘切掉成「`203m`」的问题；点击胶囊或托盘菜单「`立即测速（当前节点）`」可随时发起按需测速，404 时顺手刷新链路。
- 托盘后台按配置间隔（`settings.json` 默认 `delayCheckSeconds=60`，`delayTimeoutMs=5000`，`delayTestUrl="http://www.gstatic.com/generate_204"`）自动调用 `/proxies/{节点}/delay` 巡检：即使最小化到托盘也不中断（后台 `--tray` 启动预创建隐藏窗体句柄确保同步与二次唤醒就绪，并同步刷新 `_state.Chain` / `NodeAlive` / `DelayMs`）；若仅在节点本身超时（HTTP 504/408/timeout 等）时才通过状态栏、Toast 与托盘气泡及时告警并写入审计日志（120 秒防刷屏 + 节点恢复后自动通知），若为 Clash 本身未启动或 401 鉴权错误则严格区分 `KernelUnreachable`，绝不误报节点超时。
- 新增只读命令行开关 `--delay <输出.txt>`（纳入 `Program.KnownFlags` 白名单并按当前识别配置同源探测），可直接输出当前策略链与实时测速结果（`Redactor` 隐藏 `链路：` 与 `--delay` 各字段真名，仅保留 `DIRECT` / `REJECT` / 延迟后缀）。

**三、与 Clash / mihomo 内核的深度接入及状态获取完善**
- 新增 `Mihomo.FetchJson` 与 `ApiJsonResult`，透传 HTTP 状态码与鉴权/身份拒绝原因，`ReadKernelState`、`Guard.Audit` 与 `ApplyCore` 回读不再把 401、网络失败或规则读取异常伪装成「0 条规则 / 客户端没启动」；`ReadKernelState(knownConfigPath)` 全程锁定同一份配置路径。
- `Profile.ResolveOutboundDetail` 沿选择链完整展开 `Chain`（如 `主选择 → 日本自动 → 日本 01`）、提取历史延迟与 `alive` 存活标记，并补全 `REJECT-DROP` 语义；`KernelState` 与 `--diag` 同步采集内核版本号、TUN 协议栈（`TunStack`）与 DNS 启用状态。

**四、深度审查修复（控制接口、规则审计、YAML、并发事务与 UI）**
- **规则命中口径修正**：`Guard.AuditRules` 与 `ReadKernelState` 严格遵循 mihomo 自上而下「首次命中优先」，不再被下方订阅残留的同名进程规则覆盖索引或策略导致误报越位；同时跟踪非 DIRECT 的提前 `MATCH`（`firstAnyMatch`）与空 strategy `MATCH`。
- **回滚密钥正则 `$` 注入防护**：`RollbackCore` 恢复顶层 `secret:` 改用 `MatchEvaluator`（`RestoreSecretLine`），密码含 `$1` / `$$` 不再被 .NET Regex 当成反向引用展开而破坏还原后配置。
- **控制通道与异步异常加固**：`CleanHeaderSecret` 拒绝并剥离含 `\r`/`\n`/`\0` 的控制密钥防请求头注入（命名管道空密钥不再发送空 `Authorization` 头），`ParseHttp` 对无状态行/空管道响应置 `Status=0` 并填明确错误；`KernelVersion` 先放锁再发起网络请求消除与 `Forget()` 的 ABBA 死锁；`TryHttp` 异常分支同步清理 `_endpointGuessed`，`Endpoint()` 探测显式传 `guessed: true`；`TryFindListenerPidAf` 在表扩容返回 `ERROR_INSUFFICIENT_BUFFER` 时重试 3 轮并校验缓冲行数上限防越界读取；`ListenerKind.Unknown` 缩短缓存 TTL 至 1.5 秒；`RequestRaw` 纳入 `ChannelGate` 锁并校验多管道歧义；`PipeConnection` 超时分支隔离流对象并消费后台 Task 异常，防止 GC 终结引发未观察异常。
- **YAML 解析与备份健壮性**：修正 `AddDirsFromCommandLine` 消费双参数标志漏 `i++`；`Discovery.FindFlowClose` 正确处理 YAML 单引号 `''` 转义；`PolicyFromRules` 支持单行流式 `rules: [...]`；`GroupNames` 仅认顶格键且使用引号边界解析器（`ExtractInlineGroupName`）避免组名含逗号/注释被截断；`Settings.ParseFindProcessFromYaml` 忽略缩进子节仅读顶格键；`EnsureRestoreSource` 仅在源变化时写盘；`Guard.Ipv6Value` 剥离行尾 `#` 注释与引号；`BackupOnce` / `CopyBackupMeta` 统一使用原子写入并记失败日志；`ParseWhitelistLines` / `SavePrepare` 支持单引号 `''` 转义。
- **UI 并发状态修复**：移除 `ComposeWithHelpers` 对 `_effectiveProxy` 的后台副作用改由主线程封装 `EffectiveRules` 按版本确认提交；`RefreshAsync` 加载后立即初始化 `EffectiveRules`；看守与补回保留手工策略；`AfterRollback` 在忙碌期登记 `_pendingRefresh` 避免漏刷新；`ToggleIpv6Guard` 加防重入并在 `CopyDiagnostics` 等销毁路径消费异常。
- **命令行补充**：`--scan` 加统一异常捕获，`--restore` 输出经过脱敏器处理。

**验证**：双镜像源码一致、Release 构建 0 警告 0 错误；离线自检 217 → **242 项**（通用性 180 + 控制接口安全 45 + 流量对账 17），并通过多批 10 项真实变异验证（破坏对应逻辑即触发 FAIL，恢复后全绿）。

## v1.3.8 — 2026-11-12（第二轮对抗审查：两条控制密钥泄露路径 + 跨进程意图）

只修缺陷。三份独立审查报告（都针对 v1.3.7）提出的条目逐条回源码复核，属实的全部修完。

**一、控制密钥（两条真泄露路径）**
- 猜出来的端口又带上密钥了：`GuessedEndpointSafe` 已把 `sendSecret` 置为 `false`，
  但 `TryHttp` 随后一句无条件的 `sendSecret = true` 把它覆盖掉——「猜端口只读且不发密钥」
  的承诺完全不成立。现在是否发送密钥只由 `SecretDecision` 一处决定，并在真正写请求头的
  那一行再兜一次底。
- 身份核对做在了密钥之后：`ListenerVerdict` 在 `TryHttp` 里，而 `Endpoint()` 更早调用
  `ProbeMihomo`，收到 401 就把 Bearer Secret 发给了对方。本机进程只要抢占配置里的端口、
  回一个 401，就能在核对之前拿到控制密钥。现在**任何带密钥的请求之前**都必须先过监听进程核对。
- 监听进程核对只比端口不比地址：`127.0.0.1:9090` 与 `127.0.0.2:9090` 可以是两个不同进程，
  按端口取第一条会认错人。现在按「地址 + 端口」精确匹配，通配监听（`0.0.0.0` / `::`）只作兜底。
- 身份缓存加存活校验：内核退出、别的进程抢到同一端口时，10 秒缓存会继续沿用「这是内核」
  的旧结论。现在缓存命中时先确认那个 PID 还活着。
- 「查不到监听进程」也写审计：以前只记「确认是内核」，放行反而没留痕。

**二、跨进程与事务**
- `IntentEpoch` 是进程内静态字段，却被用来判断「等锁期间是否被还原」：另一个 ProxyPicker
  进程执行 `--restore` 时它不会变。跨进程锁只挡住了同时写，没挡住意图被撤销。现在保存前
  记录名单文件的磁盘签名（存在性 + 内容哈希），进锁后比对。
- 名单落盘失败后不再只写一句「看守会恢复」：立刻按磁盘原名单把内核补偿推回去；
  推不回去就明确标成「内核与磁盘不一致」并写审计。
- `CommitMode` 写盘失败时，内存模式已经改了、待提交草稿也清了，下一次无关的 `Save()`
  会把没写成功的模式悄悄落盘。现在失败就把内存退回旧值并保留草稿。
- 还原时「暂停看守」写不进 `settings.json` 会被忽略，重启后残留名单会让看守重新接管。
  现在改用独立标记文件兜底，并在提示里区分「已暂停」和「暂停也没能落盘」。

**三、出口语义与状态显示**
- 流量对账仍把 `REJECT-DROP` 当成走代理：`IsBlockedPolicy` 改了，`Traffic.ChainOf` 没跟着改。
  现在统一走 `Profile.ClassifyExit` 一个口径，以后新增阻断型策略只改一处。
- 兼容模式下订阅兜底是 `MATCH,节点选择` 时，状态卡仍硬要 `MATCH,DIRECT`，
  于是「实际已生效、界面说没生效」。现在兼容模式不再要求 DIRECT 兜底。
- `/configs` 返回非空但缺 `mode` 字段时，以前会被当成「已确认」继续通过。
  现在 `mode` 缺失即判失败（所有版本的 mihomo 都有这个字段）。
- 所有软件都手工指定了策略组时，自动识别出的默认组仍会被校验；那个组**没有任何规则在用**，
  它指向 DIRECT 就会让保存无故失败。现在只有真用到默认组才校验。

**四、YAML 与文件写入**
- 流式 `rules: ["..."]` 没闭合时，以前会把后半段当合法内容继续展开（等于替用户猜意图）。
  现在按配对扫描、失败关闭；`]` 后面跟着非注释垃圾同样拒绝。
- 原子写的降级路径以前是「先删旧文件，再改名」，两步之间掉电就真的丢了备份。
  现在改成「旧文件改名保留成 `.prev` → 新文件就位 → 删 `.prev`」，失败会把旧文件放回去。

**验证**：双镜像源码一致、Release 构建 0 警告 0 错误；自检 204 → **217 项**
（通用性 165 + 控制接口安全 41 + 流量对账 11）。
新增用例里最关键的是端到端捕获：本机起一个对 `/version` 回 401 的假服务，断言它
**收不到** Authorization 头。这条做过变异验证——把身份核对从 `ProbeMihomo` 里去掉，
它立刻变红（v1.3.7 的纯函数用例当时是全绿的）。

**仍然没做**（如实写）
- 同机同用户的进程可以把自己命名成 `mihomo.exe`，监听核对挡不住这种冒充；
  管道与配置的密码学绑定仍未实现。
- WebView2 全局例外、含逗号文件名失败关闭：v1.3.7 已说明的产品边界，未改。
- 跨进程的「意图」现在靠磁盘签名比对，不是真正的事务号；极端并发下的中间态仍可能出现，
  只是不再有「还原后还被推回去」这条稳定路径。
- 没有 CI，自检仍内嵌在程序里。

## v1.3.7 — 2026-11-12（对抗式审查集中修复：谎报成功与本机安全边界）

只修缺陷，不加功能。来自四份独立对抗审查，逐条回源码复核后落地。

**一、控制接口安全**
- 猜出来的端口真正只读：`GuessedEndpointSafe` 以前只判断 `body == null`，
  无请求体的 `DELETE /connections/{id}` 会被当成读操作放行。现在按方法白名单，
  只允许 `GET` / `HEAD`，`DELETE` / `POST` / `PUT` 即使没有请求体也拒绝。
- 控制密钥不再乱发：`ProbeVersion` 以前把所有异常都变成 `false`，于是超时、404、500
  都会进入「带密钥重试」。现在返回明确状态，只有真正的 401/403 才允许带密钥重试。
- 发送密钥 / 推送配置前先核对监听进程：按端口查 TCP 监听表得到 PID，再用进程快照
  确认是 mihomo / Clash / Verge。明确是别的进程就拒绝（本地恶意程序抢占控制器端口
  不能再骗到 Secret）；查不到则放行并写审计，避免误伤。
- HTTP 响应统一限制 16 MiB 与总时限（以前两处 `ReadToEnd()` 没有上限）。
- 命名管道写入加了总时限看门狗：服务端不读请求时关闭句柄打断阻塞的 `WriteFile`。
- 管道选择加入客户端归属收窄（verge- 前缀只给 Verge），减少 A 客户端管道配 B 配置。
- 跨进程保存锁改用 `Global\` 命名对象，本地桌面与远程桌面两个会话之间也能串行。

**二、保存校验与出口语义**
- 出口校验补上 `REJECT` / `REJECT-DROP`：以前只拦 `DIRECT`，组切到 REJECT 时
  勾选软件直接断网，界面还显示「已生效」。
- 逐个策略组核对：不再只看自动选出的那一个，名单里手工指定的组也会核对。
- 读不到 `/configs` 不再跳过校验：内核可能处于 global 模式或关掉了进程识别。
- 出口链路必须追到真节点：指向不存在的节点、无 `now` 的负载均衡组、循环引用
  一律返回空（无法确认），不再拿组名冒充终点。
- 策略组不再「随便挑第一个」：多个无特征组、订阅里也没有 MATCH 可循时停止保存。

**三、YAML / 规则生成**
- 合法组名含「冒号 + 空格」时，整条规则按 YAML 双引号标量输出（否则会被解析成映射）。
- 支持流式 `rules: ["MATCH,..."]`（展开为块式后插入）与 `proxy-groups: [{...}]`。
- 引号解析支持 YAML 转义（`\"` / `''`）；`RuleText` 不再把值里的 `#` 当注释。
- 兼容模式的兜底判断改为「任意 MATCH」，订阅本身是 `MATCH,组名` 时不再追加走不到的
  `MATCH,DIRECT`。
- 辅助进程继承主软件的手改策略（主软件 DIRECT 时不再一半直连一半代理）。

**四、事务与竞态**
- 备份内容与 `.meta` 指纹来自同一次读取：以前先写备份再重读配置算指纹，客户端恰好
  更新订阅时会出现「备份旧订阅、指纹新订阅」，还原时误判来源一致。
- 备份与 `.meta` 改为写临时文件后原子替换；备份目录 ACL 收紧到当前用户 + 管理员。
- 保存改为两阶段：名单先写临时文件，写不进去就不推内核；推送成功后再原子替换。
- 一次保存的「旧连接快照 → 推送 → 回读 → 重连」整段在同一把锁内；新增接管意图代次，
  等锁期间发生还原时旧保存任务作废，不会又把配置推回去。
- 生成配置前后比对配置文件指纹，订阅正在更新时中止本次保存并提示重试。
- 切换分流模式不再立即写 `settings.json`，保存成功才落盘；只切模式也会重连受影响软件。
- 退出还原期间禁用窗口操作并拒绝新的保存任务（`DoEvents` 期间不能再插一次保存）。
- 还原时名单文件删除失败会暂停后台自动补回，并明确提示「内核已还原、接管意图未清除」。

**五、显示、看守与诊断**
- 顶部出口的周期刷新改用实际策略组（以前十秒后回退到 GLOBAL，显示 DIRECT）。
- 看守按「名单里的软件」判断兜底 MATCH 位置，订阅自带的进程规则不再触发误判重推。
- `--diag` 的「策略组 · 出口 · GLOBAL」组合行也脱敏（保留 DIRECT/REJECT 等状态词）。
- 名单文件头部写清两种模式的语义；进程路径缓冲区不足时扩容重试，超长路径不再被跳过。

**验证**：08 主工程与 09 发布镜像源码逐文件一致，两镜像 Release 构建 0 警告 0 错误；
离线自检 通用性 158 + 控制接口安全 37 + 流量对账 9 = **204 项全过**
（08/09、签名版、zip 解压版各跑一次）；签名 exe、分享包内 exe、zip 内 exe 与
`04_成果` 副本逐字节一致。以上为源码静态修复 + 本机离线自检，**不等于原生 Windows
多客户端实机回归**。

## v1.3.6 — 2026-11-11（鲁棒性加固：策略组解析失败关闭，保存后校验实际出口）

v1.3.5 把「出口显示」修对了，但「找不到组时怎么办」还不够硬：`FindPolicy` 会退回
`GLOBAL`，规则照样生成、推送照样成功，用户看到「已生效」而实际是直连。本版把这条
链路改成失败关闭，并补上保存后的语义校验。

- **不再静默退回 GLOBAL**：`FindPolicy` 找不到可证明的代理组时返回空；`BuildPayload`
  在「有勾选规则 + 策略组为空」时直接抛错，`Apply` 显示「生成配置失败」并停止保存。
- **挑组优先跟订阅默认路由**：新增 `PolicyFromRules`，先取 `rules` 段最后一条 `MATCH`
  的策略组，其次取出现次数 ≥2 的组；`GLOBAL / DIRECT / REJECT` 从候选里排除。
  这样「强制代理」和「订阅默认代理」是同一个出口。
- **保存后校验实际出口**：规则回读通过后再查 `/proxies`，若策略组不存在、或链路末端是
  `DIRECT / REJECT`，`Ok=false` 并提示「策略组 X 当前出口是 DIRECT，勾选软件不会走代理」，
  不再显示「已生效」。
- **状态卡/胶囊**：找不到策略组时显示「未找到」，不再拿 GLOBAL 的节点冒充；
  勾了软件但出口是 DIRECT 时，状态栏给出明确原因。
- **自检**：新增 PG3–PG6（最后 MATCH 优先、无组返回空、排除内置组、带引号组名），
  通用性 136 + 控制接口 32 + 流量 9 = **177 项**；两镜像 0 警告 0 错误。

## v1.3.5 — 2026-11-11（实机反馈：出口显示跟错组、兼容模式语义写清、开关点击更稳）

来自朋友机器的实机反馈：Clash Verge 是「规则」模式、TUN 已开，但 ProxyPicker 顶部
显示 `DIRECT`；Edge 开关打开或关闭，IP 都还是日本。分两部分处理。

**一、两个真 bug**
- 顶部出口跟错对象：`ResolveOutbound` 以前固定跟 `GLOBAL`（没有 PP-FIXED 时），
  而 `GLOBAL` 在规则模式下经常停在 `DIRECT`；实际规则写的是「节点选择」。
  现在改为跟本次规则实际写入的策略组，订阅组是日本就显示日本。
  白名单 + 空名单仍显示 DIRECT（那才是真的全直连）。
- 开关点击被误判成拖动：拖动阈值只有 5px，远程桌面/触控板轻微抖动就会把
  「点开关」变成「拖动排序」，开关怎么点都不亮。现在阈值 12px，
  点开关本体按下即生效；拖动后位置没变仍按点击处理。

**二、把兼容模式的语义写清楚**
- 摘要计数：订阅兼容下改为「N 个软件强制走代理」，白名单仍是「N 个软件走代理」。
- 第二行：兼容模式直接写「取消勾选≠直连 · 按订阅规则」。
- 底座文案：原来两种模式都写「TUN · 全部接管」，现在写「TUN · 订阅兼容」/
  「TUN · 白名单接管」，不再让人误以为所有流量都由本工具控制。
- 第一次在兼容模式下取消勾选，弹一次说明：取消≠直连，想「关掉就直连」请切代理白名单。
- 使用说明/公开说明同步补这段语义。

**三、代理组解析与诊断**
- `GroupNames` 接受 `proxy-groups:` 带行尾注释、以及 `- {name: X, ...}` 行内映射；
  以前认不出就整份组名为空，`FindPolicy` 静默退回 `GLOBAL`，规则全指向 GLOBAL。
- 新增 PG1/PG2 两条自检，锁住这两种写法。
- `--diag` 增加「策略组 / 出口 / GLOBAL」一行和状态提示；排查「规则模式却 DIRECT」
  不用再猜。找不到任何代理组时，状态卡会明确提示「只能指向 GLOBAL，勾选可能仍直连」。
- 自检：通用性 132 + 控制接口安全 32 + 流量对账 9 = **173 项**，两镜像 0 警告 0 错误。

## v1.3.4 — 2026-11-11（补齐状态卡位置校验与旧连接 404 可观测性；同日发布）

v1.3.3 发布后，按「保存回读、后台看守、状态卡三处必须同一口径」再核一遍，发现状态卡
还差一条：它要求了「存在 DIRECT 兜底」，但没要求兜底的位置在所有自家进程规则之后。
白名单模式下，如果客户端、扩展或手工把 MATCH 挪到进程规则前面，勾选的软件会落到直连，
状态卡却仍显示「名单已生效」；虽然 30 秒后的看守会把它修回来，但这段时间的显示是错的。

- `ReadKernelState` 增加位置校验：白名单模式下，`MATCH` 必须在最后一条自家进程规则之后，
  否则 `Applied=false` 并提示「直连兜底排在勾选规则前面，勾选的软件会走直连」；
  兼容模式不受此约束（订阅自带的提前 MATCH 属于订阅语义）。
- 保存后旧连接清理把「已自然结束（404）」与「失败」分开写进 `actions.log`（`RECONNECT` 行），
  「复制诊断信息」可见；整批 404 通常意味着请求打到了另一个内核。
- 自检仍为 **171 项**（通用性 130 + 控制接口安全 32 + 流量对账 9），两镜像构建 0 警告 0 错误。
- 文档同步：说明补上 v1.3.2 / v1.3.3 的版本沿革；把「帮助面板的登录窗口开关」纠正为
  `settings.json` 的 `loginWindowProxy`（界面没有这个开关）；旧版「来源不对会拒绝还原」
  改为「不整份推回、按当前订阅重建」；「删干净」统一为四处（exe / LOCALAPPDATA /
  开机启动项 / 老的 pp_rules）；旧版清理不再声称会把可疑文件列进「人工核查」；
  R4 自检描述按实际覆盖改写（R4-4 是调用点断言，R4-5/6 是猜端口策略断言）。

## v1.3.3 — 2026-11-11（四轮独立审查集中修复；2026-11-11 发布 Release）

只修 bug 与文档一致性，按版本号规则升修订号。来源：四份独立审查报告（含 GitHub
tag v1.3.2 源码静态审查、Linux 侧重编译比对、发布包与文档逐项核对）的合并清单。

**规则生成 / 后台看守**
- 订阅兼容模式不再把订阅自带的段首 `MATCH,DIRECT` 判成故障：以前规则生成器保留它、
  看守却判异常 → 每轮补回重新生成 → 异常仍在 → 连败 3 次后看守停摆。
  同时补「推送成功即清零失败数」和「同一问题连续 3 次补回仍未消失则停手并提示」。
- 默认代理白名单的兜底 MATCH 变成硬约束：**必须存在、策略必须 DIRECT、位置必须在勾选规则之后**。
  以前只在「恰好找到 MATCH」时查位置，MATCH 消失或被改成 `MATCH,PROXY` 会漏检，
  界面仍显示「名单已生效」。回读校验、看守对账、状态读取三处统一口径。
- 兼容模式的安全网改用能识别引号与行尾注释的判定，不再因为认不出
  `- 'MATCH,DIRECT' # note` 而在尾部重复追加一条 MATCH。
- N10 自检改为三条真断言（保留原规则 / 不新增 MATCH / 顺序不变），
  旧断言只比「最后一次 MATCH 的位置」，会被新增的那条 MATCH 骗过。

**备份 / 还原 / 接管意图**
- `.meta` 从「只记来源路径」升级为「来源路径 + 备份时配置内容 SHA-256」。
  Clash Verge Rev 换订阅时路径不变，只比路径会让旧快照整份推回内核；
  现在内容变了就改走基于当前订阅的干净重建。
- 重建分支检查名单文件删除结果：以前忽略 `ClearSavedIntent` 返回值、无条件提示
  「接管状态已清除」，删失败时看守会重新接管。现在如实说明并提示手动处理。
- 托盘确认框与 `RollbackCore` 用同一套判据，不再出现「框里说整份推回、实际走重建」。
- 空 Secret 区分「没读到顶层 secret 行」与合法的无认证配置 `secret: ""`，后者不再中止还原。
- 还原后清空派生的「预期代理名单」，避免流量采样拿旧预期误报分流异常。

**一次保存 = 一个事务 / 控制面安全**
- `PolicyName()`、`CaptureIpv6Original()`、`CaptureFindProcessOriginal()`、
  `CaptureConnections()`、`CloseCapturedConnections()` 全部透传同一个 `knownConfigPath`；
  `Apply` 接受调用方已确认的配置路径，整条链只识别一次客户端。
  R4-4 自检从「反射确认方法有参数」改成真实调用点断言；R4-5/6 覆盖猜端口不发密钥、不写配置。
- 猜端口回退（9090/9097/…）不再发送所选配置的 Bearer Secret，也不执行写操作；
  只有来自目标配置本身的 `external-controller` 才允许带密钥。
- 定向重连的 404 单独计数，不再混进「已关闭」，便于发现请求打到了别的内核。
- 通道缓存（管道名 / 密钥 / 绑定路径 / 控制地址）加同一把锁，
  消除流量轮询、看守与保存并发时互相清掉绑定或拼出空密钥。
- `ReadController` 只认顶层字段，正确处理引号与行尾注释；嵌套 `secret:` 不再覆盖控制密钥。

**边界 / 数据安全 / 显示**
- 勾选名单解析：payload 段里少了前导 `-` 或字段过多的行记为坏行并停止保存，
  不再静默变成「空名单＝全部直连」；解析逻辑抽成可自检的纯函数。
- 旧版清理不再凭「文件里提到 ProxyPicker」就删文件，必须识别到可证明来源的历史结构。
- 目录规则扫描被上限截断时按「证据不足」处理，不按已数到的 exe 数量放行。
- 快捷方式只取第一个可信 EXE 目标（排除卸载器/更新器），不再把图标路径当启动目标。
- 退出还原加防重入；超时或失败时给「继续运行再试 / 接受残留退出」两个选择，不默认强杀。
- 诊断脱敏补充 password / token / secret / authorization / api_key 等通用字段名。
- 顶部出口改叫「默认出口」，诊断里写明它来自默认策略组、不等于每个勾选软件的真实链路，
  并显示本次自动挑选的策略组名；链路未知的流量单独计数，面板标「代理≈」。
- WebView2 例外（`msedgewebview2.exe` 是多个应用共用的运行时）由 `settings.json` 的
  `loginWindowProxy` 控制（默认开；改成 false 或切「订阅兼容」即可不加），文档不再把它藏起来。

**发布包 / 文档一致性（本版全部对齐）**
- 分享 zip 重新打包，内含最新版《怎么分享给朋友.txt》与《说明-先看这个.txt》；
  公开说明里的 EXE SHA-256 改为本版实际值，并同时写出字节数。
- × 按钮统一为「退出并还原」，「—」才是收起；旧的 v1.0.0 / v1.2.2 措辞全部清除。
- 体积统一（exe 1,021,464 字节／约 998 KB；zip 157,051 字节／约 153 KB）、日期统一、包名统一为
  `ProxyPicker-v1.3.3-share.zip`；`docs/使用说明.md` 与成果目录版本对齐。
- 修正「来源不符的备份会被拒绝」等与实现不符的措辞；CHANGELOG 不再声称检查更新读本文件；
  上传手册、收尾清单、证据报告、状态文件里的过期数字与状态描述全部回写。
- 订阅兼容模式「订阅原规则逐字保留」补一条例外说明：订阅里本来没有兜底 MATCH 时，
  会在末尾补一条 `MATCH,DIRECT`，否则内核拒绝加载。
- 自检：通用性 130 + 控制接口安全 32 + 流量对账 9 = **171 项**，两镜像均 0 警告 0 错误。

**验证边界**：以上为源码静态修复 + Windows 本机离线自检。
真机多客户端切换、Verge 同路径更新订阅后还原、界面点选、故障注入仍未做，
见本地交付档「打包清单」第三节复测清单（内部核对材料，不随公开仓库发布）。

## v1.3.2 — 2026-11-10（第三方评审 P1-①②③：通道缓存绑定 / 接管竞态 / 备份来源；2026-11-11 已发布 Release）

只修 bug，按版本号规则升修订号。v1.3.1 已发布 Release，本版在其基础上改动。

**已发布**：<https://github.com/wuerchenai-cell/ProxyPicker/releases/tag/v1.3.2>，
tag `v1.3.2` 即 `latest`；附件 `ProxyPicker.exe` 与 `ProxyPicker-v1.3.2-share.zip`。
程序「检查更新」读到的远端版本号为 1.3.2，与本机 1.3.2 相同不会提示；
仍停留在 v1.3.1 的机器会收到「有新版本 v1.3.2」的托盘通知。

- **通道缓存绑定到当前选中配置（P1-①）**：放开软件期间切换客户端 / 订阅时，旧的
  内核通道缓存（管道名 / HTTP 端口 / Secret）不会自动失效，会出现「连的是 A 的通道、
  推的是 B 的配置」的错配，而界面只显示「保存成功」。现在每次复用缓存前比对
  `Discovery` 当前选中的 `ConfigPath` 与缓存绑定的那一份，不一致就整份 `Forget`
  （原子且幂等），让后续枚举重新命中目标客户端。判定抽成纯函数 `BindingStaleFor`，
  自检直接驱动，不依赖 Discovery 真实返回值；`--raw` 调试路径同样纳入绑定检查。
- **接管竞态消除（P1-②）**：托盘还原与后台自动补回同时发生时，补回前在保存互斥锁内
  再核一次接管意图（`HasSavedIntent`）；意图已撤销则停止补回，避免「还原完成又被
  自动接管」把还原架空。`RepairAsync` 传入 `autoRecover=true`。
- **备份来源校验 + 旧备份重建（P1-③）**：旧版备份（无 `.meta` 来源标记）不再整份推回
  ——那是换客户端前的旧订阅，直接推回去会把用户已更新的订阅整个换掉。改为按当前订阅
  用空名单 + 兼容模式重建一份干净 payload（**只剔除本工具的 # PP-BEGIN / # PP-END
  规则块**；兼容模式下订阅自带的段首 MATCH 属于订阅自己的规则，原样保留不拿走，
  订阅其余规则逐字保留），`find-process-mode` / IPv6 按记下的原值恢复。`BackupOnce` 改为返回
  `bool` + `out error`，备份创建失败时中止本次推送，避免「推完无法回滚」还谎报成功。
- **接管意图核对不再区分模式（评审 R1，P1）**：自动补回前的「接管意图复核」原来额外
  排除了订阅兼容模式（`!Settings.PatchOnly`），导致订阅兼容模式下即使名单文件已被删除、
  用户已明确撤销接管意图，看守仍会推回接管规则。现在复核与模式无关——名单文件
  （接管意图的唯一载体）不存在即停手。判定抽成纯函数 `AutoRecoverStopped(autoRecover)`
  = `autoRecover && !HasSavedIntent`，文案常量 `RevokedIntentMessage` 由 `ApplyCore` 与
  `MainForm.RepairAsync` 共用；`RepairAsync` 识别该文案后不计 FAIL、不弹「请点保存」，
  撤销计数并记 SKIP 日志（评审 R2）。
- **还原确认框按备份来源分两套文案（评审 R3）**：托盘「还原上次保存前的配置」按
  `recent.yaml.meta` 是否存在区分——有 `.meta` 推回整份备份；无 `.meta`（旧版备份）
  只清除工具规则、不推旧订阅。
- **一次保存只 Detect 一次（评审 R4）**：`PushConfig` / `Request` / `EnsureBoundToCurrentConfig`
  增加可选 `knownConfigPath`；`ApplyCore` 主推与 fallback 传入当前配置路径，绑定判定、
  Secret 读取、控制口读取、推送锁定同一份配置，消除「按 A 生成、按 B 绑定」错配。
  绑定判定抽成 `BindingStaleFor` 纯函数供自检驱动；`Discovery.ReadController` 由 private
  改 internal 供 Mihomo 复用同一解析。
  **收尾批补齐同源约束的剩余半条**：退出还原、托盘还原（重建 / 整份推回）三处推送，
  以及回读 `/rules`、`/configs` 与看守对账，现在也透传同一份已确认配置路径
  （`GetJson` / `ReadRules` / `Guard.Audit` 增加可选参数）。`--raw` / `--diag` 等不传路径的
  调试入口仍按原行为自行 Detect，不属于「一次保存链路」，不受此约束。
- **过期注释同步 + 自检补足（评审 R5）**：`BackupAllowed` 与 `BuildCleanRollbackPayload`
  头注改为 fail-closed 口径；新增 G2d 自测段（订阅兼容 / 完全接管两模式下停手判定一致）、
  R4-1/R4-2 绑定判定自检。
- **自检**：修正 G2-c 用例以反映「旧备份拒绝还原 + 重建」的新行为。

### 独立复审收尾批（2026-11-11，同属 v1.3.2，未单独升版本）

对 R1–R5 交付做了一次独立复审，按复审清单逐项落实：

- **段首 MATCH 表述纠错**：上面 P1-③ 条目原写「只拿走本工具规则块与段首 MATCH」，
  与评审报告、代码注释、本文件 v1.3.0 条目「不再误删段首 MATCH」三处矛盾，已改为
  「只剔除本工具规则块，订阅自带的段首 MATCH 原样保留」；修复报告同步。
- **R4 同源约束补齐**：见上条。secret 解析从三套收敛为一套（`Discovery.ReadController`），
  删除 `Profile.CurrentSecret`；`Endpoint` 复用同一次读出的密钥，不再重开配置文件。
- **评审 §10 的测试缺口**：新增 G2e×6（含「名单已删除时 Apply 失败且不得 Save / Detect」
  的离线端到端断言）与 R4-3/4/5×3；自检 145 → **154 项**
  （通用性 114 + 控制接口安全 31 + 流量对账 9）。
- **可观测性与边界**：通道缓存真改绑时记一条脱敏 `BIND` 日志；名单写盘失败不再把
  内存名单对齐到未落盘的新名单；双开占用不计补回连败；还原确认框对 `.meta`
  增加可读性检查，与 `RollbackCore` 分支一致。
- **说明文件**：补回「切换客户端后等几秒再保存」与 Detect 5 秒缓存边界的提示——
  一次保存链路已锁定路径，但 `--raw` / `--diag` 与看守探测仍走缓存，不能无条件承诺
  「不会再连错」。
- 逐条处置与证据见本地交付档「收尾核对清单」（内部核对材料，不随公开仓库发布）。第三方评审报告原件保持原样，未改写其结论。

## v1.3.1 — 2026-11-10（启动自检更新 + 分流异常口径修复；已发布 Release）

只修 bug 加一个小的提示能力，按版本号规则升修订号。v1.3.0 未单独发布，其修复全部包含在本版。

- **启动即自检更新**：原来只在用户点开面板时才查版本，`--tray` 后台启动 / 一直收在托盘
  就一次都不查，查到了也只在窗口里闪一下。现在托盘图标与气泡委托就绪后立刻排进消息队列
  自查一次（用 `BeginInvoke` 保证网络回调回到 UI 线程），到检查间隔才发那个 GET。
  查到新版本会弹**系统托盘通知**（8 秒，点通知打开面板），同时把版本号写成
  「v1.3.1 → v1.3.2 去下载」；窗口没打开也看得见。
- **不必「想起来」才想起来**：成功查到的远端版本和 Release 地址写进 `settings.json`
  （`latestVersion` / `latestUrl`）。24 小时节流期间即使不再联网，每次启动仍用缓存再提醒一次；
  同一个版本每次运行只提醒一次，升级后自动不再提示。
- **失败重试缩短**：上次没真问到（没网 / 被挡）时 4 小时后重试，不再让一次离线拖成整天。
  `updateLastOk` 记结果；依然只发一个 GET、不带任何本机信息，失败一律静默。
- **完全接管下让这个 GET 出得去**：没勾的进程一律落到 `MATCH,DIRECT`，本程序自己的
  更新请求会被直连挡在墙内。现在只在 `updateCheck` 开启时派生放行 `proxypicker.exe`；
  关掉开关规则自动消失，不多开一个口子。
- **修掉「分流异常」两类假警报**（实机 2026-11-10 取 /rules 与 /connections 证实）：
  ① 对账的「预期」原来只拿界面勾选名单，而内核实际生效的是「勾选 + 8 条派生规则」，
     于是程序自己放行的 `codex.exe` 被报成「没勾却走代理」。现在用真正下发的名单做预期。
  ② mihomo 不给已建立的连接重新匹配规则，浏览器里 11:18 / 12:37 建立、命中当时
     `MATCH,DIRECT` 的长连接一直挂着，被算成「勾了却多数直连」。现在以「最近一次推送成功」
     （没推送过则取进程启动时间）为基线，早于它的连接只计网速、不参与对账，
     诊断里写明排除了几条。
- **自检**：新增 `Traffic.SelfTest()` 9 项（时间解析 / 旧连接边界 / 派生预期 / 空样本）；
  通用性 104 + 控制接口安全 20 + 流量对账 9 = **133 项全过**。编译 0 警告 0 错误。
- **文案**：异常明细弹窗改称「与生效规则不一致」并写明两条排除口径；
  帮助面板与两份使用说明补上启动自检更新的说明与关闭方法。

## v1.3.0 — 2026-11-10（一次性补齐全部遗留问题；未单独发布，改动并入 v1.3.1）

新增功能 + 规则生成逻辑有变，按版本号规则升次版本。v1.2.5 未单独发布，其修复全部包含在本版。

- **手动还原不再被看守撤销（P0）**：托盘「还原上次保存前的配置」原来写一份空名单文件，
  而 v1.2.5 起用「名单文件是否存在」判断用户是否表达过接管意图 —— 两者撞上后，
  还原完 30–90 秒看守会按「用户要全部直连」重新推回 `MATCH,DIRECT`。
  现在还原成功即删除名单文件、清理名单缓存，`AfterRollback` 同时作废在途看守任务，
  `RepairAsync` 在真正推送前再复核一次意图；`--apply` 在没有名单文件时明确拒绝，
  不再凭空创建「空白名单接管」。删除失败会给出部分成功提示，不静默吞掉。
- **备份按客户端来源校验（P1）**：`BackupOnce` 为每份备份写同名 `.meta` 记录来源配置路径，
  轮转时一起走；`RollbackCore` 推备份前核对，来源不符就拒绝，避免把 A 客户端的订阅推给 B。
  旧版备份没有标记时放行但明确警告，不会让还原功能失效。不能用 YAML 哈希代替来源：
  正常订阅更新也会改哈希。
- **原值快照不再跨会话 / 跨客户端过期（P1）**：`find-process-mode` / IPv6 的原值绑定当前
  客户端配置路径，换配置自动重捕；退出与托盘还原成功后清空，下次重新捕获。
  `find-process-mode` 改为优先读磁盘订阅（本工具从不写它），避免把工具自己写进去的
  `always` 当成用户基线 —— 那会让 v1.2.3 修掉的「always 永久残留」回归。
  异常退出时快照保留，但下次使用前必须验证归属。
- **订阅兼容模式不再误删段首 MATCH（外部评审 #4）**：程序每次都从干净磁盘订阅重新生成，
  段首 `MATCH,DIRECT` 只可能是用户 / 订阅自己写的。旧逻辑把它删掉再补到规则末尾，
  会把「原本全部直连」改成后面的 DOMAIN 规则先生效。现在只有完全接管模式才清理段首兜底；
  自检 J 用例同步更正（它原先锁的是错误假设）。
- **找不到的软件有补救入口**：「全部」标签显示总数；帮助面板写明三条出路
  （切「全部」/ 搜索 / 托盘菜单「手动添加软件…」）。手选的 exe 存进 `settings.json`
  的 `custom`，刷新列表不会消失，默认进「常用」页并在副标题标「手工添加」。
  规则只按进程名匹配，不会顺带代理整个安装目录；路径仅用于显示。
- **补上 v1.2.5 漏掉的开关读写**：`loginWindowProxy` 有字段却没进 settings.json 的
  序列化 / 反序列化，用户设成 false 根本不生效。现在可真正关闭登录窗口例外。
- **文档与托盘文案**：还原确认框写明「同时清除接管状态」；成功时展示旧版备份警告与
  删除失败提示，不再一律弹固定成功文案。
- **自检**：新增 G1 / G2 / G3 / G4 共 9 项回归；通用性 104 项 + 控制接口安全 20 项
  = **124 项全过**。编译 0 警告 0 错误。
- **没有改的**：F3（客户端切全局 / 规则模式）现有代码已经在看守里提示「按软件分流不生效」，
  且不该擅自把用户切的 Global 改回 Rule；F7 / F8 无具体复现步骤与代码证据，
  按停止线不再主动投入。

## v1.2.5 — 2026-11-10（外部评审复核 + 用户实机反馈修复；未单独发布，改动并入 v1.3.1）

- **strict 不再被当成「进程识别关闭」（F1，本轮最严重）**：`MainForm` / `Guard` / `Profile`
  三处把「不是 always」一律判成没开进程识别。mihomo 的 `strict` 是默认值且段首 PROCESS 规则
  正常生效，只有 `off` 才是真的关闭。默认 Clash Verge Rev 下看守原本会直接 return，
  订阅更新后规则补不回来 —— 这是「自动补回」这条核心承诺的失守。
- **空名单（全部直连）纳入看守与退出还原（F2）**：删掉 `exes.Count == 0` 的提前返回，
  改用「名单文件是否存在」区分「从没表达过意图」与「明确要全部直连」；
  `ShouldRestore` 认段首 `MATCH,DIRECT`，新增自检 N7b / N7c 锁住两种情形。
- **登录窗口例外（用户实机：开着本软件 ChatGPT 登不上、关掉就好）**：ChatGPT 桌面版这类
  MSIX 应用把 OAuth / 人机验证放进共享的 `msedgewebview2.exe`，没勾就被 `MATCH,DIRECT` 判直连。
  现在「完全接管 + 用户确实勾了软件」时把它作为派生规则一并放行：不写进名单、取消全部勾选即消失；
  可在 `settings.json` 把 `loginWindowProxy` 设为 false 关闭，或切「订阅兼容」模式。
- **分流异常明细能看全**：摘要第二行不再塞前两个名字加「等」，改成可点击入口；
  点开逐条列出所有异常软件的预期 / 实测 / 原因 / 下一步，可 Ctrl+C 复制；帮助面板同步改为最多显示 3 条。
- **保存状态三态（F4）**：`ApplyOutcome` 新增 `Pushed`，推送成功即同步内存名单，
  避免回读校验失败后看守拿旧名单把刚取消勾选的软件补回来。
- **带 Secret 的 HTTP 控制口（F6）**：mihomo 把 `/version` 放在鉴权组内，无密钥必返 401。
  现在只对「来自同一份客户端配置」的本机地址带该配置的 Secret 重试；猜出来的候选端口一律不带密钥，
  重试后仍必须通过响应体校验确认监听者确实是 mihomo。
- **文档口径**：清掉 v1.1.0–v1.2.4 标题里过时的「未推送 / 未发 Release」；
  更正 v1.2.4 里「尾部 MATCH 每次保存累加」的误报。
- **自检**：新增 N7b / N7c（空名单还原）、F1-a / F1-b（strict 与 off 判据）四项回归；
  Discovery 95 项 + Mihomo 20 项 = **115 项全过**。

## v1.2.4 — 2026-11-09（修复两轮 60 视角审计发现的两个空名单缺陷）

只修 bug，未动功能与规则生成逻辑。

- **空名单 + 完全接管的直连兜底位置（🔴）**：一个都没勾时语义是「全部流量直连」，
  但兜底 `MATCH,DIRECT` 之前被追加到规则段**尾部**，导致：
  - 订阅规则仍排在前面先匹配，违背「全部直连」语义；
  - 首次保存后回读校验要求首条是 MATCH，实际首条仍是订阅规则 → 误报「空名单下缺少直连兜底」。
  修复：把兜底改到规则段**首**（`Insert(0)`），短路订阅规则，语义与回读校验一起对齐。
  > 更正：早期审查报告说「尾部 MATCH 每次保存累加一条」是**误报**。程序每次都从
  > 未被本工具改过的磁盘订阅文件重新生成，结果只推给内核、不回写磁盘，没有累加机会。
- **回归测试**：新增 N15b 四项（首条是 MATCH / 只一条 MATCH / 订阅规则被短路 / 幂等），
  锁进 `--selftest`。自检 87 → 91 项，合计 91 + 20 = 111 项全过。

## v1.2.3 — 2026-11-09（按独立审查逐条修复）

本轮主要是修复与边界收紧，另外新增「多客户端自动选择运行中的那一个」。

- **不再误删用户规则（P0）**：删除了按「段首连续 + 策略 PP-FIXED」猜旧块的逻辑。
  现在只删带完整 `# PP-BEGIN / # PP-END` 标记的块；孤立标记只清理紧邻的自家规则，
  用户写的 `# PP-BEGIN note` 和手写 PP-FIXED 规则都原样保留。
- **退出还原（P0）**：不再只看内核第一条规则；任意位置存在自家规则就还原；
  `ReadRules` 返回「读成功/失败」，读失败按「有」处理，不再静默跳过。
  退出还原移到后台执行，保存中退出最多等 30 秒而不是直接放弃并强杀。
- **find-process-mode 恢复**：首次保存前记下客户端原值，退出时恢复；
  原本没有这一行就删掉，不再永久留下 `always`。
- **目录规则边界（P0）**：`C:\Program Files\bin`、`C:\Users\Public` 这类
  公共容器子目录不再当软件根；`D:\Tools\Users` 不再被误判为公共容器。
  `ExeCount` 缓存改为保存真实计数，5 分钟内目录膨胀也不会绕过 60 个上限。
- **不再写全局 `node.exe`（P0）**：node / python / java / powershell 等共用运行时
  作为 helper 时不写裸进程名，只由目录整树规则覆盖。
- **名单坏行拦截（P1）**：解析不了的行不再跳过继续保存，而是中止并报出行号；
  两字段的旧写法 `PROCESS-NAME,chrome.exe` 仍按 PP-FIXED 兼容。
- **降级判据（P1）**：只有内核 400 且明确拒绝 `PROCESS-PATH-REGEX` 才降级；
  超时 / 401 / 网络中断不再把目录规则从名单里删掉，也不再谎报「内核不支持」。
- **只保存用户勾选项**：helper / 目录规则标记为派生，不写回名单；
  取消勾选主软件后不会残留一条 helper 继续代理。
- **手改策略不丢**：名单里写成 `🚀 节点选择` 等组名的条目，界面显示为勾选，
  保存时原样保留，不再被改回 PP-FIXED。
- **可诊断性**：摘要卡直接显示异常软件名；帮助面板第一行列出 exe、预期/实际、
  原因和下一步；`Guard` 缺项仍只有数量的问题保留待后续。
- **隐私**：`--scan` 补上脱敏；`--api/--raw` 里的 host / sniffHost 域名打码；
  非 GET 的 `--raw` 必须加 `--yes`；`--Apply` 之类的大小写混写不再误开 GUI。
- **升级清理**：新增 `--cleanlegacy`，检测并（备份后）清理 v1.0/v1.1 写进
  Clash Verge profile 的 Rules / Groups / Merge 扩展。
- **DPI**：处理 `WM_DPICHANGED`，跨屏后重建字体与尺寸。
- **多客户端自动选择**：不再按目录顺序拿第一份配置。收集所有有运行期配置的客户端，
  按「内核命令行指向 > 客户端进程 > 控制端口 > 配置更新时间」打分；
  `--diag` 新增候选表、得分、选择依据与多客户端提醒；
  检测到多个客户端时主界面也会弹一次提醒（同一文案不重复弹），
  没开的客户端端口探测结果缓存 30 秒，刷新不再逐个白等超时。
- **自检**：新增用户规则保留、孤立标记幂等、公共容器边界、退出还原决策、
  手改策略保留、helper 派生标记等用例；87 + 20 = 107 项全过。
- **诊断文件脱敏补漏（第四轮自查）**：`--audit` 此前没脱敏，而文档承诺它可以放心贴给
  别人——它带的「最近动作」里可能有异常消息，异常消息常含本机路径。现在
  `--list` / `--audit` / `--pipes` 全部脱敏；动作账本 `actions.log` 落盘前也过脱敏器。
- **`--pipes` 只列内核相关管道**：原来把系统里 609 个命名管道全列出来（含 AppContainer
  的 SID、显卡 GUID），噪音大还带机器标识；现在只剩 mihomo / clash 系那几个，
  且名字末尾的实例标识打码。
- **版本号豁免收紧**：IPv4 打码原来按「整行含版本字样」放行，将来日志里写一句
  「ProxyPicker 已连上 45.33.12.7」就会漏出真实 IP；现在只豁免「紧跟在 ProxyPicker
  后面的那个版本号位置」。
- **`--apply` 少写 `--yes`**：以前被通用参数校验先拦下，脚本拿不到结果文件；现在会写
  一个 `ok=False` 的结果文件并返回退出码 1。

## v1.2.1 — 2026-11-09（目录覆盖 / 任务栏图标 / 曲线卡顿）

这一版解决的是「换个人、换台电脑就不好使」的根本问题，而不是再补一个文件名。

- **按安装目录整体覆盖（核心变化）**：以前是枚举「同目录、两层以内、最多 8 个」正在运行的
  辅助进程，本质是在追厂商的命名。现在勾一个软件，就为它自己的安装目录生成一条
  `PROCESS-PATH-REGEX`：目录里现在和以后新增的 exe 全部包含，辅助进程没启动、
  藏在更深层、软件更新后多出新程序，都不需要再改代码。
  安全边界：只认软件自己的目录，`Program Files` / `AppData` / 桌面 / 下载这类公共容器
  一律不生成规则；目录内 exe 超过 60 个视为工具箱目录跳过；路径含逗号/引号直接放弃。
  兼容边界：内核非 meta 或低于 1.16 不生成；万一推送被拒，自动退回「只按进程名」再推一次
  并在提示里说明，绝不因为这条增强功能让用户保存失败。
- **任务栏图标**：无边框窗口只设 `Form.Icon` 时，任务栏按钮会是空白格。改为句柄创建后
  显式发 `WM_SETICON`（ICON_SMALL + ICON_BIG），图标帧按 DPI 挑选。
- **走势图不再抖**：横轴固定 1 秒/格、纵轴固定对数刻度（0–16 MiB/s），历史点不参与任何
  二次归一化，只有最新一段做垂直插值；时间轴跟真实时间连续推进，去掉了「不超过最后样本
  +1 秒」的冻结逻辑（回包慢半拍时曲线会先冻住再跳一格，这才是「一卡一卡」的来源）；
  定时器回到 16ms 并 `timeBeginPeriod(1)`，消掉 WM_TIMER 15.6ms 粒度造成的忽快忽慢。
- 自检新增 13 条（软件根识别、容器拒绝、正则锚定与转义、逗号拒绝、内联生成顺序、
  两遍逐字节幂等、兼容模式插入位置），合计 66 + 20 = 86 项全通过。

## v1.2.0 — 2026-11-09（体验与残留问题修复）

这一版针对用户实测反馈的四类问题，真正动的是行为而不是文案：

- **走势图不再一顿一跳（重写）**：旧实现是「数组整体左移 + 相位归零」，每个采样周期
  会多挪一格，肉眼就是走一下、往前一窜；断采超过 4 秒还会 `Clear()`，于是整条曲线消失。
  现在横坐标完全由样本时间戳算（`x = 右边缘 − (axis − at[i]) × 像素/毫秒`），
  断采时把时间轴冻在「最后一个样本 + 一个周期」，恢复时接着走，不再清空。
- **关闭窗口 = 真的退出，并撤掉内核里的规则**：以前点「×」只是 `Hide()`，
  进程留在后台、托盘图标又可能被 Windows 折叠，用户看到的就是「我明明关了它还在跑」。
  现在「×」= 退出（先还原内核配置再结束进程），「—」才是收进托盘继续看守。
  退出路径加了兜底 `Environment.Exit`，不会留下看不见的残留实例。
- **托盘图标在 explorer 重启后能自己回来**：新增 `TaskbarCreated` 监听，
  explorer 崩溃/更新后重新注册图标；以前重启资源管理器图标就永久消失。
- **Antigravity 登录失败的真正原因**：它调用 Google OAuth 的是
  `resources\bin\language_server.exe`，不在主 exe 同目录，旧逻辑只做「同目录关联」，
  于是这个进程落到 `MATCH,DIRECT` 直连 —— 实测日志里全是
  `Post "https://oauth2.googleapis.com/token": EOF`。
  现在按「安装根目录往下两层」收集辅助进程（`TreePeers`），勾 Antigravity 会把
  `language_server.exe` 一起写进规则。`--scan` 输出也带上了这一列。
- **换台电脑识别不到客户端**：新增「读内核进程命令行」兜底（`-d` / `--directory` /
  `-f` / `--config`，含等号写法），并补了 clash / mihomo / 各客户端在
  `%APPDATA%`、`%LOCALAPPDATA%`、用户目录下的常见位置。
  绿色版、装在自定义目录的客户端靠这条才能被找到。
- 使用说明同步：退出会发生什么、彻底删干净的步骤、多客户端只留一个在运行。

## v1.1.2 — 2026-11-09（多客户端基线提示）

针对第 8 轮评审里唯一还开放的一条（A3 多客户端基线错配）做的提示级修复，
不做自动切换——判断信号不可靠，猜错比不提示更麻烦：

- **`--diag` 增加「其他客户端」一行**：除当前选中的配置目录外，还扫描其余客户端目录，
  只有真的放着运行期配置（能通过 `LooksLikeConfig`）才算一个，空目录不误报；
  发现后追加一句提示「保存前请只留一个客户端在运行」。
- **使用说明补一条**：装了多个 Clash 系客户端时只留一个在运行，并说明为什么
  （按磁盘配置插规则、推给正在跑的内核，可能「读的是 A、连的是 B」）。
- 诊断输出仍走 `Core.Redactor`，路径里的用户名不会外泄。
- 自检项数不变（73 项），未改动规则生成逻辑。

## v1.1.1 — 2026-11-09（第 7 轮独立复审修复）

第 7 轮复审（本地证据档 T10-review/raw/r7，不随公开仓库发布）列出 P1=2、P2=1、P3=5，全部逐条处理：

- **用户规则不再被猜删（P1，R7-1 / R7-2）**：旧块清理只认「段首连续且策略为 `PP-FIXED`」的
  无标记 `PROCESS-NAME` 行；取消「策略与自动选中的主组相同」这个判据——用户手写规则完全
  可能指向同一个组，旧判据会静默删用户规则，且第二遍生成时不幂等。新增 6 条自检：
  同策略用户规则两种模式都保留、段首 `MATCH,DIRECT` + 用户规则两遍生成逐字节相同。
- **命令行出口全部脱敏（P2+P3，R7-4 / R7-5）**：`--diag` / `--api` / `--raw` 输出统一过
  `Core.Redactor`，新增 JSON 响应 `"id"` 字段（UUID / 长 hex）打码；使用说明同步注明
  `--api` / `--raw` 仍可能带节点名与访问域名，别公开贴。
- **托盘「还原」加锁（P3，R7-3）**：与保存共用 `Local\ProxyPicker.Apply` 互斥锁，
  并发时提示稍后再试，不再可能互相覆盖。
- **推送超时收敛（P3，R7-8）**：`PushConfig` 默认超时 90 秒 → 15 秒，内核无响应时
  界面不再长卡。
- **名单解析不再静默吞行（P3，R7-6）**：`payload:` 列表里无法解析的行会计数，
  `--audit` 报「N 行无法解析，已跳过」。
- 文档口径与实现对齐（P3，R7-7）：自检扩为通用性 53 项 + 控制接口安全 20 项（共 73 项）；
  版本号升 1.1.1。

## v1.1.0 — 2026-11-09（已打包）

按六轮独立评审意见做的有边界修复 + 之前发现的真实 bug，不引入驱动、不重做架构。

- **Antigravity 登录失败（真实 bug）**：Electron 类软件的认证/更新连接常由同目录 helper 发起，
  只写主 exe 会让它们落到 `MATCH,DIRECT`。现在勾一个软件会把同目录辅助进程一起写进规则块；
  同时清掉排在短路规则之后、永远命不中的旧 `RULE-SET,pp-whitelist`。
- **规则块只删自己的**：新增 `# PP-BEGIN` / `# PP-END` 标记 + 旧版兼容识别（含引号、注释间隔、
  空行），用户手写在段首的 `PROCESS-NAME` 一律原样保留；切回订阅兼容不再残留提前的 `MATCH,DIRECT`。
- **生效判定说真话**：回读会核对规则条数、exe、策略、空名单兜底、`mode` 与 `find-process-mode`；
  全局模式 / 关掉进程识别时界面明确警告，不再显示「已生效」；模式切换未保存前看守不自动推送。
- **写入更安全**：先推内核、成功后再原子写名单；读取失败区分「真空名单」并禁止应用；
  命令行与界面共用跨进程锁；`--apply` 需 `--yes` 确认且失败返回非 0。
- **控制面收敛**：身份校验异常不回退 HTTP、请求已写出不重放、管道信任缓存绑定管道名并 60 秒过期、
  多内核管道无法确认所属实例时失败关闭、3xx 判失败、401/403 自动重读 Secret、写读共用一个总时限与 16 MiB 上限。
- **隐私与可用性**：脱敏下沉为共用模块（面板 / 托盘 / 崩溃日志统一）；托盘「全部设为直连」直接保存、
  新增「还原上次保存前的配置」；诊断放后台执行；搜索框可输入空格；扫描补 32 位卸载表与 >4096 进程扩容。
- **工程一致性**：名单固定放本程序目录并兼容旧位置迁移；发布仓镜像与源码 23 份文件逐字节一致且独立编译通过；
  三处说明把新机器默认改为「代理白名单」；`--apply` 与命令行用法写进文档；csproj 版本号升 1.1.0。
- **签名与基准**：exe 带 SHA-256 Authenticode 自签名（自签名不消除 SmartScreen，证书指纹见 README）；
  完成 `find-process-mode: always` vs `strict` 本机对照基准，测完已恢复 `always`。

以下为此前一轮（同一版本内）已完成的改造：


- **修切换排序报错**：菜单关闭时过早销毁自身导致 `ObjectDisposedException`，改为延后释放；排序与右键菜单都覆盖。
- **控制接口安全**：HTTP 只发给 `127.0.0.1` / `localhost` / `::1`，先无密钥探测 `/version` 确认是 mihomo 再发 Bearer；
  命名管道先读服务端 PID，用进程快照 + Windows 服务表核实是本机 Clash/mihomo 实例，任何一步不符都不发密钥。
- **新用户默认代理白名单**：只有点名的软件走代理、其余直连；已有 `settings.json`（含缺 `mode` 字段的老配置）保持原模式，绝不悄悄覆盖。
  界面名称改为「代理白名单 / 订阅兼容」。
- **实际出口与预期出口分离**：流量与出口一律以 mihomo 的 `chains` 为准，勾选只算预期；
  两者不一致在摘要卡提示，并在诊断里逐条列出「预期 / 实际 / 判定」。
- **IPv6 不再越权**：默认完全不写 `ipv6`（Clash Verge 已把它列为应用设置接管字段，外部写会被丢弃并弹警告）；
  帮助面板里提供可选「IPv6 防泄漏」，开启前记录内核原值，关闭后停止注入、恢复无干预状态。
- **诊断一键脱敏**：复制诊断时自动打码本机用户名、路径、节点名、订阅链接、管道实例 ID 和非回环 IP；完整版仍可用 `--diag` 导出。
- **软件识别边界**：扫描器保留每个 exe 的全部完整路径；同名不同路径（真机实测 `node.exe` 有 4 处）在列表副标题提示、右键可逐条查看/复制；同目录辅助进程（Electron helper 等）提示并可一键一起勾上。新增只读 `--scan <输出.txt>` 排查命令。
- **文档**：修正「不写注册表」（开机自启会写当前用户 Run 项）、IPv6 与默认模式说明，补充无代码签名时的可复现构建与哈希核对方法。

**上一轮验证**：自检 27/27 + 20/20；两种模式 dryrun 与 T02 基线逐字节一致，输出无 `ipv6` 注入；
真机 `--scan` 检出同名冲突 2 个、带同目录辅助进程 20 个；诊断脱敏 6 项全部通过；出口核对逐条显示「预期 / 实际 / 正常」。

**v1.1.0 第二轮复审修订**：三位独立复审员分区重审，找出 26 条「以为修好其实没修透」或新引入的问题，
逐条修正（详见本地证据档 T12-review/README.md，不随公开仓库发布）。要点：取消按「策略统一 + 紧跟 MATCH」猜旧块的删法，
用户手写多条规则不再被误删；标记残缺仍幂等；辅助进程过滤掉基础设施/噪声名；`Guard.Judge` 不再被旧
provider 短路；`Apply` 回读补上规则类型与 MATCH 顺序；管道写到一半失败不再用 HTTP 重放；脱敏器修好
版本号/用户名边界/管道实例覆盖；诊断文本与主判定共用同一套出口结论；`.err` 也脱敏；未知开关与
`--apply --yes` 参数形式收紧；托盘「全部直连」与「还原后刷新」修好；模式切换标记保持到保存成功；
备份不再存明文控制密钥；帮助文案、分享模板、使用说明、README 截图注释与新版本一致。

**v1.1.0 最终验证（复审后）**：主工程与发布仓镜像各自编译 0 警告 0 错误；源码 / 镜像 23 份文件
SHA-256 逐一一致；自检 **47/47 + 20/20 = 67/67**；复审回归全过（用户多条规则两种模式均保留、
标记残缺幂等、旧版无标记配置连续生成 3 次幂等、脱敏 5 项、CLI 边界 4 项）；
`--scan` 真机检出同名冲突 3 个、同目录相关进程 14 个。

## v1.0.2 — 2026-11-08

重做摘要卡的动画节奏，修「走一下、卡一下」，不只是修静止。

- 流量采样 2 秒 → 1 秒；刷新软件列表期间不再暂停采样。
- 摘要卡不再隔帧绘制；曲线、刷新图标、淡入和涟漪全部按秒表的实际经过时间计算。
- 上下行数字用 220ms 时间常数平滑到真实采样值，不再每两秒瞬间跳变。
- 折线最右端从旧高度平滑长到新高度；纵向比例也平滑变化，避免整幅图突然缩放。
- 采样迟到时曲线不再主动减速刹停；断采超过 4 秒才清空旧时间轴重新画。

**验证**：连续 180 帧（50ms 间隔，约 9 秒）静止帧 = 0；编译 0 警告 0 错误；
自检 23/23；两种模式的 dryrun 与 T02 基线逐字节一致。

## v1.0.1 — 2026-11-08

只修一个界面问题：摘要卡里的流量曲线「动一半就停住」。

**原因**
- 曲线推进量是按「定时器帧数」累加的（每帧 +0.016 秒）。Windows 的 16 ms 定时器
  在界面忙的时候会被合并、丢掉一部分 tick，于是相位永远追不上 2 秒的采样节奏：
  每次都只走半格就被新数据拽回起点，看起来就是动一下、停一下，甚至一直不动。
- 采样本身也会被「刷新中」挡住几秒，这期间相位已经跑满一格，彻底静止。

**改法**
- 推进量改成按秒表算（`Stopwatch`）：真实过去多少时间，线就挪多少距离，掉帧不再累积误差。
- 采样周期自适应（实测 1.2–3.0 秒，指数平滑）：下一个点到手时相位正好走满一格，
  数据左移一格与相位归零相互抵消，不跳格。
- 采样迟到时不硬停，按 0.35 倍速继续漂移；新点落地时端点放一圈涟漪（0.8 秒淡出），
  哪怕流量平稳也看得出「刚刷新过」。
- 走势图保留点数 42 → 30，一格从 4.7 px 变成 6.2 px，肉眼更容易看出在走。

**验证**：PrintWindow 连采 80 帧（间隔 50 ms），曲线区「零变化」帧数 = 0。
详见本地证据档 T07-anim/README.md（不随公开仓库发布）。

## v1.0.0 — 2026-11-08

第一个可对外分发的版本。

**分流**
- 按进程分流：勾选即走代理，规则以 `PROCESS-NAME` 插到内核 `rules:` 段首，`PUT /configs` 热推，不重启客户端
- 两种模式：「只改勾的」在段首插几行、订阅原规则照常生效；「完全接管」追加 `MATCH,DIRECT` 让订阅规则让位
- 新机器自动选保守模式（判据：有没有 `settings.json`），不会破坏别人订阅
- 保存时只重连「本次改动到的软件」，其他连接不断

**自愈**
- 每 30 秒对账一次（收进托盘也不停），规则被客户端重载冲掉就补回来
- 强制关闭内核 IPv6 并回读确认，防止 IPv6 从物理网卡直出泄漏真实 IP
- 每次补回 / 失败都记进 `%LOCALAPPDATA%\ProxyPicker\actions.log`

**界面**
- 自绘 WinForms：四标签（常用 / 已选 / 运行中 / 全部）、拖动排序、搜索、右键菜单
- 摘要卡显示两条通道实时速率、真实出口节点、规则条数
- 帮助面板、托盘常驻、开机自启、单实例唤醒

**其它**
- 单文件 net48，约 900 KB，零运行时依赖
- 七尺寸 32 位图标
- 只读自检：`--selftest`（23 项）、`--dryrun`、`--audit`、`--diag`
- 版本号显示 + 检查更新（只发一个 GET，查到新版只跳转网页，不自动替换）
