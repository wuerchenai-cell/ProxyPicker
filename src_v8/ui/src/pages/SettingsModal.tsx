import React, { useState } from 'react';
import {
  X, ShieldCheck, Cable, Radio, Check, Layers, Play, Trash2, Download, Upload,
  RotateCcw, FolderOpen, PictureInPicture2, AlertTriangle, Activity,
} from 'lucide-react';
import type {
  V7Preferences, V7StatusSnapshot, WorkspaceProfile, MigrationPreviewResult,
  TakeoverMode, ScopeMode, OperationResult,
} from '../types';

export type SettingsTab = 'service' | 'advanced' | 'workspaces' | 'migration';

interface SettingsModalProps {
  initialTab?: SettingsTab;
  prefs: V7Preferences;
  status: V7StatusSnapshot;
  workspaces: WorkspaceProfile[];
  migrationPreview: MigrationPreviewResult | null;
  hasPreviousSaved: boolean;
  onSelectTakeoverMode: (mode: TakeoverMode) => Promise<void>;
  onInstallService: () => Promise<void>;
  onUninstallService: () => Promise<void>;
  onRetryLeaseRestore: () => Promise<void>;
  onSavePrefs: (next: V7Preferences) => Promise<void>;
  onSaveWorkspace: (name: string, desc: string, scope: ScopeMode) => Promise<void>;
  onApplyWorkspace: (id: string, launchApps: boolean) => Promise<void>;
  onDeleteWorkspace: (id: string) => Promise<void>;
  onToggleMiniMonitor: () => Promise<void>;
  onExecuteMigration61: () => Promise<void>;
  onRestorePreviousSaved: () => Promise<void>;
  onExportBundle: (passphrase: string, includePwd: boolean) => Promise<OperationResult>;
  onImportBundle: (passphrase: string) => Promise<OperationResult>;
  onOpenConflicts: () => void;
  onOpenDataDir: () => void;
  onClose: () => void;
}

export const SettingsModal: React.FC<SettingsModalProps> = ({
  initialTab = 'service',
  prefs,
  status,
  workspaces,
  migrationPreview,
  hasPreviousSaved,
  onSelectTakeoverMode,
  onInstallService,
  onUninstallService,
  onRetryLeaseRestore,
  onSavePrefs,
  onSaveWorkspace,
  onApplyWorkspace,
  onDeleteWorkspace,
  onToggleMiniMonitor,
  onExecuteMigration61,
  onRestorePreviousSaved,
  onExportBundle,
  onImportBundle,
  onOpenConflicts,
  onOpenDataDir,
  onClose,
}) => {
  const [tab, setTab] = useState<SettingsTab>(initialTab);
  const [draft, setDraft] = useState<V7Preferences>({
    ...prefs,
    autoMonitorEnabled: prefs.autoMonitorEnabled ?? true,
    autoMonitorIntervalSeconds: prefs.autoMonitorIntervalSeconds ?? 20,
    delayTestTimeoutMs: prefs.delayTestTimeoutMs ?? 3500,
  });
  const [wsName, setWsName] = useState('');
  const [wsDesc, setWsDesc] = useState('');
  const [customRuleText, setCustomRuleText] = useState('');
  const [bundlePass, setBundlePass] = useState('');
  const [includeStaticPwd, setIncludeStaticPwd] = useState(true);
  const [busy, setBusy] = useState(false);

  const isOnline =
    status.phase === 'Connected' ||
    status.phase === 'PartiallyAvailable' ||
    status.phase === 'LimitedCoverage';

  const svc = status.serviceDetail;
  const serviceInstalled = svc?.installed ?? status.serviceInstalled;
  const serviceRunning = svc?.running ?? status.serviceRunning;
  const conflictCount = status.duplicateConflicts?.length ?? 0;

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal wide" role="dialog" aria-modal="true" aria-label="设置与服务管理">
        <div className="flex items-center justify-between mb-3">
          <h2 className="m-0 text-[19px] font-bold">设置与服务管理</h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" aria-label="关闭" onClick={onClose}>
            <X size={18} />
          </button>
        </div>

        <div className="flex items-center gap-1.5 mb-4 flex-wrap">
          {(
            [
              ['service', '接入与独立服务'],
              ['advanced', '自动换线与偏好'],
              ['workspaces', `工作区 (${workspaces.length})`],
              ['migration', '恢复与迁移'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              className={`pp8-pill ${tab === id ? 'active' : ''}`}
              onClick={() => setTab(id)}
            >
              {label}
            </button>
          ))}
        </div>

        {/* ===== 1. 接入方式与独立目录服务管理（彻底解耦便携目录占用） ===== */}
        {tab === 'service' && (
          <div className="flex flex-col gap-3">
            <p className="m-0 text-[13px] leading-relaxed" style={{ color: 'var(--txt)' }}>
              {isOnline
                ? '当前已连接；断开连接后可更换接入方式。'
                : '增强接管仅需授权部署一次后台服务，日常开关免重复管理员弹窗；服务本体独立部署在受控系统目录，不会锁定便携解压文件夹。'}
            </p>

            <div className="flex flex-col gap-2">
              {(
                [
                  ['CompatibleProxy', '系统代理 · 无需服务', '无需管理员权限，不安装系统服务；只覆盖遵循 Windows 系统代理的程序。', Cable],
                  ['EnhancedService', '增强接管 · TUN（推荐）', '经独立系统目录服务创建虚拟网卡，覆盖不遵守系统代理的桌面软件与终端工具。', ShieldCheck],
                  ['LocalInboundOnly', '仅本机端口监听', `仅监听 127.0.0.1:${draft.mixedPort} 本地端口，不修改系统代理或网卡。`, Radio],
                ] as const
              ).map(([m, title, desc, Icon]) => (
                <button
                  key={m}
                  disabled={isOnline && draft.preferredTakeover !== m}
                  className={`pp8-option ${draft.preferredTakeover === m ? 'active' : ''}`}
                  onClick={async () => {
                    if (draft.preferredTakeover === m) return;
                    setDraft({ ...draft, preferredTakeover: m });
                    await onSelectTakeoverMode(m);
                  }}
                >
                  <Icon size={18} style={{ color: 'var(--brand)', flexShrink: 0 }} />
                  <div className="flex-1 min-w-0">
                    <div className="text-[14px] font-semibold">{title}</div>
                    <div className="text-[12px] mt-0.5" style={{ color: 'var(--txt)' }}>{desc}</div>
                  </div>
                  {draft.preferredTakeover === m && <Check size={16} />}
                </button>
              ))}
            </div>

            {/* 独立受控目录服务生命周期卡片 */}
            <div className="rounded-xl border p-4 flex flex-col gap-2.5" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
              <div className="flex items-start justify-between gap-3 flex-wrap">
                <div className="min-w-0 flex-1">
                  <div className="text-[14px] font-bold flex items-center gap-2 flex-wrap">
                    <span>Windows 受控网络服务（ProxyPickerNetworkService）</span>
                    <span className={`pp8-chip ${serviceRunning ? 'ok' : serviceInstalled ? 'warn' : ''}`}>
                      {svc?.serviceStatusText || (serviceRunning ? '运行中' : serviceInstalled ? '已安装未运行' : '未安装')}
                    </span>
                  </div>
                  <div className="text-[12px] mt-1 font-mono break-all" style={{ color: 'var(--txt)' }}>
                    托管目录：{svc?.expectedManagedDir || '%ProgramData%\\ProxyPicker\\Service'}
                  </div>
                  {svc?.registeredBinaryPath && (
                    <div className="text-[12px] mt-0.5 font-mono break-all" style={{ color: 'var(--txt)' }}>
                      当前注册路径：{svc.registeredBinaryPath}
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-2 shrink-0 flex-wrap">
                  {(!serviceInstalled || !serviceRunning || svc?.isLegacyPortablePath || svc?.serviceBinaryOutdated || svc?.mihomoHashMismatch) && (
                    <button
                      className="pp8-btn pp8-btn-primary py-1.5 px-3 min-h-[34px] text-[13px]"
                      disabled={busy}
                      onClick={async () => {
                        setBusy(true);
                        try { await onInstallService(); } finally { setBusy(false); }
                      }}
                    >
                      {svc?.isLegacyPortablePath
                        ? '迁移部署到独立目录'
                        : (svc?.serviceBinaryOutdated || svc?.mihomoHashMismatch)
                          ? '同步更新受控服务'
                          : serviceInstalled
                            ? '重新部署并启动'
                            : '安装并启动服务'}
                    </button>
                  )}
                  {(serviceInstalled || svc?.canUninstall) && (
                    <button
                      className="pp8-btn pp8-btn-outline py-1.5 px-3 min-h-[34px] text-[13px]"
                      style={{ color: 'var(--danger)' }}
                      disabled={busy}
                      onClick={async () => {
                        setBusy(true);
                        try { await onUninstallService(); } finally { setBusy(false); }
                      }}
                    >
                      <Trash2 size={14} />
                      停止并卸载服务
                    </button>
                  )}
                </div>
              </div>

              {svc?.isLegacyPortablePath && (
                <div className="pp8-callout warn">
                  检测到旧版服务直接指向便携目录，会导致该文件夹被系统占用无法删除。点「迁移部署到独立目录」或「停止并卸载服务」即可立即解除占用。
                </div>
              )}

              {(svc?.serviceBinaryOutdated || svc?.mihomoHashMismatch) && (
                <div className="pp8-callout warn">
                  {svc.outdatedSummary || '受控后台服务与当前客户端版本不一致，建议点击「同步更新受控服务」。'}
                </div>
              )}

              <div className="text-[12px] leading-relaxed" style={{ color: 'var(--txt)' }}>
                安全与目录解耦：安装时会先将服务程序及内置内核镜像复制到受控系统目录再注册，便携解压目录零服务占用，退出程序后可随时重命名、移动或删除。服务仅允许拉起同受控目录经 SHA-256 核验的内置 Mihomo，拒绝任意可执行路径与跨用户抢占。
              </div>
            </div>

            {status.hasPendingRestore && (
              <div className="pp8-callout warn justify-between items-center">
                <span>存在待确认的系统代理恢复记录（外部工具曾改动过系统代理）。</span>
                <button className="pp8-btn pp8-btn-outline py-1 px-3 min-h-[30px] text-[12.5px]" onClick={onRetryLeaseRestore}>
                  立即重试恢复
                </button>
              </div>
            )}

            <div className="flex items-center justify-between pt-2 border-t flex-wrap gap-2" style={{ borderColor: 'var(--soft)' }}>
              <button className="pp8-btn pp8-btn-outline py-1.5 px-3 min-h-[34px] text-[13px]" onClick={onToggleMiniMonitor}>
                <PictureInPicture2 size={14} /> 显示 / 隐藏悬浮监控小窗
              </button>
              <button className="pp8-btn pp8-btn-plain text-[13px]" onClick={onOpenDataDir}>
                <FolderOpen size={14} /> 打开数据目录
              </button>
            </div>
          </div>
        )}

        {/* ===== 2. 自动换线监测、端口与通用偏好 ===== */}
        {tab === 'advanced' && (
          <div className="flex flex-col gap-4">
            <div className="rounded-xl border p-3.5 flex flex-col gap-3" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2 font-bold text-[14px]">
                  <Activity size={16} style={{ color: 'var(--brand)' }} />
                  <span>后台自动换线监测器（LiveAutoSwitchMonitor）</span>
                </div>
                <span className={`pp8-chip ${status.autoMonitorRunning ? 'ok' : ''}`}>
                  {status.autoMonitorRunning ? `运行中 · 第 ${status.autoMonitorCycles ?? 0} 轮` : '连接后自动启动'}
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <label className="flex items-center gap-2 text-[13px] cursor-pointer sm:col-span-3">
                  <input
                    type="checkbox"
                    checked={draft.autoMonitorEnabled ?? true}
                    onChange={(e) => setDraft({ ...draft, autoMonitorEnabled: e.target.checked })}
                  />
                  <span>连接后自动运行后台故障与持续慢速监测（对允许自动换线的软件自主换线并记录撤销）</span>
                </label>
                <div>
                  <label className="block text-[12px] font-semibold mb-1">监测采样间隔（秒）</label>
                  <input
                    type="number"
                    min={5}
                    max={300}
                    className="pp8-input font-mono"
                    value={draft.autoMonitorIntervalSeconds ?? 20}
                    onChange={(e) => setDraft({ ...draft, autoMonitorIntervalSeconds: Math.max(5, Number(e.target.value) || 20) })}
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-semibold mb-1">测速超时（毫秒）</label>
                  <input
                    type="number"
                    min={1000}
                    max={15000}
                    className="pp8-input font-mono"
                    value={draft.delayTestTimeoutMs ?? 3500}
                    onChange={(e) => setDraft({ ...draft, delayTestTimeoutMs: Math.max(1000, Number(e.target.value) || 3500) })}
                  />
                </div>
                <div>
                  <label className="block text-[12px] font-semibold mb-1">延迟测速 URL</label>
                  <input
                    className="pp8-input font-mono text-[12.5px]"
                    value={draft.delayTestUrl}
                    onChange={(e) => setDraft({ ...draft, delayTestUrl: e.target.value })}
                  />
                </div>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <div>
                <label className="block text-[12px] font-semibold mb-1">本地混合端口</label>
                <input
                  type="number"
                  className="pp8-input font-mono"
                  value={draft.mixedPort}
                  onChange={(e) => setDraft({ ...draft, mixedPort: Number(e.target.value) || 7897 })}
                />
              </div>
              <div>
                <label className="block text-[12px] font-semibold mb-1">控制接口端口</label>
                <input
                  type="number"
                  className="pp8-input font-mono"
                  value={draft.controllerPort}
                  onChange={(e) => setDraft({ ...draft, controllerPort: Number(e.target.value) || 19090 })}
                />
              </div>
              <div>
                <label className="block text-[12px] font-semibold mb-1">探针起始端口</label>
                <input
                  type="number"
                  className="pp8-input font-mono"
                  value={draft.probePort}
                  onChange={(e) => setDraft({ ...draft, probePort: Number(e.target.value) || 17899 })}
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[13px]">
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={draft.closeToTray} onChange={(e) => setDraft({ ...draft, closeToTray: e.target.checked })} />
                关闭窗口时最小化到系统托盘
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={draft.privacyMaskIp} onChange={(e) => setDraft({ ...draft, privacyMaskIp: e.target.checked })} />
                默认打码隐藏出口与固定 IP
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={draft.launchAtStartup} onChange={(e) => setDraft({ ...draft, launchAtStartup: e.target.checked })} />
                随 Windows 登录静默自启
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={draft.autoConnectOnLaunch} onChange={(e) => setDraft({ ...draft, autoConnectOnLaunch: e.target.checked })} />
                启动后自动连接上次方案
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={draft.allowLan} onChange={(e) => setDraft({ ...draft, allowLan: e.target.checked })} />
                允许局域网设备共享代理端口
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={draft.ipv6} onChange={(e) => setDraft({ ...draft, ipv6: e.target.checked })} />
                启用 IPv6 代理转发
              </label>
              <label className="flex items-center gap-2 cursor-pointer sm:col-span-2">
                <input type="checkbox" checked={draft.meteredNetworkPauseProbe} onChange={(e) => setDraft({ ...draft, meteredNetworkPauseProbe: e.target.checked })} />
                计费流量网络下暂停主动吞吐对照探测（节省移动热点流量）
              </label>
            </div>

            <div>
              <label className="block text-[12.5px] font-semibold mb-1">独立自定义覆写规则（订阅更新不冲掉；按软件模式下自动隔离非直连规则）</label>
              <div className="flex gap-2 mb-2">
                <input
                  value={customRuleText}
                  onChange={(e) => setCustomRuleText(e.target.value)}
                  placeholder="例如 DOMAIN-SUFFIX,internal.corp,DIRECT"
                  className="pp8-input font-mono text-[12.5px]"
                />
                <button
                  className="pp8-btn pp8-btn-outline shrink-0"
                  disabled={!customRuleText.trim()}
                  onClick={() => {
                    setDraft({
                      ...draft,
                      customRules: [...draft.customRules, { id: `cr_${Date.now()}`, ruleExpression: customRuleText.trim(), note: '', enabled: true }],
                    });
                    setCustomRuleText('');
                  }}
                >
                  添加
                </button>
              </div>
              {draft.customRules.length > 0 && (
                <div className="flex flex-col gap-1 max-h-[110px] overflow-y-auto">
                  {draft.customRules.map((cr) => (
                    <div key={cr.id} className="px-2.5 py-1.5 rounded-lg flex items-center justify-between text-[12px] font-mono" style={{ background: 'var(--light)' }}>
                      <span className="truncate">{cr.ruleExpression}</span>
                      <button
                        className="pp8-btn pp8-btn-plain p-1 min-h-[24px]"
                        style={{ color: 'var(--danger)' }}
                        onClick={() => setDraft({ ...draft, customRules: draft.customRules.filter((x) => x.id !== cr.id) })}
                      >
                        <Trash2 size={13} />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t" style={{ borderColor: 'var(--soft)' }}>
              <button className="pp8-btn pp8-btn-plain" onClick={onClose}>取消</button>
              <button
                className="pp8-btn pp8-btn-primary"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try { await onSavePrefs(draft); onClose(); } finally { setBusy(false); }
                }}
              >
                {busy ? '应用中…' : '保存并应用设置'}
              </button>
            </div>
          </div>
        )}

        {/* ===== 3. 命名工作区与按序联动启动 ===== */}
        {tab === 'workspaces' && (
          <div className="flex flex-col gap-4">
            <p className="m-0 text-[13px]" style={{ color: 'var(--txt)' }}>
              将当前「软件 → 订阅与策略」组合保存为命名工作区（如：日常开工、远程协作、夜间大文件），随时一键切换并可在网络就绪后按序拉起对应软件。
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-[1fr_1fr_auto] gap-2">
              <input value={wsName} onChange={(e) => setWsName(e.target.value)} placeholder="工作区名称" className="pp8-input" />
              <input value={wsDesc} onChange={(e) => setWsDesc(e.target.value)} placeholder="说明（选填）" className="pp8-input" />
              <button
                className="pp8-btn pp8-btn-primary"
                disabled={!wsName.trim()}
                onClick={async () => {
                  await onSaveWorkspace(wsName.trim(), wsDesc.trim(), prefs.scopeMode);
                  setWsName('');
                  setWsDesc('');
                }}
              >
                保存当前组合
              </button>
            </div>

            <div className="flex flex-col divide-y rounded-xl border overflow-hidden" style={{ borderColor: 'var(--line)' }}>
              {workspaces.length === 0 ? (
                <div className="py-8 text-center text-[13px]" style={{ color: 'var(--txt)' }}>还没有保存过命名工作区。</div>
              ) : (
                workspaces.map((ws) => (
                  <div key={ws.id} className="px-4 py-3 flex items-center justify-between gap-2 flex-wrap">
                    <div className="min-w-0">
                      <div className="text-[14px] font-bold flex items-center gap-2">
                        <Layers size={14} style={{ color: 'var(--brand)' }} />
                        <span>{ws.name}</span>
                      </div>
                      <div className="text-[12px]" style={{ color: 'var(--txt)' }}>
                        含 {Object.keys(ws.appToRouteMap).length} 款软件分配{ws.description ? ` · ${ws.description}` : ''}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[30px] text-[12.5px]" onClick={() => onApplyWorkspace(ws.id, false)}>
                        切换方案
                      </button>
                      <button className="pp8-btn pp8-btn-primary py-1 px-2.5 min-h-[30px] text-[12.5px]" onClick={() => onApplyWorkspace(ws.id, true)}>
                        <Play size={12} /> 切换并启动
                      </button>
                      <button className="pp8-btn pp8-btn-plain p-1.5 min-h-[30px]" style={{ color: 'var(--danger)' }} onClick={() => onDeleteWorkspace(ws.id)}>
                        <Trash2 size={13} />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {/* ===== 4. 历史还原、重复冲突处理与跨设备加密迁移 ===== */}
        {tab === 'migration' && (
          <div className="flex flex-col gap-3.5">
            {conflictCount > 0 && (
              <div className="pp8-callout warn justify-between items-center">
                <span className="flex items-center gap-2">
                  <AlertTriangle size={16} />
                  检测到 {conflictCount} 款软件存在旧配置重复记录冲突，需要您选择保留项。
                </span>
                <button className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[30px] text-[12.5px]" onClick={() => { onClose(); onOpenConflicts(); }}>
                  立即处理
                </button>
              </div>
            )}

            <div className="rounded-xl border p-4 flex items-center justify-between gap-3 flex-wrap" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
              <div>
                <div className="text-[14px] font-bold">还原到上次保存前的状态</div>
                <div className="text-[12px] mt-0.5" style={{ color: 'var(--txt)' }}>
                  误改软件分配、订阅或分流模式时，一步回滚到上一次成功保存的完整快照。
                </div>
              </div>
              <button disabled={!hasPreviousSaved} className="pp8-btn pp8-btn-outline py-1.5 px-3 min-h-[34px] text-[13px]" onClick={onRestorePreviousSaved}>
                <RotateCcw size={14} /> 还原上次保存
              </button>
            </div>

            <div className="rounded-xl border p-4 flex flex-col gap-2" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
              <div className="text-[14px] font-bold">从 ProxyPicker 6.0 / 6.1 无损迁移</div>
              {migrationPreview?.foundLegacyData ? (
                <>
                  <div className="text-[12.5px]" style={{ color: 'var(--txt)' }}>
                    检测到 {migrationPreview.legacyVersionLabel} 数据：订阅 {migrationPreview.sourceCount}、固定出口 {migrationPreview.fixedChannelCount}、应用规则 {migrationPreview.appRuleCount}。
                  </div>
                  {migrationPreview.notices.map((n, i) => (
                    <div key={i} className="text-[12px]" style={{ color: 'var(--txt)' }}>• {n}</div>
                  ))}
                  {migrationPreview.unsupportedFields.map((u, i) => (
                    <div key={i} className="text-[12px]" style={{ color: 'var(--warn)' }}>! {u}</div>
                  ))}
                  <div className="mt-1">
                    <button className="pp8-btn pp8-btn-primary py-1.5 px-3.5 min-h-[34px] text-[13px]" onClick={onExecuteMigration61}>
                      一键迁移到 8.0（保留原文件）
                    </button>
                  </div>
                </>
              ) : (
                <div className="text-[12.5px]" style={{ color: 'var(--txt)' }}>当前数据目录未发现待迁移的 6.0/6.1 配置（7.0 配置已由 8.0 自动兼容继承）。</div>
              )}
            </div>

            <div className="rounded-xl border p-4 flex flex-col gap-2.5" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
              <div className="text-[14px] font-bold">跨设备加密迁移包（.pp8bak · AES-256-GCM，兼容 .pp7bak）</div>
              <p className="m-0 text-[12px] leading-relaxed" style={{ color: 'var(--txt)' }}>
                采用 PBKDF2-SHA256 + AES-256-GCM 口令加密。导入新电脑时自动重加密固定落地密码，并默认关闭局域网共享与开机自启；不含凭据模式不携带明文密码与订阅密钥。
              </p>
              <input
                type="password"
                value={bundlePass}
                onChange={(e) => setBundlePass(e.target.value)}
                placeholder="输入迁移包加密 / 解密口令（至少 6 位）"
                className="pp8-input"
              />
              <label className="inline-flex items-center gap-2 text-[12.5px] cursor-pointer">
                <input type="checkbox" checked={includeStaticPwd} onChange={(e) => setIncludeStaticPwd(e.target.checked)} />
                导出时包含固定落地通道密码（在加密包内受口令保护）
              </label>
              <div className="flex items-center gap-2 flex-wrap">
                <button
                  disabled={bundlePass.length < 6}
                  className="pp8-btn pp8-btn-primary py-1.5 px-3 min-h-[34px] text-[13px]"
                  onClick={() => onExportBundle(bundlePass, includeStaticPwd)}
                >
                  <Download size={14} /> 导出加密迁移包
                </button>
                <button
                  disabled={bundlePass.length < 6}
                  className="pp8-btn pp8-btn-outline py-1.5 px-3 min-h-[34px] text-[13px]"
                  onClick={() => onImportBundle(bundlePass)}
                >
                  <Upload size={14} /> 导入并恢复迁移包
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
