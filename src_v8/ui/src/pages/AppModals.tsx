import React, { useMemo, useState } from 'react';
import {
  X, Search, Check, Plus, ChevronRight, ArrowRight, Crosshair, FolderOpen,
  Copy, ExternalLink, RefreshCw, Undo2, Link2, EyeOff, ShieldAlert, Gauge, Trash2,
  Stethoscope, Zap, Unplug,
} from 'lucide-react';
import { AppIcon, SourceStamp, REGION_OPTIONS } from '../components/AppIcon';
import { maskIp, formatRelativeTime, sanitizeIpInText } from '../lib/format';
import type {
  SourceRecord, RouteProfile, AppBindingRecord, SoftwareCatalogEntry,
  ScopeMode, TakeoverMode, RegionConstraintMode, AutoSwitchMode, CandidatePoolMode,
  FrontHopMode, V7Preferences, V7StatusSnapshot, OperationResult, IpProbeResult,
  DuplicateBindingConflict, AppDiagnosticReport,
} from '../types';

/* ==================== 1. 添加软件弹窗（支持多选未启动应用、别名搜索、窗口拾取、选择文件、智能继承常用地区） ==================== */
export const AddSoftwareModal: React.FC<{
  catalog: SoftwareCatalogEntry[];
  catalogLoading: boolean;
  sources: SourceRecord[];
  routes?: RouteProfile[];
  apps?: AppBindingRecord[];
  initialSourceId?: string;
  isGlobalPaused: boolean;
  onSearchCatalog: (q: string) => void;
  onPickFromScreen: () => Promise<void>;
  onBrowseFile: () => Promise<void>;
  onAddMultiple: (
    items: SoftwareCatalogEntry[],
    sourceId: string,
    regionMode: RegionConstraintMode,
    allowedRegions: string[]
  ) => Promise<void>;
  onOpenExistingApp: (bindingId: string) => void;
  onOpenAddSource: () => void;
  onClose: () => void;
}> = ({
  catalog,
  catalogLoading,
  sources,
  routes = [],
  apps = [],
  initialSourceId,
  isGlobalPaused,
  onSearchCatalog,
  onPickFromScreen,
  onBrowseFile,
  onAddMultiple,
  onOpenExistingApp,
  onOpenAddSource,
  onClose,
}) => {
  const defaultSrcId = initialSourceId ?? sources.find((s) => s.enabled)?.id ?? '';

  // 零硬编码：按用户已有软件在该订阅下的真实高频地区推导默认建议地区
  const inferUserPreferredRegion = (sid: string): { mode: RegionConstraintMode; regions: string[] } => {
    if (!sid) return { mode: 'Any', regions: [] };
    const routeById = new Map(routes.map((r) => [r.id, r]));
    const counts = new Map<string, number>();
    for (const a of apps) {
      if (a.directOverride || !a.routeId) continue;
      const r = routeById.get(a.routeId);
      if (!r || r.allowedSourceIds[0] !== sid) continue;
      if (r.regionMode === 'SpecificRegions' && r.allowedRegions.length === 1) {
        const code = r.allowedRegions[0].toUpperCase();
        counts.set(code, (counts.get(code) ?? 0) + 1);
      }
    }
    let bestCode = '';
    let bestCnt = 0;
    for (const [c, cnt] of counts.entries()) {
      if (cnt > bestCnt) { bestCode = c; bestCnt = cnt; }
    }
    return bestCode ? { mode: 'SpecificRegions', regions: [bestCode] } : { mode: 'Any', regions: [] };
  };

  const initReg = inferUserPreferredRegion(defaultSrcId);
  const [search, setSearch] = useState('');
  const [pickedKeys, setPickedKeys] = useState<string[]>([]);
  const [sourceId, setSourceId] = useState<string>(defaultSrcId);
  const [regionMode, setRegionMode] = useState<RegionConstraintMode>(initReg.mode);
  const [allowedRegions, setAllowedRegions] = useState<string[]>(initReg.regions);
  const [busy, setBusy] = useState(false);

  const selectedSource = sources.find((s) => s.id === sourceId);
  const sourceRegionCounts = useMemo(() => {
    const map = new Map<string, number>();
    if (!selectedSource) return map;
    for (const n of selectedSource.nodes) {
      const code = (n.effectiveRegionCode || '').toUpperCase();
      if (code && code !== 'ANY') map.set(code, (map.get(code) ?? 0) + 1);
    }
    return map;
  }, [selectedSource]);

  const filtered = useMemo(() => {
    const k = search.trim().toLowerCase();
    return catalog
      .filter((c) => {
        if (!k) return true;
        const hay = [c.displayName, c.primaryExeName, c.productName, c.publisher, c.installRoot, ...(c.aliases || [])]
          .join(' ')
          .toLowerCase();
        return hay.includes(k);
      })
      .sort((a, b) => Number(a.isAlreadySelected) - Number(b.isAlreadySelected));
  }, [catalog, search]);

  const toggle = (key: string) => {
    setPickedKeys((prev) => (prev.includes(key) ? prev.filter((x) => x !== key) : [...prev, key]));
  };

  const pickedEntries = catalog.filter((c) => pickedKeys.includes(c.catalogKey));

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="添加软件">
        <div className="flex items-center justify-between mb-2">
          <h2 className="m-0 text-[18px] font-bold">添加软件</h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={17} /></button>
        </div>
        <p className="m-0 text-[13px]" style={{ color: 'var(--txt)' }}>
          一次可多选未启动的已安装软件，搜软件名、别称或文件名均只返回同一款软件。
        </p>

        <div className="flex items-center gap-2 mt-3">
          <div className="pp8-search flex-1">
            <Search size={14} />
            <input
              autoFocus
              className="w-full"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                onSearchCatalog(e.target.value);
              }}
              placeholder="搜索已装软件、别名或文件名"
            />
            {search && (
              <button className="bg-transparent border-0 p-0" onClick={() => { setSearch(''); onSearchCatalog(''); }}>
                <X size={14} />
              </button>
            )}
          </div>
          <button className="pp8-btn pp8-btn-outline px-2.5" title="拾取屏幕上正在显示的窗口" onClick={onPickFromScreen}>
            <Crosshair size={15} />
          </button>
          <button className="pp8-btn pp8-btn-outline px-2.5" title="手动选择 .exe 或 .lnk 快捷方式" onClick={onBrowseFile}>
            <FolderOpen size={15} />
          </button>
        </div>

        <div className="mt-3 max-h-[38vh] overflow-y-auto flex flex-col gap-1 pr-1">
          {catalogLoading && filtered.length === 0 && (
            <div className="py-8 text-center text-[13px]" style={{ color: 'var(--txt)' }}>正在读取本机软件入口…</div>
          )}
          {filtered.map((item) => {
            const isPicked = pickedKeys.includes(item.catalogKey);
            return (
              <button
                key={item.catalogKey}
                className={`pp8-option py-2 px-2.5 border-transparent ${isPicked ? 'active' : ''}`}
                onClick={() => {
                  if (item.isAlreadySelected && item.selectedBindingId) {
                    onClose();
                    onOpenExistingApp(item.selectedBindingId);
                  } else {
                    toggle(item.catalogKey);
                  }
                }}
              >
                <AppIcon iconDataUrl={item.iconDataUrl} needsLightBackdrop={item.iconNeedsLightBackdrop} size={26} />
                <div className="min-w-0 flex-1">
                  <div className="text-[13.5px] font-semibold truncate">{item.displayName}</div>
                  <div className="text-[11.5px] truncate" style={{ color: 'var(--txt)' }}>
                    {item.sourceTag}{item.hasDuplicateName ? ` · ${item.installRoot}` : ''}
                  </div>
                </div>
                {item.isAlreadySelected ? (
                  <span className="text-[12px] shrink-0" style={{ color: 'var(--txt)' }}>已添加 · 查看</span>
                ) : isPicked ? (
                  <Check size={16} />
                ) : (
                  <Plus size={16} style={{ color: 'var(--txt)' }} />
                )}
              </button>
            );
          })}
          {!catalogLoading && filtered.length === 0 && (
            <div className="py-8 text-center text-[13px]" style={{ color: 'var(--txt)' }}>
              未匹配到已装目录项，可点右上角文件图标手动选择任意便携程序。
            </div>
          )}
        </div>

        {pickedEntries.length > 0 && (
          <div className="flex items-center gap-1.5 flex-wrap mt-3">
            {pickedEntries.map((p) => (
              <button
                key={p.catalogKey}
                className="pp8-pill active text-[12px] py-0.5 px-2 min-h-[26px]"
                onClick={() => toggle(p.catalogKey)}
              >
                {p.displayName}
                <X size={12} />
              </button>
            ))}
          </div>
        )}

        <div className="flex items-center justify-between mt-4 mb-1">
          <strong className="text-[13.5px]">使用订阅</strong>
          <button className="pp8-btn pp8-btn-plain py-0.5 px-2 min-h-[28px] text-[12.5px]" style={{ color: 'var(--brand)' }} onClick={onOpenAddSource}>
            <Plus size={13} />新增订阅
          </button>
        </div>
        <select
          className="pp8-select"
          value={sourceId}
          onChange={(e) => {
            const next = e.target.value;
            setSourceId(next);
            const pref = inferUserPreferredRegion(next);
            setRegionMode(pref.mode);
            setAllowedRegions(pref.regions);
          }}
        >
          {sources.map((s) => (
            <option key={s.id} value={s.id} disabled={!s.enabled}>
              {s.name}{s.enabled ? ` (${s.nodeCount} 节点)` : ' · 已停用'}
            </option>
          ))}
          <option value="">直连（不走代理）</option>
        </select>

        {sourceId !== '' && selectedSource && (
          <div className="mt-3">
            <div className="flex items-center justify-between mb-1.5">
              <strong className="text-[12.5px]">默认地区（可随时行内秒切）</strong>
              {regionMode === 'SpecificRegions' && allowedRegions.length > 0 && (
                <span className="text-[11.5px]" style={{ color: 'var(--brand)' }}>已选：{allowedRegions.join(' / ')}</span>
              )}
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <button
                className={`pp8-pill py-0.5 px-2 min-h-[26px] text-[12px] ${regionMode === 'Any' ? 'active' : ''}`}
                onClick={() => { setRegionMode('Any'); setAllowedRegions([]); }}
              >
                不限地区
              </button>
              {REGION_OPTIONS.filter((r) => sourceRegionCounts.has(r.code)).map((r) => {
                const cnt = sourceRegionCounts.get(r.code) ?? 0;
                const active = regionMode === 'SpecificRegions' && allowedRegions.includes(r.code);
                return (
                  <button
                    key={r.code}
                    className={`pp8-pill py-0.5 px-2 min-h-[26px] text-[12px] ${active ? 'active' : ''}`}
                    onClick={() => {
                      setRegionMode('SpecificRegions');
                      setAllowedRegions([r.code]);
                    }}
                  >
                    {r.label} ({cnt})
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {isGlobalPaused && (
          <div className="pp8-callout warn mt-3 text-[12.5px]">
            当前处于全局模式，新增分配将先保存，切回「按软件」或「规则分流」后立即生效。
          </div>
        )}

        <button
          className="pp8-btn pp8-btn-primary w-full mt-4"
          disabled={busy || pickedEntries.length === 0}
          onClick={async () => {
            setBusy(true);
            try {
              await onAddMultiple(pickedEntries, sourceId, regionMode, allowedRegions);
              onClose();
            } finally { setBusy(false); }
          }}
        >
          {busy ? '正在识别专属后台并保存…' : pickedEntries.length > 0 ? `添加 ${pickedEntries.length} 款软件` : '请先选择软件'}
        </button>
      </div>
    </div>
  );
};

/* ==================== 2. 行内快捷更换订阅弹窗 ==================== */
export const QuickSwapSourceModal: React.FC<{
  app: AppBindingRecord;
  currentRoute?: RouteProfile;
  sources: SourceRecord[];
  onQuickSwap: (targetSourceId: string) => Promise<void>;
  onNeedDetailRechoose: (targetSourceId: string) => void;
  onOpenAddSource: () => void;
  onClose: () => void;
}> = ({ app, currentRoute, sources, onQuickSwap, onNeedDetailRechoose, onOpenAddSource, onClose }) => {
  const curSourceId = app.directOverride ? '' : (currentRoute?.allowedSourceIds?.[0] ?? '');
  const isLockedOrProtected = !!app.protectFromGlobal || currentRoute?.switchMode === 'Locked' || !!currentRoute?.isFixedExit;
  const [busy, setBusy] = useState(false);

  const handleSelect = async (nextId: string) => {
    if (nextId === curSourceId) { onClose(); return; }
    // 跨订阅且当前锁定了固定节点或开启了固定出口/保护，转入详情弹窗显式重选节点，绝不跨源盲猜同名节点！
    if (isLockedOrProtected && nextId !== '') {
      onNeedDetailRechoose(nextId);
      return;
    }
    setBusy(true);
    try {
      await onQuickSwap(nextId);
      onClose();
    } finally { setBusy(false); }
  };

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="更换订阅">
        <div className="flex items-center justify-between mb-2">
          <h2 className="m-0 text-[18px] font-bold flex items-center gap-2.5">
            <AppIcon iconDataUrl={app.iconDataUrl} needsLightBackdrop={app.iconNeedsLightBackdrop} size={28} />
            <span>{app.displayName} 用哪份订阅</span>
          </h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={17} /></button>
        </div>
        <p className="m-0 mb-3 text-[13px]" style={{ color: 'var(--txt)' }}>
          只更改这一款软件，保留原国家地区与自动条件。若原先锁定了固定节点，会请您先确认新订阅内的节点。
        </p>

        <div className="flex flex-col gap-2">
          {sources.map((s, idx) => (
            <button
              key={s.id}
              disabled={busy || !s.enabled}
              className={`pp8-option ${curSourceId === s.id ? 'active' : ''}`}
              onClick={() => handleSelect(s.id)}
            >
              <SourceStamp index={idx} />
              <div className="flex-1 min-w-0">
                <div className="font-semibold text-[14px] truncate">{s.name}</div>
                <div className="text-[12px]" style={{ color: 'var(--txt)' }}>
                  {s.enabled ? `${s.nodeCount} 个节点` : '订阅不可用'}
                </div>
              </div>
              {curSourceId === s.id ? <Check size={16} /> : <ChevronRight size={15} style={{ color: 'var(--txt)' }} />}
            </button>
          ))}
          <button
            disabled={busy}
            className={`pp8-option ${curSourceId === '' ? 'active' : ''}`}
            onClick={() => handleSelect('')}
          >
            <SourceStamp index={-1} direct />
            <div className="flex-1">
              <div className="font-semibold text-[14px]">直连</div>
              <div className="text-[12px]" style={{ color: 'var(--txt)' }}>直接连接，不经任何代理</div>
            </div>
            {curSourceId === '' ? <Check size={16} /> : <ChevronRight size={15} style={{ color: 'var(--txt)' }} />}
          </button>
        </div>

        <button className="pp8-btn pp8-btn-outline w-full mt-3.5" onClick={onOpenAddSource}>
          <Plus size={15} />
          新增订阅
        </button>
      </div>
    </div>
  );
};

/* ==================== 2.5 行内一键秒切国家/地区弹窗 ==================== */
export const QuickRegionModal: React.FC<{
  app: AppBindingRecord;
  currentRoute?: RouteProfile;
  sources: SourceRecord[];
  onQuickSetRegion: (regionMode: RegionConstraintMode, allowedRegions: string[]) => Promise<void>;
  onClose: () => void;
}> = ({ app, currentRoute, sources, onQuickSetRegion, onClose }) => {
  const [busy, setBusy] = useState(false);
  const srcId = currentRoute?.allowedSourceIds?.[0] ?? '';
  const src = sources.find((s) => s.id === srcId);

  const regionCounts = useMemo(() => {
    const map = new Map<string, number>();
    if (!src) return map;
    for (const n of src.nodes) {
      const code = (n.effectiveRegionCode || '').toUpperCase();
      if (code && code !== 'ANY') map.set(code, (map.get(code) ?? 0) + 1);
    }
    return map;
  }, [src]);

  const curMode = currentRoute?.regionMode ?? 'Any';
  const curRegions = currentRoute?.allowedRegions ?? [];

  const apply = async (mode: RegionConstraintMode, regions: string[]) => {
    setBusy(true);
    try {
      await onQuickSetRegion(mode, regions);
      onClose();
    } finally { setBusy(false); }
  };

  const displayOptions = REGION_OPTIONS.filter((r) => regionCounts.has(r.code));
  const extraOptions = displayOptions.length > 0 ? displayOptions : REGION_OPTIONS;

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="快捷切换国家或地区">
        <div className="flex items-center justify-between mb-2">
          <h2 className="m-0 text-[18px] font-bold flex items-center gap-2.5">
            <AppIcon iconDataUrl={app.iconDataUrl} needsLightBackdrop={app.iconNeedsLightBackdrop} size={28} />
            <span>{app.displayName} 走哪个地区</span>
          </h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={17} /></button>
        </div>
        <p className="m-0 mb-3 text-[13px]" style={{ color: 'var(--txt)' }}>
          选择后会自动匹配「{src?.name || '当前订阅'}」内该地区可用节点，并自动刷新该软件残留的旧连接（不影响其他软件）。
        </p>

        <div className="flex flex-col gap-2">
          <button
            disabled={busy}
            className={`pp8-option ${curMode === 'Any' ? 'active' : ''}`}
            onClick={() => apply('Any', [])}
          >
            <div className="flex-1">
              <div className="font-semibold text-[14px]">不限地区（自动择优）</div>
              <div className="text-[12px]" style={{ color: 'var(--txt)' }}>允许使用该订阅内全部 {src?.nodeCount ?? 0} 个真实节点</div>
            </div>
            {curMode === 'Any' && <Check size={16} />}
          </button>

          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 mt-1">
            {extraOptions.map((r) => {
              const cnt = regionCounts.get(r.code) ?? 0;
              const active = curMode === 'SpecificRegions' && curRegions.includes(r.code);
              return (
                <button
                  key={r.code}
                  disabled={busy}
                  className={`pp8-option py-2 px-3 ${active ? 'active' : ''}`}
                  onClick={() => apply('SpecificRegions', [r.code])}
                >
                  <div className="flex-1 min-w-0">
                    <div className="font-semibold text-[13.5px] truncate">{r.label}</div>
                    {cnt > 0 && <div className="text-[11.5px]" style={{ color: 'var(--txt)' }}>{cnt} 个节点</div>}
                  </div>
                  {active && <Check size={15} />}
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};

/* ==================== 3. 单软件完整自由策略配置弹窗 ==================== */
export const AppPolicyModal: React.FC<{
  app: AppBindingRecord;
  route?: RouteProfile;
  sources: SourceRecord[];
  privacyMaskIp: boolean;
  initialOverrideSourceId?: string;
  onSavePolicy: (payload: Record<string, unknown>) => Promise<OperationResult>;
  onRemoveApp: () => Promise<void>;
  onToggleHidden: () => Promise<void>;
  onOnlyProxyThis: () => Promise<void>;
  onProbeExit: (routeId: string) => Promise<OperationResult<IpProbeResult>>;
  onMeasureRouteDelay: (routeId: string) => Promise<void>;
  onUndoRouteSwitch: (routeId: string) => Promise<void>;
  onOpenLocation: (path: string) => void;
  onCopyText: (text: string) => void;
  onCreateShortcut: () => Promise<void>;
  onOpenAddSource: () => void;
  onDiagnoseApp: (appId: string, includeExitProbe: boolean) => Promise<AppDiagnosticReport>;
  onCloseStaleConnections: (appId: string) => Promise<void>;
  onSwitchFastest: (routeId: string) => Promise<void>;
  onAcceptNewExit: (routeId: string) => Promise<void>;
  onResolvePendingMember: (appId: string, memberPath: string, accept: boolean) => Promise<void>;
  onClearStaleExternalProxy: () => Promise<void>;
  onClose: () => void;
}> = ({
  app,
  route,
  sources,
  privacyMaskIp,
  initialOverrideSourceId,
  onSavePolicy,
  onRemoveApp,
  onToggleHidden,
  onOnlyProxyThis,
  onProbeExit,
  onMeasureRouteDelay,
  onUndoRouteSwitch,
  onOpenLocation,
  onCopyText,
  onCreateShortcut,
  onOpenAddSource,
  onDiagnoseApp,
  onCloseStaleConnections,
  onSwitchFastest,
  onAcceptNewExit,
  onResolvePendingMember,
  onClearStaleExternalProxy,
  onClose,
}) => {
  const origSourceId = app.directOverride ? '' : (route?.allowedSourceIds?.[0] ?? '');
  const [sourceId, setSourceId] = useState<string>(initialOverrideSourceId ?? origSourceId);
  const [regionMode, setRegionMode] = useState<RegionConstraintMode>(route?.regionMode ?? 'Any');
  const [allowedRegions, setAllowedRegions] = useState<string[]>(route?.allowedRegions ?? []);
  const [switchMode, setSwitchMode] = useState<AutoSwitchMode>(route?.switchMode ?? 'FaultOnly');
  const [pinnedNodeId, setPinnedNodeId] = useState<string>(
    initialOverrideSourceId && initialOverrideSourceId !== origSourceId ? '' : (route?.manualLockNodeId || route?.currentNodeId || '')
  );
  const [poolMode, setPoolMode] = useState<CandidatePoolMode>(route?.poolMode ?? 'AllAllowed');
  const [candidateNodeIds, setCandidateNodeIds] = useState<string[]>(route?.candidateNodeIds ?? []);
  const [protectFromGlobal, setProtectFromGlobal] = useState<boolean>(!!app.protectFromGlobal);
  const [isFixedExit, setIsFixedExit] = useState<boolean>(!!route?.isFixedExit);
  const [expectedExitIp, setExpectedExitIp] = useState<string>(route?.expectedExitIp ?? '');
  const [allowUdp, setAllowUdp] = useState<boolean>(route?.allowUdp ?? true);
  const [frontHopMode, setFrontHopMode] = useState<FrontHopMode>(route?.frontHopMode ?? 'Direct');
  const [frontHopNodeId, setFrontHopNodeId] = useState<string>(route?.fixedFrontHopNodeId ?? '');
  const [baselineMBps, setBaselineMBps] = useState<number>(route?.baselineMBps ?? 8.0);
  const [allowActiveProbe, setAllowActiveProbe] = useState<boolean>(!!route?.allowActiveThroughputProbe);
  const [dailyBudget, setDailyBudget] = useState<number>(route?.dailyProbeBudgetMiB ?? 10);
  const [followConnect, setFollowConnect] = useState<boolean>(!!app.followAppAutoConnect);
  const [followDisconnect, setFollowDisconnect] = useState<boolean>(!!app.followAppAutoDisconnect);
  const [nodeSort, setNodeSort] = useState<'orig' | 'delay' | 'pool'>('orig');
  const [busy, setBusy] = useState(false);
  const [probing, setProbing] = useState(false);
  const [diagnosing, setDiagnosing] = useState(false);
  const [diagReport, setDiagReport] = useState<AppDiagnosticReport | null>(null);
  const [refreshingConns, setRefreshingConns] = useState(false);
  const [switchingFastest, setSwitchingFastest] = useState(false);
  const [resolvingPath, setResolvingPath] = useState('');
  const [confirmRemove, setConfirmRemove] = useState(false);

  const selectedSource = sources.find((s) => s.id === sourceId);
  const changedSourceFromLocked =
    !!origSourceId && sourceId !== '' && sourceId !== origSourceId && route?.switchMode === 'Locked';

  // 按当前所选订阅与地区过滤节点，支持原序/按延迟/只看备选（T67-N04）
  const availableNodes = useMemo(() => {
    if (!selectedSource) return [];
    let list = selectedSource.nodes.filter((n) => {
      if (regionMode === 'SpecificRegions' && allowedRegions.length > 0) {
        return allowedRegions.includes((n.effectiveRegionCode || '').toUpperCase()) && !n.regionConflict;
      }
      return true;
    });
    if (nodeSort === 'pool' && candidateNodeIds.length > 0) {
      list = list.filter((n) => candidateNodeIds.includes(n.nodeId));
    } else if (nodeSort === 'delay') {
      list = [...list].sort((a, b) => (a.lastDelayMs > 0 ? a.lastDelayMs : 99999) - (b.lastDelayMs > 0 ? b.lastDelayMs : 99999));
    }
    return list;
  }, [selectedSource, regionMode, allowedRegions, nodeSort, candidateNodeIds]);

  const allFrontNodes = useMemo(
    () => sources.filter((s) => s.enabled && s.id !== sourceId).flatMap((s) => s.nodes.map((n) => ({ ...n, srcName: s.name }))),
    [sources, sourceId]
  );

  const toggleRegion = (code: string) => {
    setRegionMode('SpecificRegions');
    setAllowedRegions((prev) => {
      const next = prev.includes(code) ? prev.filter((x) => x !== code) : [...prev, code];
      if (next.length === 0) setRegionMode('Any');
      return next;
    });
  };

  const toggleCandidate = (nid: string) => {
    setCandidateNodeIds((prev) => (prev.includes(nid) ? prev.filter((x) => x !== nid) : [...prev, nid]));
  };

  const canSave = sourceId === '' || (!!selectedSource?.enabled && (switchMode !== 'Locked' || !!pinnedNodeId || selectedSource.nodes.length === 1));

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal wide" role="dialog" aria-modal="true" aria-label={`编辑 ${app.displayName} 分流设置`}>
        <div className="flex items-center justify-between mb-3">
          <h2 className="m-0 text-[19px] font-bold flex items-center gap-2.5 min-w-0">
            <AppIcon iconDataUrl={app.iconDataUrl} needsLightBackdrop={app.iconNeedsLightBackdrop} size={30} />
            <span className="truncate">{app.displayName}</span>
          </h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={18} /></button>
        </div>

        {/* 实测出口、当前节点、一键诊断与刷新旧连接操作条 */}
        <div className="rounded-xl border p-3 mb-4 flex flex-col gap-2" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="text-[13px] min-w-0">
              {route && !app.directOverride ? (
                <>
                  <span style={{ color: 'var(--txt)' }}>当前节点：</span>
                  <strong>
                    {selectedSource?.nodes.find((n) => n.nodeId === route.currentNodeId)?.displayName || '待选择'}
                  </strong>
                  {route.lastDelayMs > 0 && (
                    <span className="ml-1.5 text-[12px] font-mono" style={{ color: 'var(--brand)' }}>{route.lastDelayMs} ms</span>
                  )}
                  <span className="mx-2 opacity-40">·</span>
                  <span style={{ color: 'var(--txt)' }}>出口：</span>
                  <strong className="font-mono">
                    {route.lastVerifiedExitIp ? maskIp(route.lastVerifiedExitIp, privacyMaskIp) : '未实测'}
                  </strong>
                  {route.lastVerifiedRegion && (
                    <span className="ml-1.5 text-[12px]" style={{ color: 'var(--txt)' }}>
                      {route.lastVerifiedRegion} · {formatRelativeTime(route.lastVerifiedAtUtc)}
                    </span>
                  )}
                </>
              ) : (
                <span style={{ color: 'var(--txt)' }}>当前软件设置为直连，或尚未分配代理线路。</span>
              )}
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              <button
                className="pp8-btn pp8-btn-primary py-1 px-2.5 min-h-[30px] text-[12.5px]"
                disabled={diagnosing}
                onClick={async () => {
                  setDiagnosing(true);
                  try {
                    const rep = await onDiagnoseApp(app.id, true);
                    setDiagReport(rep);
                  } finally { setDiagnosing(false); }
                }}
              >
                <Stethoscope size={13} className={diagnosing ? 'animate-pulse' : ''} />
                {diagnosing ? '诊断中…' : '一键诊断'}
              </button>
              <button
                className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[30px] text-[12.5px]"
                title="仅断开此软件的旧连接，让新请求立即按当前策略重连，绝不影响其他软件"
                disabled={refreshingConns}
                onClick={async () => {
                  setRefreshingConns(true);
                  try { await onCloseStaleConnections(app.id); } finally { setRefreshingConns(false); }
                }}
              >
                <Unplug size={13} />刷新此软件连接
              </button>
              {route && !app.directOverride && (
                <>
                  {!route.isFixedExit && route.switchMode !== 'Locked' && (
                    <button
                      className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[30px] text-[12.5px]"
                      disabled={switchingFastest}
                      onClick={async () => {
                        setSwitchingFastest(true);
                        try { await onSwitchFastest(route.id); } finally { setSwitchingFastest(false); }
                      }}
                    >
                      <Zap size={13} />选最快节点
                    </button>
                  )}
                  <button
                    className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[30px] text-[12.5px]"
                    onClick={() => onMeasureRouteDelay(route.id)}
                  >
                    <Gauge size={13} />测延迟
                  </button>
                  <button
                    className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[30px] text-[12.5px]"
                    disabled={probing}
                    onClick={async () => {
                      setProbing(true);
                      try { await onProbeExit(route.id); } finally { setProbing(false); }
                    }}
                  >
                    <RefreshCw size={13} className={probing ? 'animate-spin' : ''} />实测出口
                  </button>
                </>
              )}
            </div>
          </div>

          {/* 固定出口变化暂停保护时，提供明确的一键确认新出口并恢复入口 */}
          {route && route.isFixedExit && route.runtimeHealthState === 'Paused' && route.lastVerifiedExitIp && route.expectedExitIp && route.lastVerifiedExitIp !== route.expectedExitIp && (
            <div className="pp8-callout warn items-center justify-between gap-2 flex-wrap">
              <span>
                检测到固定出口已变为 <b className="font-mono">{maskIp(route.lastVerifiedExitIp, privacyMaskIp)}</b>（原预期 {maskIp(route.expectedExitIp, privacyMaskIp)}），新连接已暂停保护。
              </span>
              <button
                className="pp8-btn pp8-btn-primary py-1 px-2.5 min-h-[28px] text-[12px]"
                onClick={() => onAcceptNewExit(route.id)}
              >
                确认新出口并恢复
              </button>
            </div>
          )}

          {/* 5 维一键诊断结果卡片 */}
          {diagReport && (
            <div className="rounded-lg border p-2.5 mt-1 flex flex-col gap-1.5" style={{ borderColor: 'var(--line)', background: 'var(--bg)' }}>
              <div className="flex items-center justify-between gap-2 text-[12.5px]">
                <span className="font-bold" style={{ color: diagReport.overallStatus === 'error' ? 'var(--danger)' : diagReport.overallStatus === 'warn' ? 'var(--warn)' : 'var(--brand)' }}>
                  诊断结论：{sanitizeIpInText(diagReport.summary, privacyMaskIp)}
                </span>
                <button className="pp8-btn pp8-btn-plain py-0 px-1 min-h-[20px] text-[12px]" onClick={() => setDiagReport(null)}>收起</button>
              </div>
              {diagReport.checks.map((chk, idx) => (
                <div key={idx} className="flex items-center justify-between gap-2 text-[12px] py-1 border-t flex-wrap" style={{ borderColor: 'var(--soft)' }}>
                  <div className="min-w-0 flex-1">
                    <span className={`pp8-chip mr-1.5 ${chk.status === 'ok' ? 'ok' : chk.status === 'warn' ? 'warn' : chk.status === 'error' ? 'danger' : ''}`}>
                      {chk.status === 'ok' ? '正常' : chk.status === 'warn' ? '提示' : chk.status === 'error' ? '异常' : '未知'}
                    </span>
                    <strong className="mr-1.5">{chk.title}</strong>
                    <span style={{ color: 'var(--txt)' }}>{sanitizeIpInText(chk.detail, privacyMaskIp)}</span>
                  </div>
                  {chk.actionKey && chk.actionLabel && (
                    <button
                      className="pp8-btn pp8-btn-outline py-0.5 px-2 min-h-[24px] text-[11.5px] shrink-0"
                      onClick={async () => {
                        if (chk.actionKey === 'close_stale') await onCloseStaleConnections(app.id);
                        else if (chk.actionKey === 'switch_fastest' && route) await onSwitchFastest(route.id);
                        else if (chk.actionKey === 'clear_stale_proxy') await onClearStaleExternalProxy();
                        const nextRep = await onDiagnoseApp(app.id, false);
                        setDiagReport(nextRep);
                      }}
                    >
                      {chk.actionLabel}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}

          {route && route.lastSwitch?.canUndo && (
            <div className="flex items-center justify-between gap-2 pt-2 border-t text-[12.5px]" style={{ borderColor: 'var(--soft)' }}>
              <span style={{ color: 'var(--txt)' }}>
                最近切换：{route.lastSwitch.fromNodeLabel} → <b>{route.lastSwitch.toNodeLabel}</b>（{route.lastSwitch.reasonSummary}）
              </span>
              <button
                className="pp8-btn pp8-btn-outline py-0.5 px-2.5 min-h-[28px] text-[12px]"
                onClick={() => onUndoRouteSwitch(route.id)}
              >
                <Undo2 size={12} />撤销换线
              </button>
            </div>
          )}
        </div>

        {/* 待确认关联联网组件提醒（运行期父子进程树发现） */}
        {app.pendingMembers.length > 0 && (
          <div className="rounded-xl border p-3 mb-4 flex flex-col gap-2" style={{ borderColor: 'var(--warn)', background: 'var(--light)' }}>
            <div className="text-[13px] font-bold" style={{ color: 'var(--warn)' }}>
              发现 {app.pendingMembers.length} 个由「{app.displayName}」唤起的未纳入联网组件
            </div>
            <p className="m-0 text-[12px]" style={{ color: 'var(--txt)' }}>
              确认纳入后会随本软件一起走所选订阅并记住，不再重复提醒；选择保持独立则维持原网络。
            </p>
            {app.pendingMembers.map((pm) => (
              <div key={pm.fullPath} className="flex items-center justify-between gap-2 text-[12px] rounded-lg px-2.5 py-2 flex-wrap" style={{ background: 'var(--bg)' }}>
                <div className="min-w-0 flex-1">
                  <div className="font-semibold">{pm.exeName}</div>
                  <div className="font-mono truncate" style={{ color: 'var(--txt)' }}>{pm.fullPath}</div>
                  <div style={{ color: 'var(--txt)' }}>{pm.reason}</div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    className="pp8-btn pp8-btn-primary py-1 px-2.5 min-h-[28px] text-[12px]"
                    disabled={resolvingPath === pm.fullPath}
                    onClick={async () => {
                      setResolvingPath(pm.fullPath);
                      try { await onResolvePendingMember(app.id, pm.fullPath, true); } finally { setResolvingPath(''); }
                    }}
                  >
                    纳入此软件
                  </button>
                  <button
                    className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[28px] text-[12px]"
                    disabled={resolvingPath === pm.fullPath}
                    onClick={async () => {
                      setResolvingPath(pm.fullPath);
                      try { await onResolvePendingMember(app.id, pm.fullPath, false); } finally { setResolvingPath(''); }
                    }}
                  >
                    保持独立
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* 1. 使用订阅 */}
        <div className="flex items-center justify-between mb-1">
          <label className="text-[13.5px] font-semibold">使用订阅</label>
          <button className="pp8-btn pp8-btn-plain py-0.5 px-2 min-h-[26px] text-[12.5px]" style={{ color: 'var(--brand)' }} onClick={onOpenAddSource}>
            <Plus size={13} />新增订阅
          </button>
        </div>
        <select
          className="pp8-select"
          value={sourceId}
          onChange={(e) => {
            const next = e.target.value;
            setSourceId(next);
            if (next !== origSourceId) {
              setPinnedNodeId('');
              setCandidateNodeIds([]);
            }
          }}
        >
          {sources.map((s) => (
            <option key={s.id} value={s.id} disabled={!s.enabled}>
              {s.name}{s.enabled ? ` (${s.nodeCount} 节点)` : ' · 不可用'}
            </option>
          ))}
          <option value="">直连（不走代理）</option>
        </select>

        {sourceId !== '' && selectedSource && (
          <>
            {/* 2. 国家或地区 */}
            <div className="mt-4">
              <label className="block text-[13.5px] font-semibold mb-1.5">国家或地区</label>
              <div className="flex items-center gap-1.5 flex-wrap">
                <button
                  className={`pp8-pill ${regionMode === 'Any' ? 'active' : ''}`}
                  onClick={() => { setRegionMode('Any'); setAllowedRegions([]); }}
                >
                  不限地区
                </button>
                <button
                  className={`pp8-pill ${regionMode === 'SameAsAnchor' ? 'active' : ''}`}
                  onClick={() => setRegionMode('SameAsAnchor')}
                >
                  与当前同区（防漂移）
                </button>
                {REGION_OPTIONS.map((r) => (
                  <button
                    key={r.code}
                    className={`pp8-pill ${regionMode === 'SpecificRegions' && allowedRegions.includes(r.code) ? 'active' : ''}`}
                    onClick={() => toggleRegion(r.code)}
                  >
                    {r.label}
                  </button>
                ))}
              </div>
            </div>

            {/* 3. 节点选择与自动换线方式 */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mt-4">
              <div>
                <label className="block text-[13.5px] font-semibold mb-1.5">节点选择方式</label>
                <select
                  className="pp8-select"
                  value={switchMode}
                  onChange={(e) => setSwitchMode(e.target.value as AutoSwitchMode)}
                >
                  <option value="FaultOnly">故障时自动切换</option>
                  <option value="FaultAndSustainedSlow">持续变慢也自动切换</option>
                  <option value="Locked">固定节点（不自动切换）</option>
                </select>
              </div>

              {switchMode === 'Locked' ? (
                <div>
                  <label className="block text-[13.5px] font-semibold mb-1.5">固定节点</label>
                  <select
                    className="pp8-select"
                    value={pinnedNodeId}
                    onChange={(e) => setPinnedNodeId(e.target.value)}
                  >
                    <option value="">请选择此订阅内的节点</option>
                    {availableNodes.map((n) => (
                      <option key={n.nodeId} value={n.nodeId}>
                        {n.displayName}{n.lastDelayMs > 0 ? ` (${n.lastDelayMs} ms)` : ''}
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <div>
                  <label className="block text-[13.5px] font-semibold mb-1.5">自选备选池策略</label>
                  <select
                    className="pp8-select"
                    value={poolMode}
                    onChange={(e) => setPoolMode(e.target.value as CandidatePoolMode)}
                  >
                    <option value="AllAllowed">允许地区内全部节点</option>
                    <option value="PreferPool">优先备选池（池空再扩展同区）</option>
                    <option value="StrictPool">严格备选池（绝不出池）</option>
                  </select>
                </div>
              )}
            </div>

            {changedSourceFromLocked && switchMode === 'Locked' && !pinnedNodeId && (
              <div className="pp8-callout warn mt-3">
                原来锁定的是旧订阅的固定节点。新订阅的同名节点实际出口可能完全不同，请在上方重新选择具体节点。
              </div>
            )}

            {/* 自选备选池节点勾选与三视图排序（T67-N01/N04） */}
            {switchMode !== 'Locked' && (poolMode === 'PreferPool' || poolMode === 'StrictPool') && (
              <div className="mt-3 rounded-xl border p-3" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
                <div className="flex items-center justify-between gap-2 mb-2 flex-wrap">
                  <span className="text-[12.5px] font-semibold">备选池节点（已选 {candidateNodeIds.length}）</span>
                  <div className="flex items-center gap-1">
                    {(['orig', 'delay', 'pool'] as const).map((m) => (
                      <button
                        key={m}
                        className={`pp8-pill py-0.5 px-2 min-h-[24px] text-[11.5px] ${nodeSort === m ? 'active' : ''}`}
                        onClick={() => setNodeSort(m)}
                      >
                        {m === 'orig' ? '原序' : m === 'delay' ? '按延迟' : '只看备选'}
                      </button>
                    ))}
                    {candidateNodeIds.length > 0 && (
                      <button
                        className="pp8-btn pp8-btn-plain py-0.5 px-2 min-h-[24px] text-[11.5px]"
                        onClick={() => setCandidateNodeIds([])}
                      >
                        清空池
                      </button>
                    )}
                  </div>
                </div>
                <div className="max-h-32 overflow-y-auto flex flex-wrap gap-1.5">
                  {availableNodes.map((n) => (
                    <button
                      key={n.nodeId}
                      className={`pp8-pill py-0.5 px-2 min-h-[26px] text-[12px] ${candidateNodeIds.includes(n.nodeId) ? 'active' : ''}`}
                      onClick={() => toggleCandidate(n.nodeId)}
                    >
                      {n.displayName}{n.lastDelayMs > 0 ? ` · ${n.lastDelayMs}ms` : ''}
                    </button>
                  ))}
                  {availableNodes.length === 0 && (
                    <span className="text-[12px]" style={{ color: 'var(--warn)' }}>当前国家/地区约束下没有匹配节点，切换不会越区。</span>
                  )}
                </div>
              </div>
            )}

            {/* 持续变慢触发基线与预算参数 */}
            {switchMode === 'FaultAndSustainedSlow' && (
              <div className="grid grid-cols-3 gap-2.5 mt-3 rounded-xl border p-3" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
                <div>
                  <label className="block text-[12px] font-semibold mb-1">正常基线 (MB/s)</label>
                  <input type="number" step="0.5" min="0.5" className="pp8-input min-h-[34px] py-1 text-[13px]" value={baselineMBps} onChange={(e) => setBaselineMBps(Number(e.target.value) || 8)} />
                </div>
                <div>
                  <label className="block text-[12px] font-semibold mb-1">每日测速预算 (MiB)</label>
                  <input type="number" min="1" className="pp8-input min-h-[34px] py-1 text-[13px]" value={dailyBudget} onChange={(e) => setDailyBudget(Number(e.target.value) || 10)} />
                </div>
                <label className="flex items-center gap-2 text-[12.5px] pt-5">
                  <input type="checkbox" checked={allowActiveProbe} onChange={(e) => setAllowActiveProbe(e.target.checked)} className="w-4 h-4 accent-[#1858da]" />
                  允许受预算对照测速
                </label>
              </div>
            )}

            {/* 高级保护、固定出口核对、前置与随开随关联动 */}
            <div className="mt-4 flex flex-col gap-2">
              <label className="flex items-center gap-2 text-[13px]">
                <input type="checkbox" checked={protectFromGlobal} onChange={(e) => setProtectFromGlobal(e.target.checked)} className="w-4 h-4 accent-[#1858da]" />
                禁止全局代理或全局直连模式覆盖这项分配
              </label>
              <label className="flex items-center gap-2 text-[13px]">
                <input type="checkbox" checked={isFixedExit} onChange={(e) => setIsFixedExit(e.target.checked)} className="w-4 h-4 accent-[#1858da]" />
                固定公网出口漂移保护（实测公网 IP 变动时暂停新连接，绝不替身借线）
              </label>
              {isFixedExit && (
                <div className="grid grid-cols-2 gap-2.5 pl-6">
                  <div>
                    <label className="block text-[12px] font-semibold mb-1">
                      预期公网出口 IP（可选{privacyMaskIp ? ' · 已隐私遮蔽' : ''}）
                    </label>
                    <input
                      type={privacyMaskIp ? 'password' : 'text'}
                      aria-label="预期公网出口 IP"
                      className="pp8-input min-h-[34px] py-1 text-[13px] font-mono"
                      placeholder="例如 203.0.113.10"
                      value={expectedExitIp}
                      onChange={(e) => setExpectedExitIp(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="block text-[12px] font-semibold mb-1">前置中转节点（可选）</label>
                    <select
                      className="pp8-select min-h-[34px] py-1 text-[13px]"
                      value={frontHopMode === 'PinnedNode' ? frontHopNodeId : frontHopMode}
                      onChange={(e) => {
                        const v = e.target.value;
                        if (v === 'Direct') { setFrontHopMode('Direct'); setFrontHopNodeId(''); }
                        else { setFrontHopMode('PinnedNode'); setFrontHopNodeId(v); }
                      }}
                    >
                      <option value="Direct">直连当前落地（无前置）</option>
                      {allFrontNodes.map((fn) => (
                        <option key={fn.nodeId} value={fn.nodeId}>前置 · {fn.srcName} / {fn.displayName}</option>
                      ))}
                    </select>
                  </div>
                </div>
              )}
              <div className="flex items-center gap-5 flex-wrap pt-1">
                <label className="flex items-center gap-2 text-[13px]">
                  <input type="checkbox" checked={allowUdp} onChange={(e) => setAllowUdp(e.target.checked)} className="w-4 h-4 accent-[#1858da]" />
                  允许 UDP / QUIC（关闭则明确拦截防直连泄露）
                </label>
                <label className="flex items-center gap-2 text-[13px]">
                  <input type="checkbox" checked={followConnect} onChange={(e) => setFollowConnect(e.target.checked)} className="w-4 h-4 accent-[#1858da]" />
                  打开此软件时自动连接
                </label>
                <label className="flex items-center gap-2 text-[13px]">
                  <input type="checkbox" checked={followDisconnect} onChange={(e) => setFollowDisconnect(e.target.checked)} className="w-4 h-4 accent-[#1858da]" />
                  关闭后自动断开
                </label>
              </div>
            </div>
          </>
        )}

        {/* 折叠：已包含专属后台组件、定位文件、复制精确路径、创建联动快捷方式与仅代理此软件 */}
        <details className="mt-4 pt-3 border-t" style={{ borderColor: 'var(--line)' }}>
          <summary className="text-[13px] font-semibold cursor-pointer" style={{ color: 'var(--brand)' }}>
            已包含 {app.members.length} 个专属程序组件 · 高级与快捷操作
          </summary>
          <p className="text-[12.5px] mt-2 mb-2" style={{ color: 'var(--txt)' }}>
            {app.coverageNote || '只需选择一次软件，主程序与同包/专属安装目录内的已确认后台组件自动一起生效。另装的独立工具和共享解释器不自动横扫。'}
          </p>
          <div className="flex flex-col gap-1.5 max-h-36 overflow-y-auto mb-3">
            {app.members.map((m) => (
              <div key={m.fullPath} className="flex items-center justify-between gap-2 text-[12px] rounded-lg px-2.5 py-1.5" style={{ background: 'var(--light)' }}>
                <div className="min-w-0">
                  <div className="font-mono truncate">{m.fullPath}</div>
                  <div style={{ color: 'var(--txt)' }}>{m.reason}</div>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <button className="pp8-btn pp8-btn-plain p-1 min-h-[26px]" title="复制完整路径" onClick={() => onCopyText(m.fullPath)}>
                    <Copy size={13} />
                  </button>
                  <button className="pp8-btn pp8-btn-plain p-1 min-h-[26px]" title="打开文件所在目录" onClick={() => onOpenLocation(m.fullPath)}>
                    <ExternalLink size={13} />
                  </button>
                </div>
              </div>
            ))}
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <button className="pp8-btn pp8-btn-outline text-[12.5px] py-1 min-h-[32px]" onClick={onOnlyProxyThis}>
              <ShieldAlert size={13} />只代理这一个
            </button>
            <button className="pp8-btn pp8-btn-outline text-[12.5px] py-1 min-h-[32px]" onClick={onCreateShortcut}>
              <Link2 size={13} />创建原生图标联动快捷方式
            </button>
            <button className="pp8-btn pp8-btn-outline text-[12.5px] py-1 min-h-[32px]" onClick={async () => { await onToggleHidden(); onClose(); }}>
              <EyeOff size={13} />{app.hidden ? '恢复显示' : '从主列表隐藏（保持分流）'}
            </button>
          </div>
        </details>

        {/* 底部操作条 */}
        {!confirmRemove ? (
          <div className="flex items-center justify-between gap-2 mt-5 pt-3 border-t" style={{ borderColor: 'var(--soft)' }}>
            <button className="pp8-btn pp8-btn-plain text-[13px]" style={{ color: 'var(--danger)' }} onClick={() => setConfirmRemove(true)}>
              <Trash2 size={14} />移出列表
            </button>
            <div className="flex items-center gap-2">
              <button className="pp8-btn pp8-btn-plain" onClick={onClose}>取消</button>
              <button
                className="pp8-btn pp8-btn-primary"
                disabled={busy || !canSave}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await onSavePolicy({
                      appId: app.id,
                      sourceId: sourceId || null,
                      directOverride: sourceId === '',
                      regionMode,
                      allowedRegions,
                      switchMode,
                      pinnedNodeId: pinnedNodeId || null,
                      poolMode,
                      candidateNodeIds,
                      protectFromGlobal,
                      isFixedExit,
                      expectedExitIp,
                      allowUdp,
                      frontHopMode,
                      frontHopNodeId,
                      followAppAutoConnect: followConnect,
                      followAppAutoDisconnect: followDisconnect,
                      baselineMBps,
                      allowActiveProbe,
                      dailyProbeBudgetMiB: dailyBudget,
                    });
                    if (res.ok) onClose();
                  } finally { setBusy(false); }
                }}
              >
                {busy ? '正在校验并保存…' : `只保存到 ${app.displayName}`}
              </button>
            </div>
          </div>
        ) : (
          <div className="pp8-callout danger mt-4 items-center justify-between">
            <span>移出后「{app.displayName}」将随其他软件规则处理。确认移出？</span>
            <div className="flex gap-2">
              <button className="pp8-btn pp8-btn-plain py-1 min-h-[30px]" onClick={() => setConfirmRemove(false)}>取消</button>
              <button className="pp8-btn pp8-btn-danger py-1 min-h-[30px]" onClick={async () => { await onRemoveApp(); onClose(); }}>确认移出</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

/* ==================== 4. 显式批量分配弹窗（带影响预览与保护/固定冲突拦截） ==================== */
export const BulkAssignModal: React.FC<{
  selectedApps: AppBindingRecord[];
  routes: RouteProfile[];
  sources: SourceRecord[];
  onApplyBulk: (targetSourceId: string) => Promise<OperationResult>;
  onClose: () => void;
}> = ({ selectedApps, routes, sources, onApplyBulk, onClose }) => {
  const [targetSourceId, setTargetSourceId] = useState(sources.find((s) => s.enabled)?.id ?? '');
  const [busy, setBusy] = useState(false);
  const routeMap = new Map(routes.map((r) => [r.id, r]));
  const srcMap = new Map(sources.map((s) => [s.id, s]));

  const conflicts = selectedApps.filter((a) => {
    const r = routeMap.get(a.routeId);
    const curSid = a.directOverride ? '' : (r?.allowedSourceIds?.[0] ?? '');
    if (curSid === targetSourceId) return false;
    return !!a.protectFromGlobal || r?.switchMode === 'Locked' || !!r?.isFixedExit;
  });

  const targetName = targetSourceId ? (srcMap.get(targetSourceId)?.name ?? '订阅') : '直连';

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="批量分配订阅">
        <div className="flex items-center justify-between mb-2">
          <h2 className="m-0 text-[18px] font-bold">批量分配（{selectedApps.length} 款软件）</h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={17} /></button>
        </div>
        <p className="m-0 mb-3 text-[13px]" style={{ color: 'var(--txt)' }}>
          跨订阅时会保留各自原有的国家地区和自动换线条件，改成直连会移除选点设置。
        </p>

        <select className="pp8-select" value={targetSourceId} onChange={(e) => setTargetSourceId(e.target.value)}>
          {sources.map((s) => (
            <option key={s.id} value={s.id} disabled={!s.enabled}>{s.name}{s.enabled ? '' : ' · 不可用'}</option>
          ))}
          <option value="">直连（不走代理）</option>
        </select>

        <div className="mt-3 max-h-[34vh] overflow-y-auto divide-y" style={{ borderColor: 'var(--soft)' }}>
          {selectedApps.map((a) => {
            const r = routeMap.get(a.routeId);
            const curName = a.directOverride ? '直连' : (srcMap.get(r?.allowedSourceIds?.[0] ?? '')?.name ?? '缺失');
            return (
              <div key={a.id} className="flex items-center gap-2.5 py-2 text-[13.5px]">
                <AppIcon iconDataUrl={a.iconDataUrl} needsLightBackdrop={a.iconNeedsLightBackdrop} size={22} />
                <span className="font-semibold flex-1 truncate">{a.displayName}</span>
                <span className="text-[12.5px]" style={{ color: 'var(--txt)' }}>{curName} → <b>{targetName}</b></span>
              </div>
            );
          })}
        </div>

        {conflicts.length > 0 && (
          <div className="pp8-callout warn mt-3">
            {conflicts.map((a) => a.displayName).join('、')} 锁定了固定节点或开启了保护，请先单独确认。本次不会静默更改任何分配。
          </div>
        )}

        <button
          className="pp8-btn pp8-btn-primary w-full mt-4"
          disabled={busy || conflicts.length > 0}
          onClick={async () => {
            setBusy(true);
            try {
              const res = await onApplyBulk(targetSourceId);
              if (res.ok) onClose();
            } finally { setBusy(false); }
          }}
        >
          {busy ? '正在应用…' : `应用到 ${selectedApps.length} 款软件`}
        </button>
      </div>
    </div>
  );
};

/* ==================== 5. 四段式分流模式与其余去向配置弹窗 ==================== */
export const ModeScopeModal: React.FC<{
  initialMode: ScopeMode;
  prefs: V7Preferences;
  sources: SourceRecord[];
  apps: AppBindingRecord[];
  onApplyScope: (mode: ScopeMode, defaultRestId: string, baseRuleId: string, globalId: string) => Promise<OperationResult>;
  onOpenAddSource: () => void;
  onClose: () => void;
}> = ({ initialMode, prefs, sources, apps, onApplyScope, onOpenAddSource, onClose }) => {
  const firstOk = sources.find((s) => s.enabled)?.id ?? '';
  const [mode, setMode] = useState<ScopeMode>(initialMode);
  const [restId, setRestId] = useState<string>(prefs.defaultRemainingSourceId ?? '');
  const [baseId, setBaseId] = useState<string>(prefs.baseRuleSourceId || sources.find((s) => s.isBaseRuleSource && s.enabled)?.id || firstOk);
  const [globalId, setGlobalId] = useState<string>(prefs.globalProxySourceId || firstOk);
  const [busy, setBusy] = useState(false);

  const protectedApps = apps.filter((a) => a.protectFromGlobal);
  const needsSource = mode === 'SubscriptionRules' || mode === 'ProxyAllRemaining';
  const curTargetId = mode === 'SelectedAppsOnly' ? restId : mode === 'SubscriptionRules' ? baseId : mode === 'ProxyAllRemaining' ? globalId : '';
  const targetOk = curTargetId === '' ? !needsSource : sources.some((s) => s.id === curTargetId && s.enabled);

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="分流模式与范围">
        <div className="flex items-center justify-between mb-3">
          <h2 className="m-0 text-[18px] font-bold">分流模式与范围</h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={17} /></button>
        </div>

        <div className="pp8-modes">
          {(
            [
              ['SelectedAppsOnly', '按软件'],
              ['SubscriptionRules', '规则分流'],
              ['ProxyAllRemaining', '全局代理'],
              ['DirectAllRemaining', '全局直连'],
            ] as const
          ).map(([id, label]) => (
            <button key={id} aria-pressed={mode === id} onClick={() => setMode(id)}>{label}</button>
          ))}
        </div>

        {mode !== 'DirectAllRemaining' && (
          <div className="mt-4">
            <div className="flex items-center justify-between mb-1">
              <strong className="text-[13.5px]">
                {mode === 'SelectedAppsOnly' ? '未单独指定的其他软件' : mode === 'SubscriptionRules' ? '基础规则来源订阅' : '全局统一使用的订阅'}
              </strong>
              <button className="pp8-btn pp8-btn-plain py-0.5 px-2 min-h-[26px] text-[12.5px]" style={{ color: 'var(--brand)' }} onClick={onOpenAddSource}>
                <Plus size={13} />新增
              </button>
            </div>
            <select
              className="pp8-select"
              value={curTargetId}
              onChange={(e) => {
                const v = e.target.value;
                if (mode === 'SelectedAppsOnly') setRestId(v);
                else if (mode === 'SubscriptionRules') setBaseId(v);
                else setGlobalId(v);
              }}
            >
              {needsSource && !curTargetId && <option value="" disabled>请选择一份可用订阅</option>}
              {sources.map((s) => (
                <option key={s.id} value={s.id} disabled={!s.enabled}>{s.name}{s.enabled ? '' : ' · 不可用'}</option>
              ))}
              {mode === 'SelectedAppsOnly' && <option value="">直连（推荐）</option>}
            </select>
          </div>
        )}

        <p className="text-[13px] mt-3 mb-2 leading-relaxed" style={{ color: 'var(--txt)' }}>
          {mode === 'SelectedAppsOnly' && '已选软件各自按独立订阅与地区生效；其余软件按上方去向处理。'}
          {mode === 'SubscriptionRules' && '已选软件优先按独立分配生效；其余软件按所选基础订阅内置规则分流。'}
          {mode === 'ProxyAllRemaining' && '未开启保护的普通软件分配将暂时挂起，统一走所选全局订阅；切回按软件或规则分流后自动恢复。'}
          {mode === 'DirectAllRemaining' && '保持接管状态，除受保护软件外全部直连；断开连接才会恢复原系统网络。'}
        </p>

        {(mode === 'ProxyAllRemaining' || mode === 'DirectAllRemaining') && protectedApps.length > 0 && (
          <div className="pp8-callout mt-2">
            以下受保护软件在全局模式下仍会严格保持原分配不被覆盖：{protectedApps.map((a) => a.displayName).join('、')}。
          </div>
        )}

        {!targetOk && (
          <div className="pp8-callout warn mt-2">
            所选默认订阅不可用。默认目标失效时将暂停未指定流量，绝不会隐式退回直连。
          </div>
        )}

        <button
          className="pp8-btn pp8-btn-primary w-full mt-4"
          disabled={busy || !targetOk}
          onClick={async () => {
            setBusy(true);
            try {
              const res = await onApplyScope(mode, restId, baseId, globalId);
              if (res.ok) onClose();
            } finally { setBusy(false); }
          }}
        >
          {busy ? '正在应用…' : '应用此分流模式'}
        </button>
      </div>
    </div>
  );
};

/* ==================== 6. 接入方式选择弹窗 ==================== */
export const EntryModeModal: React.FC<{
  current: TakeoverMode;
  isOnline: boolean;
  mixedPort: number;
  status: V7StatusSnapshot;
  onSelectMode: (mode: TakeoverMode) => Promise<void>;
  onOpenServiceSettings: () => void;
  onClose: () => void;
}> = ({ current, isOnline, mixedPort, status, onSelectMode, onOpenServiceSettings, onClose }) => {
  const options: { id: TakeoverMode; title: string; desc: string }[] = [
    { id: 'CompatibleProxy', title: '系统代理 · 无需服务', desc: '无需管理员权限，不安装系统服务；只覆盖遵循 Windows 系统代理设置的程序。' },
    { id: 'EnhancedService', title: '增强接管 · TUN', desc: '通过部署在独立系统目录的受控服务创建虚拟网卡，覆盖不遵守系统代理的桌面软件与终端，且不占用便携文件夹。' },
    { id: 'LocalInboundOnly', title: '仅本机端口监听', desc: `仅监听 127.0.0.1:${mixedPort}，不修改系统代理或网卡，适合自行配置代理地址的软件。` },
  ];

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="选择接入方式">
        <div className="flex items-center justify-between mb-2">
          <h2 className="m-0 text-[18px] font-bold">接入方式</h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={17} /></button>
        </div>
        <p className="m-0 mb-3 text-[13px]" style={{ color: 'var(--txt)' }}>
          接入方式决定哪些软件的流量能进入 ProxyPicker；分流模式决定进入后的流量走哪份订阅。
        </p>

        <div className="flex flex-col gap-2">
          {options.map((opt) => (
            <button
              key={opt.id}
              disabled={isOnline && opt.id !== current}
              className={`pp8-option ${current === opt.id ? 'active' : ''}`}
              onClick={async () => {
                if (opt.id === current) { onClose(); return; }
                await onSelectMode(opt.id);
                onClose();
              }}
            >
              <div className="flex-1">
                <div className="font-semibold text-[14px]">{opt.title}</div>
                <div className="text-[12px] mt-0.5" style={{ color: 'var(--txt)' }}>{opt.desc}</div>
              </div>
              {current === opt.id && <Check size={16} />}
            </button>
          ))}
        </div>

        {isOnline && (
          <div className="pp8-callout warn mt-3">请先断开当前连接，再更改接入方式。</div>
        )}

        <div className="flex items-center justify-between mt-4 pt-3 border-t text-[12.5px]" style={{ borderColor: 'var(--soft)' }}>
          <span style={{ color: 'var(--txt)' }}>
            服务状态：{status.serviceDetail?.serviceStatusText || (status.serviceRunning ? '运行中' : '未安装')}
          </span>
          <button className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[30px] text-[12.5px]" onClick={() => { onClose(); onOpenServiceSettings(); }}>
            管理服务与卸载
          </button>
        </div>
      </div>
    </div>
  );
};

/* ==================== 7. 旧配置重复软件策略冲突确认弹窗 ==================== */
export const DuplicateConflictModal: React.FC<{
  conflicts: DuplicateBindingConflict[];
  onResolve: (keepId: string, allIds: string[]) => Promise<void>;
  onClose: () => void;
}> = ({ conflicts, onResolve, onClose }) => (
  <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
    <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="处理旧配置策略冲突">
      <div className="flex items-center justify-between mb-2">
        <h2 className="m-0 text-[18px] font-bold">处理重复软件策略冲突</h2>
        <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={17} /></button>
      </div>
      <p className="m-0 mb-3 text-[13px]" style={{ color: 'var(--txt)' }}>
        检测到同一软件在旧配置中存在多条冲突分配（例如主程序与专属后台曾分别设置不同订阅）。请选择要保留的一份，程序不会按列表顺序擅自覆盖：
      </p>
      <div className="flex flex-col gap-3">
        {conflicts.map((c) => (
          <div key={c.stableIdentityKey || c.softwareDisplayName} className="rounded-xl border p-3" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
            <div className="font-bold text-[14px] mb-2">{c.softwareDisplayName}</div>
            <div className="flex flex-col gap-1.5">
              {c.conflictingBindingIds.map((bid, i) => (
                <button
                  key={bid}
                  className="pp8-option py-2"
                  onClick={() => onResolve(bid, c.conflictingBindingIds)}
                >
                  <span className="flex-1 text-[13.5px]">保留：{c.optionLabels[i] || bid}</span>
                  <ArrowRight size={14} />
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  </div>
);
