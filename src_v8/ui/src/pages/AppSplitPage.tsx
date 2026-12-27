import React, { useMemo, useState } from 'react';
import {
  Power, ChevronDown, ChevronRight, Settings2, Search, X, ListChecks, Plus,
  Lock, LockKeyhole, Signal, Shuffle, Star, Globe2, TriangleAlert, Undo2,
  PauseCircle, PlayCircle, ArrowRight, ArrowUp, ArrowDown, RotateCcw, Crosshair, FolderOpen, Activity, Check,
} from 'lucide-react';
import { AppIcon, SourceStamp, formatRouteRegions, formatRouteMethod } from '../components/AppIcon';
import { formatSpeed } from '../lib/format';
import type {
  V7StatusSnapshot, V7Preferences, SourceRecord, RouteProfile, AppBindingRecord,
  SoftwareCatalogEntry, ScopeMode,
} from '../types';

const MODES: { id: ScopeMode; label: string }[] = [
  { id: 'SelectedAppsOnly', label: '按软件' },
  { id: 'SubscriptionRules', label: '规则分流' },
  { id: 'ProxyAllRemaining', label: '全局代理' },
  { id: 'DirectAllRemaining', label: '全局直连' },
];

interface AppSplitPageProps {
  status: V7StatusSnapshot;
  prefs: V7Preferences;
  sources: SourceRecord[];
  routes: RouteProfile[];
  apps: AppBindingRecord[];
  allAppsIncludingHidden: AppBindingRecord[];
  catalog: SoftwareCatalogEntry[];
  catalogLoading: boolean;
  hasOnlyProxySnapshot: boolean;
  hasPreviousSaved: boolean;
  onPowerAction: () => void;
  onOpenEntryModal: () => void;
  onOpenModeModal: (initialMode: ScopeMode) => void;
  onOpenAddModal: (presetSourceId?: string) => void;
  onStartFirstPickNext: (pickedItems: SoftwareCatalogEntry[]) => void;
  onOpenAppPolicy: (app: AppBindingRecord) => void;
  onOpenQuickSwap: (app: AppBindingRecord) => void;
  onOpenQuickRegion: (app: AppBindingRecord) => void;
  onOpenBulkModal: (appIds: string[]) => void;
  onToggleFavorite: (app: AppBindingRecord) => void;
  onRestoreAllHidden: () => void;
  onChangeSortMode: (mode: 'smart' | 'manual' | 'name') => void;
  onPickFromScreen: () => void;
  onBrowseManualFile: () => void;
  onRestoreOnlyProxy: () => void;
  onUndoLastSave: () => void;
  onPauseNormal15: () => void;
  onResumeNormal: () => void;
  onGoSources: () => void;
  onOpenConflicts: () => void;
  onReorderApps: (orderedIds: string[]) => void;
  onClearStaleExternalProxy: () => void;
  onOpenFirstPendingReview: () => void;
}

export const AppSplitPage: React.FC<AppSplitPageProps> = ({
  status,
  prefs,
  sources,
  routes,
  apps,
  allAppsIncludingHidden,
  catalog,
  catalogLoading,
  hasOnlyProxySnapshot,
  hasPreviousSaved,
  onPowerAction,
  onOpenEntryModal,
  onOpenModeModal,
  onOpenAddModal,
  onStartFirstPickNext,
  onOpenAppPolicy,
  onOpenQuickSwap,
  onOpenQuickRegion,
  onOpenBulkModal,
  onToggleFavorite,
  onRestoreAllHidden,
  onChangeSortMode,
  onPickFromScreen,
  onBrowseManualFile,
  onRestoreOnlyProxy,
  onUndoLastSave,
  onPauseNormal15,
  onResumeNormal,
  onGoSources,
  onOpenConflicts,
  onReorderApps,
  onClearStaleExternalProxy,
  onOpenFirstPendingReview,
}) => {
  const [q, setQ] = useState('');
  const [filter, setFilter] = useState<'all' | 'favorite' | 'running' | 'hidden'>('all');
  const [batchMode, setBatchMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [firstPickedKeys, setFirstPickedKeys] = useState<string[]>([]);

  const isOnline =
    status.phase === 'Connected' ||
    status.phase === 'PartiallyAvailable' ||
    status.phase === 'LimitedCoverage';
  const isBusy =
    status.phase === 'Checking' ||
    status.phase === 'Connecting' ||
    status.phase === 'Disconnecting';

  const sourceIndexMap = useMemo(() => {
    const m = new Map<string, { idx: number; src: SourceRecord }>();
    sources.forEach((s, i) => m.set(s.id, { idx: i, src: s }));
    return m;
  }, [sources]);

  const routeMap = useMemo(() => new Map(routes.map((r) => [r.id, r])), [routes]);

  const entryLabel =
    prefs.preferredTakeover === 'EnhancedService'
      ? '增强接管 · TUN'
      : prefs.preferredTakeover === 'LocalInboundOnly'
        ? '仅本机端口'
        : '系统代理';

  const entryHint =
    prefs.preferredTakeover === 'EnhancedService'
      ? (status.serviceDetail?.running ? '后台受控服务运行中，覆盖桌面软件与终端' : '需安装独立受控后台服务（不占用便携目录）')
      : prefs.preferredTakeover === 'LocalInboundOnly'
        ? `仅监听 127.0.0.1:${prefs.mixedPort}，不修改系统代理或网卡`
        : '无需服务，仅覆盖遵循 Windows 系统代理的连接';

  const getAppSourceMeta = (app: AppBindingRecord) => {
    if (app.directOverride || !app.routeId) {
      return { isDirect: true, sourceIdx: -1, sourceName: '直连', sourceHealthy: true, route: undefined as RouteProfile | undefined };
    }
    const route = routeMap.get(app.routeId);
    const sid = route?.allowedSourceIds?.[0] ?? '';
    const hit = sid ? sourceIndexMap.get(sid) : undefined;
    const healthy = !!hit && hit.src.enabled && hit.src.nodeCount > 0 && route?.runtimeHealthState !== 'Paused';
    return {
      isDirect: false,
      sourceIdx: hit ? hit.idx : -1,
      sourceName: hit ? hit.src.name : (route?.name || '来源缺失'),
      sourceHealthy: healthy,
      route,
    };
  };

  // 计算默认去向摘要（其他软件去向 / 基础规则来源 / 全局统一来源）
  const defaultSummary = useMemo(() => {
    const findName = (sid?: string) => (sid ? sourceIndexMap.get(sid)?.src.name || '来源失效' : '');
    if (prefs.scopeMode === 'SelectedAppsOnly') {
      if (prefs.defaultRemainingSourceId) return `其他软件使用「${findName(prefs.defaultRemainingSourceId)}」`;
      return '其他软件直连';
    }
    if (prefs.scopeMode === 'SubscriptionRules') {
      const base = prefs.baseRuleSourceId || sources.find((s) => s.isBaseRuleSource)?.id || sources[0]?.id;
      return base ? `其他软件按「${findName(base)}」规则分流` : '待选择基础规则订阅';
    }
    if (prefs.scopeMode === 'ProxyAllRemaining') {
      const gid = prefs.globalProxySourceId || sources[0]?.id;
      return gid ? `未保护软件统一使用「${findName(gid)}」` : '待选择全局代理订阅';
    }
    return '接管范围内未保护软件全部直连';
  }, [prefs, sources, sourceIndexMap]);

  const hiddenCount = allAppsIncludingHidden.filter((a) => a.hidden).length;
  const proxyAppCount = apps.filter((a) => !a.directOverride && !!a.routeId).length;
  const directAppCount = apps.length - proxyAppCount;
  const isGlobalPaused = prefs.scopeMode === 'ProxyAllRemaining' || prefs.scopeMode === 'DirectAllRemaining';

  const visibleApps = useMemo(() => {
    const pool = filter === 'hidden' ? allAppsIncludingHidden.filter((a) => a.hidden) : apps;
    const k = q.trim().toLowerCase();
    return pool.filter((a) => {
      if (filter === 'favorite' && !a.favorite) return false;
      if (filter === 'running' && !a.isRunning) return false;
      if (!k) return true;
      const meta = getAppSourceMeta(a);
      const hay = [
        a.displayName,
        a.primaryExeName,
        a.productName,
        meta.sourceName,
        ...(a.aliases || []),
        ...a.members.map((m) => m.exeName),
      ].join(' ').toLowerCase();
      return hay.includes(k);
    });
  }, [apps, allAppsIncludingHidden, filter, q, routeMap, sourceIndexMap]);

  // 首次空白打开卡片：从真实本机目录挑最多 8 个非共享常用软件（绝不用虚假样本！）
  const firstCards = useMemo(() => {
    return catalog.filter((c) => !c.isSharedRuntime && !c.isAlreadySelected).slice(0, 8);
  }, [catalog]);

  const toggleSelected = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleFirstPick = (key: string) => {
    setFirstPickedKeys((prev) => (prev.includes(key) ? prev.filter((x) => x !== key) : [...prev, key]));
  };

  const statusHeading =
    status.phase === 'Connected'
      ? '已连接'
      : status.phase === 'PartiallyAvailable'
        ? '部分不可用'
        : status.phase === 'LimitedCoverage'
          ? (status.activeTakeover === 'LocalInboundOnly' ? '仅监听端口' : '已连接 · 兼容')
          : status.phase === 'Checking' || status.phase === 'Connecting'
            ? '正在连接…'
            : status.phase === 'AwaitingAuth'
              ? '等待安装服务'
              : status.phase === 'RestorePending'
                ? '网络恢复待确认'
                : '未连接';

  const powerBtnLabel = isBusy ? '取消' : isOnline ? '断开' : '连接';
  const conflictCount = status.duplicateConflicts?.length ?? 0;

  return (
    <div>
      {/* 1. 顶部横向一体化连接与模式控制区（T81 核心布局：同时回答开没开、谁进得来、进来怎么走、是否生效） */}
      <section className={`pp8-conn ${isOnline ? 'online' : ''} ${isBusy ? 'busy' : ''}`}>
        <div className="pp8-control">
          <button
            className="pp8-power"
            aria-label={isOnline ? '断开连接' : '一键连接'}
            onClick={onPowerAction}
          >
            <Power size={36} strokeWidth={2.1} />
            <span>{powerBtnLabel}</span>
          </button>

          <div className="pp8-status min-w-0">
            <h1>
              <span>{statusHeading}</span>
              {isOnline && (
                <span className="text-[12px] font-semibold px-2 py-0.5 rounded-md" style={{ background: 'var(--tint)', color: 'var(--brand)' }}>
                  ↓ {formatSpeed(status.downSpeedBytes)} · ↑ {formatSpeed(status.upSpeedBytes)}
                </span>
              )}
            </h1>
            <button className="pp8-entry-btn" onClick={onOpenEntryModal} aria-label="切换接入方式">
              <span>{entryLabel}</span>
              <ChevronDown size={14} />
            </button>
            <div className="text-[12.5px] mt-0.5" style={{ color: 'var(--txt)' }}>
              {entryHint}
            </div>
            {isOnline && (
              <div className="flex items-center gap-3 mt-1.5 flex-wrap text-[12px]" style={{ color: 'var(--txt)' }}>
                {status.autoMonitorRunning && (
                  <span className="inline-flex items-center gap-1" style={{ color: 'var(--brand)' }}>
                    <Activity size={13} />
                    {status.autoMonitorSummary || '后台自动换线监测运行中'}
                  </span>
                )}
                {status.pauseNormalRoutesActive ? (
                  <button
                    className="inline-flex items-center gap-1 bg-transparent border-0 p-0 font-semibold hover:underline"
                    style={{ color: 'var(--brand)' }}
                    onClick={onResumeNormal}
                  >
                    <PlayCircle size={13} />
                    立即恢复普通线路
                  </button>
                ) : (
                  <button
                    className="inline-flex items-center gap-1 bg-transparent border-0 p-0 hover:underline"
                    style={{ color: 'var(--txt)' }}
                    onClick={onPauseNormal15}
                  >
                    <PauseCircle size={13} />
                    暂停普通线路 15 分钟
                  </button>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="pp8-range">
          <div className="flex items-center justify-between gap-2">
            <strong className="text-[14.5px]">分流模式</strong>
            <span className="text-[12.5px]" style={{ color: 'var(--txt)' }}>
              {isOnline ? `活跃 ${status.activeConnectionCount} 条连接 · 变更仅影响新连接` : '连接后生效'}
            </span>
          </div>

          <div className="pp8-modes" role="group" aria-label="分流模式">
            {MODES.map((m) => (
              <button
                key={m.id}
                aria-pressed={prefs.scopeMode === m.id}
                onClick={() => onOpenModeModal(m.id)}
              >
                {m.label}
              </button>
            ))}
          </div>

          <button className="pp8-scope-bar" onClick={() => onOpenModeModal(prefs.scopeMode)}>
            <span>
              {apps.length > 0 && (
                <>
                  {isGlobalPaused
                    ? `${apps.length} 项普通分配暂挂起（受保护项继续生效）`
                    : `${proxyAppCount} 款指定代理${directAppCount > 0 ? `，${directAppCount} 款直连` : ''}${status.pausedAppCount > 0 ? `，${status.pausedAppCount} 款暂停` : ''}`}
                  <span className="mx-2 opacity-50">·</span>
                </>
              )}
              <b>{defaultSummary}</b>
            </span>
            <Settings2 size={15} style={{ color: 'var(--brand)' }} />
          </button>
        </div>
      </section>

      {/* 2. 真实故障/冲突/临时状态醒目横幅 */}
      {status.coreError && (
        <div className="pp8-callout danger mb-3.5 items-center justify-between gap-3 flex-wrap">
          <span className="flex items-center gap-2"><TriangleAlert size={16} />{status.coreError}</span>
          {status.externalProxyStale && (
            <button
              className="pp8-btn pp8-btn-outline py-1 px-3 min-h-[30px] text-[12.5px] shrink-0"
              onClick={onClearStaleExternalProxy}
            >
              一键清理残留死代理
            </button>
          )}
        </div>
      )}

      {!status.coreError && status.externalProxyStale && (
        <div className="pp8-callout warn mb-3.5 items-center justify-between gap-3 flex-wrap">
          <span className="flex items-center gap-2"><TriangleAlert size={16} />{status.externalProxyConflict}</span>
          <button
            className="pp8-btn pp8-btn-outline py-1 px-3 min-h-[30px] text-[12.5px] shrink-0"
            onClick={onClearStaleExternalProxy}
          >
            一键清理残留死代理
          </button>
        </div>
      )}

      {status.pendingMemberReviewCount > 0 && (
        <button className="pp8-banner" onClick={onOpenFirstPendingReview}>
          <TriangleAlert size={16} />
          <span className="flex-1">
            运行期发现 {status.pendingMemberReviewCount} 个可能被漏掉的关联联网组件（由已选软件唤起），点击一键确认纳入或保持独立
          </span>
          <span>立即查看</span>
          <ChevronRight size={15} />
        </button>
      )}

      {conflictCount > 0 && (
        <button className="pp8-banner" onClick={onOpenConflicts}>
          <TriangleAlert size={16} />
          <span className="flex-1">检测到 {conflictCount} 款软件存在旧配置策略冲突，未按顺序覆盖。点击选择保留哪份订阅</span>
          <ChevronRight size={15} />
        </button>
      )}

      {(status.pausedAppCount > 0 || status.warnings.length > 0) && (
        <button className="pp8-banner" onClick={onGoSources}>
          <TriangleAlert size={16} />
          <span className="flex-1">
            {status.pausedAppCount > 0
              ? `${status.pausedAppCount} 款软件的订阅或线路当前不可用，已暂停对应新连接（绝不自动改走其他来源或直连）。`
              : status.warnings[0]}
          </span>
          <span>查看订阅</span>
          <ChevronRight size={15} />
        </button>
      )}

      {hasOnlyProxySnapshot && (
        <div className="pp8-callout mb-3.5 items-center justify-between">
          <span>当前处于「仅代理单款软件」模式，其余软件的分配已临时暂停。</span>
          <button className="pp8-btn pp8-btn-primary py-1 px-3 text-[12.5px] min-h-[30px]" onClick={onRestoreOnlyProxy}>
            <RotateCcw size={13} />
            恢复原有全部分配
          </button>
        </div>
      )}

      {/* 3. 下方核心工作表：空白首次引导 OR 日常高密度软件分流主表 */}
      <section className="pp8-sheet">
        <div className="pp8-toolbar">
          <h2>
            {apps.length > 0 || hiddenCount > 0 ? '软件分流' : '首次分配'}
            {(apps.length > 0 || hiddenCount > 0) && <span className="pp8-count">{apps.length}</span>}
          </h2>

          {apps.length > 0 || hiddenCount > 0 ? (
            !batchMode ? (
              <>
                <div className="flex items-center gap-1.5 flex-wrap">
                  {(
                    [
                      ['all', '全部'],
                      ['favorite', '收藏'],
                      ['running', '运行中'],
                      ...(hiddenCount > 0 ? [['hidden', `已隐藏 (${hiddenCount})`] as const] : []),
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      className={`pp8-pill ${filter === id ? 'active' : ''}`}
                      onClick={() => setFilter(id)}
                    >
                      {label}
                    </button>
                  ))}
                  {filter === 'hidden' && hiddenCount > 0 && (
                    <button className="pp8-btn pp8-btn-plain text-[12.5px] min-h-[30px] py-1" onClick={onRestoreAllHidden}>
                      全部恢复
                    </button>
                  )}
                </div>

                <div className="pp8-search ml-auto">
                  <Search size={14} />
                  <input
                    value={q}
                    onChange={(e) => setQ(e.target.value)}
                    aria-label="搜索软件、别名或订阅"
                    placeholder="搜索软件、别名或订阅"
                  />
                  {q && (
                    <button className="bg-transparent border-0 p-0 text-current" aria-label="清空搜索" onClick={() => setQ('')}>
                      <X size={14} />
                    </button>
                  )}
                </div>

                <select
                  aria-label="排序方式"
                  className="pp8-select compact"
                  value={prefs.appSortMode}
                  onChange={(e) => onChangeSortMode(e.target.value as 'smart' | 'manual' | 'name')}
                >
                  <option value="smart">智能排序</option>
                  <option value="manual">手动顺序</option>
                  <option value="name">按名称</option>
                </select>

                <button
                  className="pp8-btn pp8-btn-outline"
                  onClick={() => { setBatchMode(true); setSelectedIds([]); setQ(''); }}
                >
                  <ListChecks size={15} />
                  批量分配
                </button>
                <button className="pp8-btn pp8-btn-primary" onClick={() => onOpenAddModal()}>
                  <Plus size={16} />
                  添加软件
                </button>
              </>
            ) : (
              <>
                <strong className="ml-auto text-[13.5px]">已选 {selectedIds.length} 款</strong>
                <button className="pp8-btn pp8-btn-plain" onClick={() => { setBatchMode(false); setSelectedIds([]); }}>
                  取消
                </button>
                <button
                  className="pp8-btn pp8-btn-primary"
                  disabled={selectedIds.length === 0}
                  onClick={() => {
                    onOpenBulkModal(selectedIds);
                    setBatchMode(false);
                    setSelectedIds([]);
                  }}
                >
                  批量更换订阅
                </button>
              </>
            )
          ) : (
            <span className="ml-auto text-[13px]" style={{ color: 'var(--txt)' }}>
              {sources.length > 0 ? `已有 ${sources.length} 份订阅` : '还没有订阅'}
            </span>
          )}
        </div>

        {/* 主体：已有软件则渲染高密度分流主表，空白首次打开渲染本机真实原生图标快速选卡 */}
        {apps.length > 0 || hiddenCount > 0 ? (
          <>
            <div className="pp8-row labels">
              <span>应用名称</span>
              <span>{isGlobalPaused ? '已保存订阅' : '使用订阅'}</span>
              <span className="pp8-col-geo">{isGlobalPaused ? '已保存地区' : '国家或地区'}</span>
              <span className="pp8-col-node">{isGlobalPaused ? '当前生效去向' : '节点与切换'}</span>
              <span className="pp8-col-obs">运行状态</span>
              <span />
            </div>

            {visibleApps.map((app, rowIdx) => {
              const meta = getAppSourceMeta(app);
              const checked = selectedIds.includes(app.id);
              const isProtected = !!app.protectFromGlobal || !!meta.route?.isFixedExit;
              const isDimmedByGlobal = isGlobalPaused && !isProtected;
              const canManualMove = prefs.appSortMode === 'manual' && !batchMode && filter === 'all' && !q.trim();
              const hasRouteErr = !meta.isDirect && !!meta.route?.lastCheckError;
              const methodText = isDimmedByGlobal
                ? `跟随全局（${prefs.scopeMode === 'ProxyAllRemaining' ? '代理' : '直连'}）`
                : !meta.sourceHealthy && !meta.isDirect
                  ? '订阅不可用 · 已暂停'
                  : formatRouteMethod(meta.route, sources);

              const moveRow = (delta: number) => {
                const ids = apps.map((a) => a.id);
                const from = ids.indexOf(app.id);
                const to = from + delta;
                if (from < 0 || to < 0 || to >= ids.length) return;
                const [moved] = ids.splice(from, 1);
                ids.splice(to, 0, moved);
                onReorderApps(ids);
              };

              return (
                <div
                  key={app.id}
                  className={`pp8-row data ${checked ? 'checked' : ''}`}
                  onClick={() => (batchMode ? toggleSelected(app.id) : onOpenAppPolicy(app))}
                >
                  {/* 列 1：原生图标 + 软件名 + 保护/收藏/手动排序徽章 */}
                  <div className="flex items-center gap-2.5 min-w-0 py-2">
                    {batchMode ? (
                      <input
                        type="checkbox"
                        checked={checked}
                        readOnly
                        tabIndex={-1}
                        className="w-4 h-4 accent-[#1858da] shrink-0"
                      />
                    ) : (
                      <div className="flex items-center gap-0.5 shrink-0">
                        {canManualMove && (
                          <div className="flex flex-col mr-0.5">
                            <button
                              className="bg-transparent border-0 p-0 leading-none disabled:opacity-25"
                              title="上移"
                              aria-label={`上移 ${app.displayName}`}
                              disabled={rowIdx === 0}
                              onClick={(e) => { e.stopPropagation(); moveRow(-1); }}
                            >
                              <ArrowUp size={11} style={{ color: 'var(--txt)' }} />
                            </button>
                            <button
                              className="bg-transparent border-0 p-0 leading-none disabled:opacity-25"
                              title="下移"
                              aria-label={`下移 ${app.displayName}`}
                              disabled={rowIdx === visibleApps.length - 1}
                              onClick={(e) => { e.stopPropagation(); moveRow(1); }}
                            >
                              <ArrowDown size={11} style={{ color: 'var(--txt)' }} />
                            </button>
                          </div>
                        )}
                        <button
                          className="bg-transparent border-0 p-0.5 shrink-0"
                          title={app.favorite ? '取消收藏' : '收藏置顶'}
                          aria-label={app.favorite ? `取消收藏 ${app.displayName}` : `收藏 ${app.displayName}`}
                          onClick={(e) => { e.stopPropagation(); onToggleFavorite(app); }}
                        >
                          <Star
                            size={14}
                            fill={app.favorite ? 'var(--brand)' : 'none'}
                            style={{ color: app.favorite ? 'var(--brand)' : 'var(--line)' }}
                          />
                        </button>
                      </div>
                    )}

                    <AppIcon iconDataUrl={app.iconDataUrl} needsLightBackdrop={app.iconNeedsLightBackdrop} size={32} />

                    <div className="min-w-0">
                      <div className="font-semibold text-[14px] flex items-center gap-1.5 truncate">
                        <span className="truncate">{app.displayName}</span>
                        {isProtected && (
                          <span title="受保护：禁止全局模式覆盖">
                            <LockKeyhole size={13} style={{ color: 'var(--brand)' }} />
                          </span>
                        )}
                      </div>
                      <div className="text-[12px] truncate" style={{ color: app.pendingMembers.length > 0 ? 'var(--warn)' : 'var(--txt)' }}>
                        {app.pendingMembers.length > 0
                          ? `发现 ${app.pendingMembers.length} 个未纳入的关联联网组件`
                          : app.members.length > 1
                            ? `含 ${app.members.length} 个已识别专属组件`
                            : app.hasSharedHostLimitation
                              ? '共享宿主 · 按路径受限'
                              : app.isRunning
                                ? `运行中 (${app.runningInstanceCount})`
                                : '未启动 · 下次自动沿用'}
                      </div>
                    </div>
                  </div>

                  {/* 列 2：行内直点秒换订阅/直连 */}
                  <div className="min-w-0">
                    <button
                      className="pp8-src-trigger"
                      aria-label={`更换 ${app.displayName} 使用的订阅`}
                      onClick={(e) => {
                        if (!batchMode) {
                          e.stopPropagation();
                          onOpenQuickSwap(app);
                        }
                      }}
                    >
                      <SourceStamp index={meta.sourceIdx} direct={meta.isDirect} />
                      <span className="truncate">{meta.sourceName}</span>
                      {!batchMode && <ChevronDown size={13} style={{ color: 'var(--txt)' }} />}
                    </button>
                  </div>

                  {/* 列 3：国家或地区（点击行内一键秒切地区） */}
                  <div className="pp8-col-geo min-w-0">
                    {meta.isDirect ? (
                      <span className="text-[13.5px]" style={{ color: 'var(--txt)' }}>—</span>
                    ) : (
                      <button
                        className="pp8-src-trigger text-[13px]"
                        style={{ color: 'var(--mark)' }}
                        aria-label={`更换 ${app.displayName} 国家或地区`}
                        onClick={(e) => {
                          if (!batchMode) {
                            e.stopPropagation();
                            onOpenQuickRegion(app);
                          }
                        }}
                      >
                        <span className="truncate">{formatRouteRegions(meta.route)}</span>
                        {!batchMode && <ChevronDown size={13} style={{ color: 'var(--txt)' }} />}
                      </button>
                    )}
                  </div>

                  {/* 列 4：节点与自动切换策略 */}
                  <div
                    className="pp8-col-node flex items-center gap-1.5 text-[13.5px] min-w-0"
                    style={{ color: !meta.sourceHealthy && !meta.isDirect ? 'var(--warn)' : 'var(--txt)' }}
                  >
                    {!isDimmedByGlobal && !meta.isDirect && meta.sourceHealthy && (
                      meta.route?.switchMode === 'Locked'
                        ? <Lock size={14} className="shrink-0" />
                        : meta.route?.switchMode === 'FaultAndSustainedSlow'
                          ? <Signal size={14} className="shrink-0" />
                          : <Shuffle size={14} className="shrink-0" />
                    )}
                    <span className="truncate">{methodText}</span>
                  </div>

                  {/* 列 5：实况观测状态 */}
                  <div
                    className="pp8-col-obs text-[12.5px] truncate"
                    style={{ color: app.hasMixedOldConnections || hasRouteErr ? 'var(--warn)' : 'var(--txt)' }}
                    title={hasRouteErr ? meta.route?.lastCheckError : app.observedStatusLabel}
                  >
                    {hasRouteErr && app.activeConnectionCount === 0
                      ? '节点异常 · 点此诊断'
                      : app.observedStatusLabel}
                  </div>

                  <ChevronRight size={15} style={{ color: 'var(--txt)' }} />
                </div>
              );
            })}

            {visibleApps.length === 0 && (
              <div className="text-center py-10 px-4 text-[13.5px]" style={{ color: 'var(--txt)' }}>
                没有找到匹配的软件分配。
                {q && (
                  <button className="pp8-btn pp8-btn-plain ml-2" onClick={() => setQ('')}>
                    清空搜索
                  </button>
                )}
              </div>
            )}

            <div className="pp8-foot">
              <button
                className="pp8-btn pp8-btn-plain min-h-[30px] py-1 px-2 text-[13px]"
                style={{ color: 'var(--fg)' }}
                onClick={() => onOpenModeModal(prefs.scopeMode)}
              >
                <Globe2 size={15} style={{ color: 'var(--txt)' }} />
                <span>{defaultSummary}</span>
                <ChevronRight size={14} style={{ color: 'var(--txt)' }} />
              </button>
              <button
                className="pp8-btn pp8-btn-plain min-h-[30px] py-1 px-2 text-[13px]"
                style={{ color: 'var(--brand)' }}
                onClick={onGoSources}
              >
                <span>管理 {sources.length} 份订阅</span>
                <ChevronRight size={14} />
              </button>
            </div>
          </>
        ) : (
          /* 首次使用引导：直接呈现本机实时扫描到的真实原生图标软件卡片 */
          <div className="pp8-fresh">
            <div className="flex items-center justify-between gap-3 flex-wrap">
              <div>
                <h3 className="m-0 text-[18px] font-bold">从常用的软件开始</h3>
                <p className="m-0 mt-1 text-[13.5px]" style={{ color: 'var(--txt)' }}>
                  直接选应用图标，无需提前打开软件，也不需要记住进程名。{sources.length > 0 ? '选好后可直接分配订阅。' : '选好后添加订阅即可完成分配。'}
                </p>
              </div>
              <div className="flex items-center gap-2 flex-wrap">
                <button className="pp8-btn pp8-btn-outline" onClick={onPickFromScreen}>
                  <Crosshair size={14} />
                  窗口拾取
                </button>
                <button className="pp8-btn pp8-btn-outline" onClick={onBrowseManualFile}>
                  <FolderOpen size={14} />
                  选择程序
                </button>
                <button className="pp8-btn pp8-btn-outline" onClick={() => onOpenAddModal()}>
                  <Search size={14} />
                  查看全部软件
                </button>
              </div>
            </div>

            {catalogLoading && firstCards.length === 0 ? (
              <div className="py-10 text-center text-[13.5px]" style={{ color: 'var(--txt)' }}>
                正在读取本机已安装的软件入口与原生图标…
              </div>
            ) : firstCards.length > 0 ? (
              <div className="pp8-first-grid">
                {firstCards.map((item) => {
                  const picked = firstPickedKeys.includes(item.catalogKey);
                  return (
                    <button
                      key={item.catalogKey}
                      className={`pp8-first-card ${picked ? 'selected' : ''}`}
                      aria-pressed={picked}
                      onClick={() => toggleFirstPick(item.catalogKey)}
                    >
                      <AppIcon iconDataUrl={item.iconDataUrl} needsLightBackdrop={item.iconNeedsLightBackdrop} size={36} />
                      <div className="min-w-0 flex-1">
                        <div className="font-semibold text-[14px] truncate">{item.displayName}</div>
                        <div className="text-[12px] truncate" style={{ color: 'var(--txt)' }}>{item.sourceTag}</div>
                      </div>
                      {picked ? <Check size={16} style={{ color: 'var(--brand)' }} /> : <Plus size={16} style={{ color: 'var(--txt)' }} />}
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="py-8 text-center text-[13.5px]" style={{ color: 'var(--txt)' }}>
                请点击右上角「查看全部软件」或「选择程序」添加要分流的软件。
              </div>
            )}

            <div className="flex items-center justify-between gap-3 pt-4 border-t flex-wrap" style={{ borderColor: 'var(--soft)' }}>
              <span className="text-[13.5px]" style={{ color: 'var(--txt)' }}>
                {firstPickedKeys.length > 0 ? `已选 ${firstPickedKeys.length} 款软件` : '可多选，稍后随时分别为每款软件调整订阅、国家与节点'}
              </span>
              <button
                className="pp8-btn pp8-btn-primary px-5"
                onClick={() => {
                  const picked = firstCards.filter((c) => firstPickedKeys.includes(c.catalogKey));
                  setFirstPickedKeys([]);
                  onStartFirstPickNext(picked);
                }}
              >
                <span>{sources.length > 0 ? '选择订阅并分配' : firstPickedKeys.length > 0 ? '下一步，添加订阅' : '添加订阅'}</span>
                <ArrowRight size={15} />
              </button>
            </div>
          </div>
        )}
      </section>

      {/* 底部实话提示 + 一键撤销上次更改 */}
      <footer className="pp8-footer">
        <span>
          {status.appFollowWatchActive && status.appFollowWatchSummary
            ? `${status.appFollowWatchSummary} · 只需选择软件，已识别的专属后台组件会自动一起使用。`
            : '只需选择软件，已识别的专属后台组件会自动一起使用；修改一款软件不影响其他长连接。'}
        </span>
        <button
          className="pp8-btn pp8-btn-plain min-h-[30px] py-1 px-2 text-[13px]"
          disabled={!hasPreviousSaved}
          onClick={onUndoLastSave}
        >
          <Undo2 size={14} />
          撤销上次更改
        </button>
      </footer>
    </div>
  );
};
