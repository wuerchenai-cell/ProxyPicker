import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Settings2, Sun, Moon, Eye, EyeOff, PictureInPicture2, AlertTriangle, X,
} from 'lucide-react';
import { bridge } from './lib/bridge';
import { sanitizeIpInText } from './lib/format';
import { BrandLogo } from './components/BrandLogo';
import { ToastHost } from './components/ToastHost';
import { AppSplitPage } from './pages/AppSplitPage';
import { SourcesPage, AddSourceModal } from './pages/SourcesPage';
import { RecordsPage } from './pages/RecordsPage';
import {
  AddSoftwareModal, QuickSwapSourceModal, QuickRegionModal, AppPolicyModal, BulkAssignModal,
  ModeScopeModal, EntryModeModal, DuplicateConflictModal,
} from './pages/AppModals';
import { SettingsModal, type SettingsTab } from './pages/SettingsModal';
import type {
  MainTab, V7StatusSnapshot, V7Preferences, SourceRecord, RouteProfile, AppBindingRecord,
  SoftwareCatalogEntry, WorkspaceProfile, ActivityEventRecord, LiveConnectionItem,
  KernelLogItem, EffectiveRuleItem, MigrationPreviewResult, ToastItem, OperationResult,
  IpProbeResult, TakeoverMode, ScopeMode, RegionConstraintMode, ChannelTimeSeriesPoint, AppDiagnosticReport,
} from './types';

const defaultStatus: V7StatusSnapshot = {
  generation: 0,
  operationId: '',
  stateRevision: 0,
  phase: 'NotConfigured',
  headline: '先选几款软件或添加订阅',
  subtitle: '每款软件自由分配订阅、国家、节点或直连，互不干扰。',
  primaryActionLabel: '连接',
  activeTakeover: 'CompatibleProxy',
  scopeMode: 'SelectedAppsOnly',
  coreRunning: false,
  corePid: 0,
  coreVersion: '',
  mixedPort: 7897,
  serviceInstalled: false,
  serviceRunning: false,
  legacyTaskDetected: false,
  systemProxyActive: false,
  tunActive: false,
  hasPendingRestore: false,
  pauseNormalRoutesActive: false,
  sourceCount: 0,
  selectedAppCount: 0,
  protectedAppCount: 0,
  pausedAppCount: 0,
  pendingMemberReviewCount: 0,
  upSpeedBytes: 0,
  downSpeedBytes: 0,
  activeConnectionCount: 0,
  coreError: '',
  warnings: [],
  managedNotices: [],
  autoMonitorRunning: false,
  autoMonitorCycles: 0,
  duplicateConflicts: [],
};

const defaultPrefs: V7Preferences = {
  preferredTakeover: 'CompatibleProxy',
  scopeMode: 'SelectedAppsOnly',
  defaultRemainingRouteId: '',
  defaultRemainingSourceId: '',
  baseRuleSourceId: '',
  globalProxySourceId: '',
  theme: 'light',
  privacyMaskIp: true,
  closeToTray: true,
  launchAtStartup: false,
  autoConnectOnLaunch: false,
  openWindowOnStartup: true,
  showMiniMonitor: false,
  allowLan: false,
  ipv6: false,
  mixedPort: 7897,
  controllerPort: 19090,
  probePort: 17899,
  tunStack: 'mixed',
  tunStrictRoute: true,
  systemProxyBypass: 'localhost;127.*;192.168.*;10.*;<local>',
  delayTestUrl: 'https://www.gstatic.com/generate_204',
  delayTestTimeoutMs: 3500,
  lanDirectExceptions: ['192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12'],
  customRules: [],
  appSortMode: 'smart',
  meteredNetworkPauseProbe: true,
  pauseNormalRoutesActive: false,
  activeWorkspaceId: '',
  autoMonitorIntervalSeconds: 20,
  autoMonitorEnabled: true,
  revision: 1,
};

function resolveInitialTab(): MainTab {
  const h = window.location.hash.replace(/^#/, '').toLowerCase();
  if (h === 'sources' || h === 'records') return h;
  return 'apps';
}

export function App() {
  const [activeTab, setActiveTab] = useState<MainTab>(resolveInitialTab);
  const [status, setStatus] = useState<V7StatusSnapshot>(defaultStatus);
  const [prefs, setPrefs] = useState<V7Preferences>(defaultPrefs);
  const [sources, setSources] = useState<SourceRecord[]>([]);
  const [routes, setRoutes] = useState<RouteProfile[]>([]);
  const [apps, setApps] = useState<AppBindingRecord[]>([]);
  const [allApps, setAllApps] = useState<AppBindingRecord[]>([]);
  const [workspaces, setWorkspaces] = useState<WorkspaceProfile[]>([]);
  const [activities, setActivities] = useState<ActivityEventRecord[]>([]);
  const [connections, setConnections] = useState<LiveConnectionItem[]>([]);
  const [connTotals, setConnTotals] = useState({ up: 0, down: 0 });
  const [channelSeries, setChannelSeries] = useState<ChannelTimeSeriesPoint[]>([]);
  const [logs, setLogs] = useState<KernelLogItem[]>([]);
  const [effectiveRules, setEffectiveRules] = useState<EffectiveRuleItem[]>([]);
  const [hasOnlyProxySnapshot, setHasOnlyProxySnapshot] = useState(false);
  const [hasPreviousSaved, setHasPreviousSaved] = useState(false);
  const [migrationPreview, setMigrationPreview] = useState<MigrationPreviewResult | null>(null);

  const [catalog, setCatalog] = useState<SoftwareCatalogEntry[]>([]);
  const [catalogLoading, setCatalogLoading] = useState(false);

  // 各类弹窗状态
  const [addSourceOpen, setAddSourceOpen] = useState(false);
  const [pendingFirstPickItems, setPendingFirstPickItems] = useState<SoftwareCatalogEntry[]>([]);
  const [addAppModal, setAddAppModal] = useState<{ open: boolean; presetSourceId?: string }>({ open: false });
  const [quickSwapAppId, setQuickSwapAppId] = useState<string | null>(null);
  const [quickRegionAppId, setQuickRegionAppId] = useState<string | null>(null);
  const [policyModal, setPolicyModal] = useState<{ appId: string; overrideSourceId?: string } | null>(null);
  const [bulkAppIds, setBulkAppIds] = useState<string[] | null>(null);
  const [modeModal, setModeModal] = useState<{ open: boolean; initialMode: ScopeMode }>({ open: false, initialMode: 'SelectedAppsOnly' });
  const [entryModalOpen, setEntryModalOpen] = useState(false);
  const [conflictsModalOpen, setConflictsModalOpen] = useState(false);
  const [settingsModal, setSettingsModal] = useState<{ open: boolean; tab: SettingsTab }>({ open: false, tab: 'service' });
  const [stopConfirmOpen, setStopConfirmOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pollInFlightRef = useRef(false);
  const catalogLoadedOnceRef = useRef(false);
  const privacyMaskRef = useRef(prefs.privacyMaskIp);
  privacyMaskRef.current = prefs.privacyMaskIp;

  const pushToast = useCallback((tone: ToastItem['tone'], title: string, detail?: string) => {
    const masked = privacyMaskRef.current;
    const id = `${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      { id, tone, title: sanitizeIpInText(title, masked), detail: detail ? sanitizeIpInText(detail, masked) : undefined },
    ]);
    window.setTimeout(() => setToasts((prev) => prev.filter((x) => x.id !== id)), tone === 'error' ? 7000 : 3800);
  }, []);

  useEffect(() => {
    const resolved =
      prefs.theme === 'system'
        ? (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')
        : prefs.theme;
    document.documentElement.setAttribute('data-theme', resolved);
  }, [prefs.theme]);

  // 全局快捷键 Ctrl+1..3 与 Esc 关闭弹窗
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setStopConfirmOpen(false);
        setAddSourceOpen(false);
        setPendingFirstPickItems([]);
        setAddAppModal({ open: false });
        setQuickSwapAppId(null);
        setQuickRegionAppId(null);
        setPolicyModal(null);
        setBulkAppIds(null);
        setModeModal((p) => ({ ...p, open: false }));
        setEntryModalOpen(false);
        setConflictsModalOpen(false);
        setSettingsModal((p) => ({ ...p, open: false }));
      }
      if (e.ctrlKey && !e.shiftKey && !e.altKey) {
        if (e.key === '1') { e.preventDefault(); setActiveTab('apps'); }
        if (e.key === '2') { e.preventDefault(); setActiveTab('sources'); }
        if (e.key === '3') { e.preventDefault(); setActiveTab('records'); }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const loadCatalog = useCallback(async (query?: string, forceRefresh = false) => {
    if (!bridge.isDesktopHost) return;
    setCatalogLoading(true);
    try {
      const list = await bridge.invoke<SoftwareCatalogEntry[]>('apps.catalog', { query: query ?? '', forceRefresh });
      setCatalog(list || []);
    } catch { /* ignore */ }
    finally { setCatalogLoading(false); }
  }, []);

  const refreshAll = useCallback(async () => {
    if (!bridge.isDesktopHost) return;
    try {
      const [st, pf, srcs, rts, appList, allAppList, wss, acts, lg, rules, onlySnap, prevSnap, migPrev, series] = await Promise.all([
        bridge.invoke<V7StatusSnapshot>('status.get'),
        bridge.invoke<V7Preferences>('prefs.get'),
        bridge.invoke<SourceRecord[]>('sources.list'),
        bridge.invoke<RouteProfile[]>('routes.list'),
        bridge.invoke<AppBindingRecord[]>('apps.list', { includeHidden: false }),
        bridge.invoke<AppBindingRecord[]>('apps.list', { includeHidden: true }),
        bridge.invoke<WorkspaceProfile[]>('workspaces.list'),
        bridge.invoke<ActivityEventRecord[]>('activities.list'),
        bridge.invoke<KernelLogItem[]>('logs.list'),
        bridge.invoke<EffectiveRuleItem[]>('rules.effective'),
        bridge.invoke<{ hasSnapshot: boolean }>('apps.hasOnlyProxySnapshot'),
        bridge.invoke<{ hasSnapshot: boolean }>('migration.hasPreviousSaved'),
        bridge.invoke<MigrationPreviewResult>('migration.preview61'),
        bridge.invoke<ChannelTimeSeriesPoint[]>('metrics.channelSeries', { maxPoints: 90 }),
      ]);
      setStatus(st);
      setPrefs(pf);
      setSources(srcs);
      setRoutes(rts);
      setApps(appList);
      setAllApps(allAppList);
      setWorkspaces(wss);
      setActivities(acts);
      setLogs(lg);
      setEffectiveRules(rules);
      setHasOnlyProxySnapshot(!!onlySnap?.hasSnapshot);
      setHasPreviousSaved(!!prevSnap?.hasSnapshot);
      setMigrationPreview(migPrev);
      setChannelSeries(series || []);

      if (appList.length === 0 && !catalogLoadedOnceRef.current) {
        catalogLoadedOnceRef.current = true;
        loadCatalog('', false);
      }

      if (st.coreRunning) {
        const conns = await bridge.invoke<{ uploadTotal: number; downloadTotal: number; connections: LiveConnectionItem[] }>('connections.list');
        setConnections(conns.connections);
        setConnTotals({ up: conns.uploadTotal, down: conns.downloadTotal });
      } else {
        setConnections([]);
      }
    } catch { /* ignore transient bridge init */ }
  }, [loadCatalog]);

  useEffect(() => {
    refreshAll();
    if (!bridge.isDesktopHost) return;

    const unsubStatus = bridge.on<V7StatusSnapshot>('status', (snap) => setStatus(snap));
    const unsubLog = bridge.on<KernelLogItem>('log', (entry) => setLogs((prev) => [...prev.slice(-299), entry]));

    const timer = window.setInterval(async () => {
      if (pollInFlightRef.current) return;
      pollInFlightRef.current = true;
      try {
        const [st, appList, acts] = await Promise.all([
          bridge.invoke<V7StatusSnapshot>('status.get'),
          bridge.invoke<AppBindingRecord[]>('apps.list', { includeHidden: false }),
          bridge.invoke<ActivityEventRecord[]>('activities.list'),
        ]);
        setStatus(st);
        setApps(appList);
        setActivities(acts);
        if (st.coreRunning) {
          const [conns, series] = await Promise.all([
            bridge.invoke<{ uploadTotal: number; downloadTotal: number; connections: LiveConnectionItem[] }>('connections.list'),
            bridge.invoke<ChannelTimeSeriesPoint[]>('metrics.channelSeries', { maxPoints: 90 }),
          ]);
          setConnections(conns.connections);
          setConnTotals({ up: conns.uploadTotal, down: conns.downloadTotal });
          setChannelSeries(series || []);
        }
      } catch { /* ignore */ }
      finally { pollInFlightRef.current = false; }
    }, 3000);

    return () => {
      unsubStatus();
      unsubLog();
      window.clearInterval(timer);
    };
  }, [refreshAll]);

  const assignMultipleItemsToSource = useCallback(async (
    items: SoftwareCatalogEntry[],
    sourceId: string,
    regionMode: RegionConstraintMode = 'Any',
    allowedRegions: string[] = []
  ) => {
    let okCount = 0;
    let lastError = '';
    for (const item of items) {
      const res = await bridge.invoke<OperationResult>('apps.assignSource', {
        path: item.primaryExePath,
        displayName: item.displayName,
        sourceId: sourceId || null,
        aumid: item.appUserModelId || null,
        regionMode,
        allowedRegions,
        switchMode: 'FaultOnly',
        catalogSource: item.sourceTag,
      });
      if (res.ok) okCount++;
      else lastError = res.detail || res.message;
    }
    if (okCount > 0) {
      const targetName = sourceId ? (sources.find((s) => s.id === sourceId)?.name || '所选订阅') : '直连';
      pushToast('success', `已添加 ${okCount} 款软件`, `初始分配：${targetName}（随时可单独改国家、节点或自动条件）`);
    } else if (lastError) {
      pushToast('error', '添加软件失败', lastError);
    }
    await refreshAll();
  }, [sources, pushToast, refreshAll]);

  const handlePowerAction = async () => {
    if (status.phase === 'Checking' || status.phase === 'Connecting') {
      await bridge.invoke('connect.cancel');
      pushToast('info', '已取消本次连接');
      await refreshAll();
      return;
    }
    if (status.sourceCount === 0 && prefs.scopeMode !== 'DirectAllRemaining') {
      setAddSourceOpen(true);
      return;
    }
    const isOnline =
      status.phase === 'Connected' ||
      status.phase === 'PartiallyAvailable' ||
      status.phase === 'LimitedCoverage';
    if (isOnline) {
      if (status.protectedAppCount > 0) {
        setStopConfirmOpen(true);
        return;
      }
      const res = await bridge.invoke<OperationResult>('connect.stop');
      pushToast(res.ok ? 'info' : 'error', res.message, res.detail);
      await refreshAll();
      return;
    }

    const res = await bridge.invoke<OperationResult<{ needsAuth?: boolean }>>('connect.start');
    if (!res.ok && (res.detail === 'NEEDS_ENHANCED_AUTH' || res.data?.needsAuth)) {
      setSettingsModal({ open: true, tab: 'service' });
      pushToast('warning', res.message, '可先点击「安装并启动服务」，或切换为「系统代理 · 无需服务」立即连接。');
      await refreshAll();
      return;
    }
    pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
    await refreshAll();
  };

  const handleToggleTheme = async () => {
    const next = prefs.theme === 'dark' ? 'light' : 'dark';
    setPrefs((prev) => ({ ...prev, theme: next }));
    await bridge.invoke('prefs.setTheme', { theme: next });
  };

  const handleTogglePrivacyMask = async () => {
    const next = !prefs.privacyMaskIp;
    setPrefs((prev) => ({ ...prev, privacyMaskIp: next }));
    await bridge.invoke('prefs.setPrivacyMask', { maskIp: next });
  };

  const handleBrowseFileAndAdd = async () => {
    const picked = await bridge.invoke<{ path: string; displayName: string } | null>('apps.browseFile');
    if (!picked?.path) return;
    const defaultSrc = sources.find((s) => s.enabled)?.id || null;
    const res = await bridge.invoke<OperationResult>('apps.assignSource', {
      path: picked.path,
      displayName: picked.displayName,
      sourceId: defaultSrc,
      regionMode: 'Any',
      switchMode: 'FaultOnly',
      catalogSource: 'ManualFile',
    });
    pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
    await refreshAll();
  };

  const handlePickScreenAndAdd = async () => {
    const picked = await bridge.invoke<{ path: string; displayName: string; accessDenied?: boolean } | null>('apps.pickFromScreen');
    if (!picked) return;
    if (picked.accessDenied || !picked.path) {
      pushToast('warning', `无法读取「${picked.displayName}」的完整路径（权限受限）`, '请改用「选文件」直接选择该程序。');
      return;
    }
    const defaultSrc = sources.find((s) => s.enabled)?.id || null;
    const res = await bridge.invoke<OperationResult>('apps.assignSource', {
      path: picked.path,
      displayName: picked.displayName,
      sourceId: defaultSrc,
      regionMode: 'Any',
      switchMode: 'FaultOnly',
      catalogSource: 'WindowPick',
    });
    pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
    await refreshAll();
  };

  // 处理新增订阅成功后（若是从首次选软件流过来，直接一次性完成所选软件分配）
  const handleAfterSourceAdded = async (res: OperationResult<{ source?: SourceRecord }>) => {
    pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
    if (!res.ok) return res;
    const newSourceId = res.data?.source?.id;
    const pending = [...pendingFirstPickItems];
    setPendingFirstPickItems([]);
    if (newSourceId && pending.length > 0) {
      await assignMultipleItemsToSource(pending, newSourceId);
    } else {
      await refreshAll();
    }
    return res;
  };

  const isOnline =
    status.phase === 'Connected' ||
    status.phase === 'PartiallyAvailable' ||
    status.phase === 'LimitedCoverage';

  const routeMap = new Map(routes.map((r) => [r.id, r]));
  const quickSwapApp = quickSwapAppId ? allApps.find((a) => a.id === quickSwapAppId) ?? null : null;
  const quickRegionApp = quickRegionAppId ? allApps.find((a) => a.id === quickRegionAppId) ?? null : null;
  const policyApp = policyModal ? allApps.find((a) => a.id === policyModal.appId) ?? null : null;
  const bulkApps = bulkAppIds ? allApps.filter((a) => bulkAppIds.includes(a.id)) : [];
  const defaultSourceId = prefs.defaultRemainingSourceId || prefs.baseRuleSourceId || '';

  return (
    <div className="pp8-shell">
      {/* ===== 顶栏：T81 简洁三主入口（软件分流 | 订阅 | 记录）+ 右侧轻量工具 ===== */}
      <header className="pp8-header">
        <div className="pp8-wrap pp8-bar">
          <div className="pp8-brand">
            <BrandLogo size={28} />
            <span>ProxyPicker</span>
            <span className="text-[11px] font-semibold px-1.5 py-0.5 rounded-md" style={{ background: 'var(--light)', color: 'var(--txt)' }}>
              8.2.1
            </span>
          </div>

          <nav className="pp8-nav" aria-label="主导航">
            <button
              className={`pp8-nav-btn ${activeTab === 'apps' ? 'active' : ''}`}
              aria-current={activeTab === 'apps' ? 'page' : undefined}
              onClick={() => setActiveTab('apps')}
            >
              软件分流
              {apps.length > 0 && <span className="pp8-count">{apps.length}</span>}
            </button>
            <button
              className={`pp8-nav-btn ${activeTab === 'sources' ? 'active' : ''}`}
              aria-current={activeTab === 'sources' ? 'page' : undefined}
              onClick={() => setActiveTab('sources')}
            >
              订阅
              {sources.length > 0 && <span className="pp8-count">{sources.length}</span>}
            </button>
            <button
              className={`pp8-nav-btn ${activeTab === 'records' ? 'active' : ''}`}
              aria-current={activeTab === 'records' ? 'page' : undefined}
              onClick={() => setActiveTab('records')}
            >
              记录
              {status.activeConnectionCount > 0 && <span className="pp8-count">{status.activeConnectionCount}</span>}
            </button>
          </nav>

          <div className="pp8-tools">
            <button
              className="pp8-icon-btn"
              title={prefs.privacyMaskIp ? '已打码隐藏出口 IP（点击临时显示）' : '当前显示完整出口 IP（点击开启打码）'}
              aria-label="切换隐私打码"
              onClick={handleTogglePrivacyMask}
            >
              {prefs.privacyMaskIp ? <EyeOff size={16} /> : <Eye size={16} />}
            </button>
            <button
              className="pp8-icon-btn"
              title="显示 / 隐藏悬浮监控小窗"
              aria-label="悬浮监控小窗"
              onClick={() => bridge.invoke('ui.toggleMiniMonitor')}
            >
              <PictureInPicture2 size={16} />
            </button>
            <button
              className="pp8-icon-btn"
              title={prefs.theme === 'dark' ? '切换到浅色外观' : '切换到深石墨外观'}
              aria-label="切换明暗主题"
              onClick={handleToggleTheme}
            >
              {prefs.theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
            </button>
            <button
              className="pp8-icon-btn"
              title="接入方式、独立目录服务、自动换线与迁移设置"
              aria-label="打开设置"
              onClick={() => setSettingsModal({ open: true, tab: 'service' })}
            >
              <Settings2 size={16} />
            </button>
          </div>
        </div>
      </header>

      {/* ===== 主内容工作区 ===== */}
      <main className="pp8-main">
        <div className="pp8-wrap">
        {activeTab === 'apps' && (
          <AppSplitPage
            status={status}
            prefs={prefs}
            sources={sources}
            routes={routes}
            apps={apps}
            allAppsIncludingHidden={allApps}
            catalog={catalog}
            catalogLoading={catalogLoading}
            hasOnlyProxySnapshot={hasOnlyProxySnapshot}
            hasPreviousSaved={hasPreviousSaved}
            onPowerAction={handlePowerAction}
            onOpenEntryModal={() => setEntryModalOpen(true)}
            onOpenModeModal={(initialMode) => setModeModal({ open: true, initialMode })}
            onOpenAddModal={(presetSourceId) => {
              setAddAppModal({ open: true, presetSourceId });
              loadCatalog('', false);
            }}
            onStartFirstPickNext={async (pickedItems) => {
              const firstEnabled = sources.find((s) => s.enabled);
              if (!firstEnabled) {
                setPendingFirstPickItems(pickedItems);
                setAddSourceOpen(true);
              } else {
                await assignMultipleItemsToSource(pickedItems, firstEnabled.id);
              }
            }}
            onOpenAppPolicy={(app) => setPolicyModal({ appId: app.id })}
            onOpenQuickSwap={(app) => setQuickSwapAppId(app.id)}
            onOpenQuickRegion={(app) => setQuickRegionAppId(app.id)}
            onOpenBulkModal={(ids) => setBulkAppIds(ids)}
            onToggleFavorite={async (app) => {
              await bridge.invoke('apps.setFavorite', { appId: app.id, favorite: !app.favorite });
              await refreshAll();
            }}
            onRestoreAllHidden={async () => {
              const res = await bridge.invoke<OperationResult>('apps.restoreHidden');
              pushToast('success', res.message);
              await refreshAll();
            }}
            onChangeSortMode={async (mode) => {
              setPrefs((p) => ({ ...p, appSortMode: mode }));
              await bridge.invoke('apps.setSort', { mode });
              await refreshAll();
            }}
            onPickFromScreen={handlePickScreenAndAdd}
            onBrowseManualFile={handleBrowseFileAndAdd}
            onRestoreOnlyProxy={async () => {
              const res = await bridge.invoke<OperationResult>('apps.restoreOnlyProxy');
              pushToast('success', res.message);
              await refreshAll();
            }}
            onUndoLastSave={async () => {
              const res = await bridge.invoke<OperationResult>('migration.restorePreviousSaved');
              pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
              await refreshAll();
            }}
            onPauseNormal15={async () => {
              const res = await bridge.invoke<OperationResult>('connect.pauseNormal', { minutes: 15 });
              pushToast(res.ok ? 'info' : 'error', res.message);
              await refreshAll();
            }}
            onResumeNormal={async () => {
              const res = await bridge.invoke<OperationResult>('connect.resumeNormal');
              pushToast(res.ok ? 'success' : 'error', res.message);
              await refreshAll();
            }}
            onGoSources={() => setActiveTab('sources')}
            onOpenConflicts={() => setConflictsModalOpen(true)}
            onReorderApps={async (orderedIds) => {
              await bridge.invoke('apps.setSort', { mode: 'manual', orderedIds });
              await refreshAll();
            }}
            onClearStaleExternalProxy={async () => {
              const res = await bridge.invoke<OperationResult>('network.clearStaleExternalProxy');
              pushToast(res.ok ? 'success' : 'warning', res.message, res.detail);
              await refreshAll();
            }}
            onOpenFirstPendingReview={() => {
              const hit = apps.find((a) => (a.pendingMembers?.length ?? 0) > 0);
              if (hit) setPolicyModal({ appId: hit.id });
            }}
          />
        )}

        {activeTab === 'sources' && (
          <SourcesPage
            sources={sources}
            routes={routes}
            apps={apps}
            defaultSourceId={defaultSourceId}
            onAddSource={() => {
              setPendingFirstPickItems([]);
              setAddSourceOpen(true);
            }}
            onRefreshSource={async (id) => {
              const res = await bridge.invoke<OperationResult>('sources.refresh', { id });
              pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
              await refreshAll();
            }}
            onDeleteSource={async (id) => {
              const res = await bridge.invoke<OperationResult>('sources.delete', { id });
              pushToast(res.ok ? 'info' : 'error', res.message, res.detail);
              await refreshAll();
            }}
            onRenameSource={async (id, name, autoUpdateHours) => {
              const res = await bridge.invoke<OperationResult>('sources.rename', { id, name, autoUpdateHours });
              pushToast(res.ok ? 'success' : 'error', res.message);
              await refreshAll();
            }}
            onLoadRawYaml={async (id) => {
              const r = await bridge.invoke<{ yaml: string }>('sources.getRawYaml', { id });
              return r?.yaml ?? '';
            }}
            onSaveRawYaml={async (id, yaml) => {
              const res = await bridge.invoke<OperationResult>('sources.saveRawYaml', { id, yaml });
              pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
              if (res.ok) await refreshAll();
              return res;
            }}
            onOpenAppPolicy={(app) => setPolicyModal({ appId: app.id })}
            onAddAppForSource={(sourceId) => {
              setAddAppModal({ open: true, presetSourceId: sourceId });
              loadCatalog('', false);
            }}
          />
        )}

        {activeTab === 'records' && (
          <RecordsPage
            activities={activities}
            connections={connections}
            connTotals={connTotals}
            channelSeries={channelSeries}
            effectiveRules={effectiveRules}
            logs={logs}
            privacyMaskIp={prefs.privacyMaskIp}
            hasPreviousSaved={hasPreviousSaved}
            onUndoRouteSwitch={async (routeId) => {
              const res = await bridge.invoke<OperationResult>('routes.undoSwitch', { routeId });
              pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
              await refreshAll();
            }}
            onUndoLastSave={async () => {
              const res = await bridge.invoke<OperationResult>('migration.restorePreviousSaved');
              pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
              await refreshAll();
            }}
            onCloseSelectedConnections={async (ids) => {
              const res = await bridge.invoke<OperationResult>('connections.closeSelected', { ids });
              pushToast(res.ok ? 'info' : 'error', res.message, res.detail);
              await refreshAll();
            }}
            onExportSanitizedDiagnostic={async () => {
              const res = await bridge.invoke<OperationResult>('diag.exportSanitized');
              if (res.ok) pushToast('success', res.message);
            }}
          />
        )}
        </div>
      </main>

      {/* ===== 弹窗集合 ===== */}
      {addSourceOpen && (
        <AddSourceModal
          pendingAssignApps={pendingFirstPickItems}
          onAddUrl={async (url, name, downloadMode, autoUpdateHours) => {
            const res = await bridge.invoke<OperationResult<{ source?: SourceRecord }>>('sources.addUrl', {
              url, name, downloadMode, autoUpdateHours,
            });
            return handleAfterSourceAdded(res);
          }}
          onAddText={async (name, text) => {
            const res = await bridge.invoke<OperationResult<{ source?: SourceRecord }>>('sources.addText', { name, text });
            return handleAfterSourceAdded(res);
          }}
          onImportClipboard={async () => {
            const res = await bridge.invoke<OperationResult<{ source?: SourceRecord }>>('sources.importClipboard');
            return handleAfterSourceAdded(res);
          }}
          onImportFile={async () => {
            const res = await bridge.invoke<OperationResult<{ source?: SourceRecord }>>('sources.importFile');
            return handleAfterSourceAdded(res);
          }}
          onAddStatic={async (payload) => {
            const res = await bridge.invoke<OperationResult<{ source?: SourceRecord }>>('sources.addStatic', payload);
            return handleAfterSourceAdded(res);
          }}
          onClose={() => {
            setAddSourceOpen(false);
            setPendingFirstPickItems([]);
          }}
        />
      )}

      {addAppModal.open && (
        <AddSoftwareModal
          catalog={catalog}
          catalogLoading={catalogLoading}
          sources={sources}
          routes={routes}
          apps={allApps}
          initialSourceId={addAppModal.presetSourceId}
          isGlobalPaused={prefs.scopeMode === 'ProxyAllRemaining' || prefs.scopeMode === 'DirectAllRemaining'}
          onSearchCatalog={(q) => loadCatalog(q, false)}
          onPickFromScreen={async () => { setAddAppModal({ open: false }); await handlePickScreenAndAdd(); }}
          onBrowseFile={async () => { setAddAppModal({ open: false }); await handleBrowseFileAndAdd(); }}
          onAddMultiple={assignMultipleItemsToSource}
          onOpenExistingApp={(bindingId) => setPolicyModal({ appId: bindingId })}
          onOpenAddSource={() => { setAddAppModal({ open: false }); setAddSourceOpen(true); }}
          onClose={() => setAddAppModal({ open: false })}
        />
      )}

      {quickSwapApp && (
        <QuickSwapSourceModal
          app={quickSwapApp}
          currentRoute={routeMap.get(quickSwapApp.routeId)}
          sources={sources}
          onQuickSwap={async (targetSourceId) => {
            const r = routeMap.get(quickSwapApp.routeId);
            const res = await bridge.invoke<OperationResult>('apps.updatePolicy', {
              appId: quickSwapApp.id,
              sourceId: targetSourceId || null,
              directOverride: targetSourceId === '',
              regionMode: r?.regionMode ?? 'Any',
              allowedRegions: r?.allowedRegions ?? [],
              switchMode: r?.switchMode ?? 'FaultOnly',
              pinnedNodeId: null,
              poolMode: r?.poolMode ?? 'AllAllowed',
              candidateNodeIds: [],
              protectFromGlobal: !!quickSwapApp.protectFromGlobal,
              isFixedExit: !!r?.isFixedExit,
              expectedExitIp: r?.expectedExitIp ?? '',
              allowUdp: r?.allowUdp ?? true,
              frontHopMode: r?.frontHopMode ?? 'Direct',
              frontHopNodeId: r?.fixedFrontHopNodeId ?? '',
              followAppAutoConnect: !!quickSwapApp.followAppAutoConnect,
              followAppAutoDisconnect: !!quickSwapApp.followAppAutoDisconnect,
              baselineMBps: r?.baselineMBps ?? 8.0,
              allowActiveProbe: !!r?.allowActiveThroughputProbe,
              dailyProbeBudgetMiB: r?.dailyProbeBudgetMiB ?? 10.0,
            });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onNeedDetailRechoose={(targetSourceId) => {
            setQuickSwapAppId(null);
            setPolicyModal({ appId: quickSwapApp.id, overrideSourceId: targetSourceId });
          }}
          onOpenAddSource={() => { setQuickSwapAppId(null); setAddSourceOpen(true); }}
          onClose={() => setQuickSwapAppId(null)}
        />
      )}

      {quickRegionApp && (
        <QuickRegionModal
          app={quickRegionApp}
          currentRoute={routeMap.get(quickRegionApp.routeId)}
          sources={sources}
          onQuickSetRegion={async (regionMode, allowedRegions) => {
            const r = routeMap.get(quickRegionApp.routeId);
            const sid = r?.allowedSourceIds?.[0] ?? '';
            if (!sid) return;
            const res = await bridge.invoke<OperationResult>('apps.updatePolicy', {
              appId: quickRegionApp.id,
              sourceId: sid,
              directOverride: false,
              regionMode,
              allowedRegions,
              switchMode: r?.switchMode === 'Locked' ? 'FaultOnly' : (r?.switchMode ?? 'FaultOnly'),
              pinnedNodeId: null,
              poolMode: r?.poolMode === 'ManualLock' ? 'AllAllowed' : (r?.poolMode ?? 'AllAllowed'),
              candidateNodeIds: [],
              protectFromGlobal: !!quickRegionApp.protectFromGlobal,
              isFixedExit: !!r?.isFixedExit,
              expectedExitIp: r?.expectedExitIp ?? '',
              allowUdp: r?.allowUdp ?? true,
              frontHopMode: r?.frontHopMode ?? 'Direct',
              frontHopNodeId: r?.fixedFrontHopNodeId ?? '',
              followAppAutoConnect: !!quickRegionApp.followAppAutoConnect,
              followAppAutoDisconnect: !!quickRegionApp.followAppAutoDisconnect,
              baselineMBps: r?.baselineMBps ?? 8.0,
              allowActiveProbe: !!r?.allowActiveThroughputProbe,
              dailyProbeBudgetMiB: r?.dailyProbeBudgetMiB ?? 10.0,
            });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onClose={() => setQuickRegionAppId(null)}
        />
      )}

      {policyApp && (
        <AppPolicyModal
          app={policyApp}
          route={routeMap.get(policyApp.routeId)}
          sources={sources}
          privacyMaskIp={prefs.privacyMaskIp}
          initialOverrideSourceId={policyModal?.overrideSourceId}
          onSavePolicy={async (payload) => {
            const res = await bridge.invoke<OperationResult>('apps.updatePolicy', payload);
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            if (res.ok) await refreshAll();
            return res;
          }}
          onRemoveApp={async () => {
            const res = await bridge.invoke<OperationResult>('apps.remove', { appId: policyApp.id });
            pushToast(res.ok ? 'info' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onToggleHidden={async () => {
            const res = await bridge.invoke<OperationResult>('apps.setHidden', { appId: policyApp.id, hidden: !policyApp.hidden });
            pushToast('info', res.message);
            await refreshAll();
          }}
          onOnlyProxyThis={async () => {
            const res = await bridge.invoke<OperationResult>('apps.onlyProxyThis', { appId: policyApp.id });
            pushToast(res.ok ? 'info' : 'error', res.message);
            await refreshAll();
          }}
          onProbeExit={async (routeId) => {
            const res = await bridge.invoke<IpProbeResult>('routes.probeExit', { routeId });
            if (res.ok) {
              pushToast('success', `实测出口：${res.exitIp}`, `${res.country} ${res.org}`);
              await refreshAll();
              return { ok: true, message: '实测完成', data: res };
            }
            pushToast('error', '实测出口失败', res.error);
            await refreshAll();
            return { ok: false, message: res.error || '实测失败', data: res };
          }}
          onMeasureRouteDelay={async (routeId) => {
            const res = await bridge.invoke<OperationResult>('routes.measureDelay', { routeId });
            pushToast(res.ok ? 'success' : 'warning', res.message, res.detail);
            await refreshAll();
          }}
          onUndoRouteSwitch={async (routeId) => {
            const res = await bridge.invoke<OperationResult>('routes.undoSwitch', { routeId });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onOpenLocation={(path) => { bridge.invoke('apps.openLocation', { path }); }}
          onCopyText={async (text) => {
            await bridge.invoke('clipboard.copy', { text });
            pushToast('info', '已复制到剪贴板');
          }}
          onCreateShortcut={async () => {
            const res = await bridge.invoke<OperationResult>('apps.createShortcut', { appId: policyApp.id, appName: policyApp.displayName });
            pushToast(res.ok ? 'success' : 'info', res.message, res.detail);
          }}
          onOpenAddSource={() => { setPolicyModal(null); setAddSourceOpen(true); }}
          onDiagnoseApp={async (appId, includeExitProbe) => {
            const rep = await bridge.invoke<AppDiagnosticReport>('apps.diagnose', { appId, includeExitProbe });
            await refreshAll();
            return rep;
          }}
          onCloseStaleConnections={async (appId) => {
            const res = await bridge.invoke<OperationResult>('apps.closeStaleConnections', { appId, onlyDirectOrMixed: false });
            pushToast(res.ok ? 'success' : 'warning', res.message, res.detail);
            await refreshAll();
          }}
          onSwitchFastest={async (routeId) => {
            const res = await bridge.invoke<OperationResult>('routes.switchFastest', { routeId });
            pushToast(res.ok ? 'success' : 'warning', res.message, res.detail);
            await refreshAll();
          }}
          onAcceptNewExit={async (routeId) => {
            const res = await bridge.invoke<OperationResult>('routes.acceptNewExit', { routeId });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onResolvePendingMember={async (appId, memberPath, accept) => {
            const res = await bridge.invoke<OperationResult>('apps.resolvePendingMember', { appId, memberPath, accept });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onClearStaleExternalProxy={async () => {
            const res = await bridge.invoke<OperationResult>('network.clearStaleExternalProxy');
            pushToast(res.ok ? 'success' : 'warning', res.message, res.detail);
            await refreshAll();
          }}
          onClose={() => setPolicyModal(null)}
        />
      )}

      {bulkAppIds && bulkApps.length > 0 && (
        <BulkAssignModal
          selectedApps={bulkApps}
          routes={routes}
          sources={sources}
          onApplyBulk={async (targetSourceId) => {
            const res = await bridge.invoke<OperationResult>('apps.bulkAssign', {
              appIds: bulkAppIds,
              sourceId: targetSourceId || null,
            });
            pushToast(res.ok ? 'success' : 'warning', res.message, res.detail);
            if (res.ok) await refreshAll();
            return res;
          }}
          onClose={() => setBulkAppIds(null)}
        />
      )}

      {modeModal.open && (
        <ModeScopeModal
          initialMode={modeModal.initialMode}
          prefs={prefs}
          sources={sources}
          apps={apps}
          onApplyScope={async (mode, defaultRestId, baseRuleId, globalId) => {
            const res = await bridge.invoke<OperationResult>('scope.setMode', {
              mode,
              defaultRemainingSourceId: defaultRestId,
              baseRuleSourceId: baseRuleId,
              globalProxySourceId: globalId,
            });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            if (res.ok) await refreshAll();
            return res;
          }}
          onOpenAddSource={() => { setModeModal((p) => ({ ...p, open: false })); setAddSourceOpen(true); }}
          onClose={() => setModeModal((p) => ({ ...p, open: false }))}
        />
      )}

      {entryModalOpen && (
        <EntryModeModal
          current={prefs.preferredTakeover}
          isOnline={isOnline}
          mixedPort={prefs.mixedPort}
          status={status}
          onSelectMode={async (mode: TakeoverMode) => {
            const next = { ...prefs, preferredTakeover: mode };
            const res = await bridge.invoke<OperationResult>('prefs.save', next as unknown as Record<string, unknown>);
            pushToast(res.ok ? 'success' : 'error', res.ok ? '已更新接入方式' : res.message, res.detail);
            await refreshAll();
          }}
          onOpenServiceSettings={() => setSettingsModal({ open: true, tab: 'service' })}
          onClose={() => setEntryModalOpen(false)}
        />
      )}

      {conflictsModalOpen && (status.duplicateConflicts?.length ?? 0) > 0 && (
        <DuplicateConflictModal
          conflicts={status.duplicateConflicts!}
          onResolve={async (keepBindingId, conflictingBindingIds) => {
            const res = await bridge.invoke<OperationResult>('apps.resolveConflict', { keepBindingId, conflictingBindingIds });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onClose={() => setConflictsModalOpen(false)}
        />
      )}

      {settingsModal.open && (
        <SettingsModal
          initialTab={settingsModal.tab}
          prefs={prefs}
          status={status}
          workspaces={workspaces}
          migrationPreview={migrationPreview}
          hasPreviousSaved={hasPreviousSaved}
          onSelectTakeoverMode={async (mode: TakeoverMode) => {
            const next = { ...prefs, preferredTakeover: mode };
            const res = await bridge.invoke<OperationResult>('prefs.save', next as unknown as Record<string, unknown>);
            pushToast(res.ok ? 'success' : 'error', res.ok ? '已更新接入方式' : res.message, res.detail);
            await refreshAll();
          }}
          onInstallService={async () => {
            const res = await bridge.invoke<OperationResult>('service.install');
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onUninstallService={async () => {
            const res = await bridge.invoke<OperationResult>('service.uninstall');
            pushToast(res.ok ? 'info' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onRetryLeaseRestore={async () => {
            const res = await bridge.invoke<OperationResult>('lease.retryRestore');
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onSavePrefs={async (next) => {
            const res = await bridge.invoke<OperationResult>('prefs.save', next as unknown as Record<string, unknown>);
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onSaveWorkspace={async (name, description, scopeMode) => {
            const res = await bridge.invoke<OperationResult>('workspaces.save', { name, description, scopeMode });
            pushToast(res.ok ? 'success' : 'error', res.message);
            await refreshAll();
          }}
          onApplyWorkspace={async (id, launchApps) => {
            const res = await bridge.invoke<OperationResult>('workspaces.apply', { id, launchApps });
            pushToast(res.ok ? 'success' : 'error', res.message);
            await refreshAll();
          }}
          onDeleteWorkspace={async (id) => {
            const res = await bridge.invoke<OperationResult>('workspaces.delete', { id });
            pushToast(res.ok ? 'info' : 'error', res.message);
            await refreshAll();
          }}
          onToggleMiniMonitor={async () => {
            await bridge.invoke('ui.toggleMiniMonitor');
          }}
          onExecuteMigration61={async () => {
            const res = await bridge.invoke<OperationResult>('migration.execute61');
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onRestorePreviousSaved={async () => {
            const res = await bridge.invoke<OperationResult>('migration.restorePreviousSaved');
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            await refreshAll();
          }}
          onExportBundle={async (passphrase, includeStaticPasswords) => {
            const res = await bridge.invoke<OperationResult>('diag.exportMigrationBundle', { passphrase, includeStaticPasswords });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            return res;
          }}
          onImportBundle={async (passphrase) => {
            const res = await bridge.invoke<OperationResult>('diag.importMigrationBundle', { passphrase });
            pushToast(res.ok ? 'success' : 'error', res.message, res.detail);
            if (res.ok) await refreshAll();
            return res;
          }}
          onOpenConflicts={() => setConflictsModalOpen(true)}
          onOpenDataDir={() => { bridge.invoke('settings.openDataDir'); }}
          onClose={() => setSettingsModal((p) => ({ ...p, open: false }))}
        />
      )}

      {/* 断开含受保护软件连接时的明确风险提示弹窗 */}
      {stopConfirmOpen && (
        <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) setStopConfirmOpen(false); }}>
          <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="断开连接确认">
            <div className="flex items-center justify-between mb-2">
              <h2 className="m-0 text-[18px] font-bold flex items-center gap-2">
                <AlertTriangle size={19} style={{ color: 'var(--warn)' }} />
                断开后将恢复原网络
              </h2>
              <button className="pp8-btn pp8-btn-plain p-1.5" onClick={() => setStopConfirmOpen(false)}>
                <X size={17} />
              </button>
            </div>
            <p className="text-[13.5px] leading-relaxed my-3" style={{ color: 'var(--txt)' }}>
              当前有 {status.protectedAppCount} 款受保护软件正在运行分流。断开连接后系统将停止接管并恢复原网络，这些软件后续的新连接可能直接联网。请先结束对固定出口敏感的操作。
            </p>
            <div className="flex justify-end gap-2 mt-4">
              <button className="pp8-btn pp8-btn-plain" onClick={() => setStopConfirmOpen(false)}>保持连接</button>
              <button
                className="pp8-btn pp8-btn-danger"
                onClick={async () => {
                  setStopConfirmOpen(false);
                  const res = await bridge.invoke<OperationResult>('connect.stop');
                  pushToast(res.ok ? 'info' : 'error', res.message, res.detail);
                  await refreshAll();
                }}
              >
                确认断开
              </button>
            </div>
          </div>
        </div>
      )}

      <ToastHost toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((x) => x.id !== id))} />
    </div>
  );
}

export default App;
