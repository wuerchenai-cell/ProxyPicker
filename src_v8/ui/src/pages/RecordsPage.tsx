import React, { useMemo, useState } from 'react';
import {
  History, Activity, Network, Terminal, Search, Undo2, Download, Unplug, ShieldCheck,
} from 'lucide-react';
import { formatBytes, formatRelativeTime, formatSpeed, sanitizeIpInText } from '../lib/format';
import type {
  ActivityEventRecord, LiveConnectionItem, KernelLogItem, EffectiveRuleItem,
  ChannelTimeSeriesPoint,
} from '../types';

const SERIES_COLORS = ['#1858da', '#0e7490', '#b45309', '#475569', '#2563eb', '#9a3412'];

interface RecordsPageProps {
  activities: ActivityEventRecord[];
  connections: LiveConnectionItem[];
  connTotals: { up: number; down: number };
  channelSeries: ChannelTimeSeriesPoint[];
  effectiveRules: EffectiveRuleItem[];
  logs: KernelLogItem[];
  privacyMaskIp: boolean;
  hasPreviousSaved: boolean;
  onUndoRouteSwitch: (routeId: string) => Promise<void>;
  onUndoLastSave: () => Promise<void>;
  onCloseSelectedConnections: (ids: string[]) => Promise<void>;
  onExportSanitizedDiagnostic: () => Promise<void>;
}

export const RecordsPage: React.FC<RecordsPageProps> = ({
  activities,
  connections,
  connTotals,
  channelSeries,
  effectiveRules,
  logs,
  privacyMaskIp,
  hasPreviousSaved,
  onUndoRouteSwitch,
  onUndoLastSave,
  onCloseSelectedConnections,
  onExportSanitizedDiagnostic,
}) => {
  const [subTab, setSubTab] = useState<'timeline' | 'chart' | 'connections' | 'rules'>('timeline');
  const [q, setQ] = useState('');
  const [selectedConnIds, setSelectedConnIds] = useState<string[]>([]);
  const [onlyDirectOrWarn, setOnlyDirectOrWarn] = useState(false);

  const filteredActivities = useMemo(() => {
    const k = q.trim().toLowerCase();
    return activities.filter((a) => !k || `${a.title} ${a.detail} ${a.category}`.toLowerCase().includes(k));
  }, [activities, q]);

  const filteredConns = useMemo(() => {
    const k = q.trim().toLowerCase();
    return connections.filter((c) => {
      if (onlyDirectOrWarn && !c.chains.some((x) => x.toUpperCase() === 'DIRECT' || x.toUpperCase() === 'REJECT'))
        return false;
      return !k || `${c.process} ${c.host} ${c.rule} ${c.chains.join(' ')}`.toLowerCase().includes(k);
    });
  }, [connections, q, onlyDirectOrWarn]);

  // 汇总分通道实时对照曲线（T67-A14：同时间轴对照各通道，单条连接绝不重复计数）
  const chartData = useMemo(() => {
    const channelKeys = new Map<string, string>();
    for (const pt of channelSeries) {
      for (const [k, label] of Object.entries(pt.channelLabels || {})) {
        channelKeys.set(k, label);
      }
    }
    const keys = Array.from(channelKeys.entries());
    let maxBps = 1024;
    for (const pt of channelSeries) {
      for (const v of Object.values(pt.downBytesPerSecByChannel || {})) {
        if (v > maxBps) maxBps = v;
      }
    }
    return { keys, maxBps };
  }, [channelSeries]);

  const toggleConn = (id: string) =>
    setSelectedConnIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  return (
    <section className="pp8-sheet">
      <div className="pp8-toolbar">
        <div className="flex items-center gap-1.5 flex-wrap">
          <button className={`pp8-pill ${subTab === 'timeline' ? 'active' : ''}`} onClick={() => setSubTab('timeline')}>
            <History size={13} />操作与换线 ({activities.length})
          </button>
          <button className={`pp8-pill ${subTab === 'chart' ? 'active' : ''}`} onClick={() => setSubTab('chart')}>
            <Activity size={13} />分通道对照曲线
          </button>
          <button className={`pp8-pill ${subTab === 'connections' ? 'active' : ''}`} onClick={() => setSubTab('connections')}>
            <Network size={13} />实时连接 ({connections.length})
          </button>
          <button className={`pp8-pill ${subTab === 'rules' ? 'active' : ''}`} onClick={() => setSubTab('rules')}>
            <Terminal size={13} />生效规则与日志
          </button>
        </div>

        <div className="flex items-center gap-2 ml-auto flex-wrap">
          <div className="pp8-search">
            <Search size={14} />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="检索软件、线路或原因"
              aria-label="检索记录"
            />
          </div>
          {hasPreviousSaved && (
            <button className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[34px] text-[12.5px]" onClick={onUndoLastSave}>
              <Undo2 size={13} />撤销上次设置
            </button>
          )}
          <button
            className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[34px] text-[12.5px]"
            title="导出脱敏诊断报告（绝不含订阅链接、密码与令牌）"
            onClick={onExportSanitizedDiagnostic}
          >
            <Download size={13} />脱敏诊断
          </button>
        </div>
      </div>

      {/* 子页 1：操作与自动换线时间线 */}
      {subTab === 'timeline' && (
        <div className="divide-y" style={{ borderColor: 'var(--soft)' }}>
          {filteredActivities.length === 0 ? (
            <div className="py-12 text-center text-[13.5px]" style={{ color: 'var(--txt)' }}>
              暂无匹配的审计或换线记录。
            </div>
          ) : (
            filteredActivities.map((ev) => (
              <div key={ev.id} className="px-6 py-4 flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <div className="font-semibold text-[14px]" style={{ color: ev.level === 'error' ? 'var(--danger)' : ev.level === 'warn' ? 'var(--warn)' : 'var(--fg)' }}>
                    {sanitizeIpInText(ev.title, privacyMaskIp)}
                  </div>
                  {ev.detail && (
                    <div className="text-[13px] mt-1 leading-relaxed" style={{ color: 'var(--txt)' }}>
                      {sanitizeIpInText(ev.detail, privacyMaskIp)}
                    </div>
                  )}
                  <div className="text-[12px] mt-1" style={{ color: 'var(--txt)' }}>
                    {formatRelativeTime(ev.atUtc)}
                  </div>
                </div>
                {ev.undoSwitchId && ev.routeId && (
                  <button
                    className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[32px] text-[12.5px] shrink-0"
                    onClick={() => onUndoRouteSwitch(ev.routeId!)}
                  >
                    <Undo2 size={13} />撤销换线
                  </button>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {/* 子页 2：T67-A14 分通道同时间轴实时对照曲线 */}
      {subTab === 'chart' && (
        <div className="p-6 border-t" style={{ borderColor: 'var(--soft)' }}>
          <div className="flex items-center justify-between gap-2 mb-3 flex-wrap">
            <div>
              <h3 className="m-0 text-[15px] font-bold">分通道实时下载速率对照（同时间轴 · 单连接不重计）</h3>
              <p className="m-0 mt-0.5 text-[12.5px]" style={{ color: 'var(--txt)' }}>
                纵轴峰值 {formatSpeed(chartData.maxBps)} · 空闲通道自动归零，与后台自动换线监测器及悬浮窗共享同一采样源。
              </p>
            </div>
            <div className="flex items-center gap-3 flex-wrap">
              {chartData.keys.map(([k, label], idx) => {
                const latest = channelSeries[channelSeries.length - 1]?.downBytesPerSecByChannel?.[k] ?? 0;
                return (
                  <span key={k} className="inline-flex items-center gap-1.5 text-[12.5px] font-semibold">
                    <span className="inline-block w-2.5 h-2.5 rounded-full" style={{ background: SERIES_COLORS[idx % SERIES_COLORS.length] }} />
                    {label}：{formatSpeed(latest)}
                  </span>
                );
              })}
            </div>
          </div>

          {channelSeries.length < 2 || chartData.keys.length === 0 ? (
            <div className="rounded-xl border py-12 text-center text-[13.5px]" style={{ borderColor: 'var(--line)', background: 'var(--light)', color: 'var(--txt)' }}>
              连接并产生真实流量后，这里会自动绘制不同软件/订阅通道的实时对比曲线。
            </div>
          ) : (
            <div className="rounded-xl border p-3 overflow-hidden" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
              <svg viewBox="0 0 800 220" className="w-full h-[220px]" role="img" aria-label="分通道实时流量对比曲线">
                {[0.25, 0.5, 0.75, 1].map((g) => (
                  <line key={g} x1="0" y1={200 - g * 180} x2="800" y2={200 - g * 180} stroke="var(--soft)" strokeDasharray="4 4" />
                ))}
                {chartData.keys.map(([k], idx) => {
                  const pts = channelSeries.map((pt, i) => {
                    const x = (i / Math.max(1, channelSeries.length - 1)) * 780 + 10;
                    const v = pt.downBytesPerSecByChannel?.[k] ?? 0;
                    const y = 200 - (v / Math.max(1, chartData.maxBps)) * 180;
                    return `${x.toFixed(1)},${y.toFixed(1)}`;
                  });
                  return (
                    <polyline
                      key={k}
                      fill="none"
                      stroke={SERIES_COLORS[idx % SERIES_COLORS.length]}
                      strokeWidth="2.5"
                      strokeLinejoin="round"
                      strokeLinecap="round"
                      points={pts.join(' ')}
                    />
                  );
                })}
              </svg>
            </div>
          )}
        </div>
      )}

      {/* 子页 3：实时连接与定向重连（T67-D02 / T77-37） */}
      {subTab === 'connections' && (
        <div className="border-t" style={{ borderColor: 'var(--soft)' }}>
          <div className="px-6 py-3 flex items-center justify-between gap-2 flex-wrap" style={{ background: 'var(--light)' }}>
            <div className="text-[13px] flex items-center gap-3 flex-wrap" style={{ color: 'var(--txt)' }}>
              <span>累计下载 <b>{formatBytes(connTotals.down)}</b> · 上传 <b>{formatBytes(connTotals.up)}</b></span>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={onlyDirectOrWarn} onChange={(e) => setOnlyDirectOrWarn(e.target.checked)} className="w-3.5 h-3.5 accent-[#1858da]" />
                只看直连 / 阻断流
              </label>
            </div>
            <div className="flex items-center gap-2">
              {selectedConnIds.length > 0 && (
                <button
                  className="pp8-btn pp8-btn-danger py-1 px-3 min-h-[30px] text-[12.5px]"
                  onClick={async () => {
                    const ids = [...selectedConnIds];
                    setSelectedConnIds([]);
                    await onCloseSelectedConnections(ids);
                  }}
                >
                  <Unplug size={13} />定向断开已选 ({selectedConnIds.length})
                </button>
              )}
            </div>
          </div>

          <div className="divide-y max-h-[54vh] overflow-y-auto" style={{ borderColor: 'var(--soft)' }}>
            {filteredConns.length === 0 ? (
              <div className="py-12 text-center text-[13.5px]" style={{ color: 'var(--txt)' }}>当前没有匹配的活跃连接。</div>
            ) : (
              filteredConns.map((c) => {
                const checked = selectedConnIds.includes(c.id);
                const hostLabel = sanitizeIpInText(c.host || c.destinationIp, privacyMaskIp);
                return (
                  <label key={c.id} className="px-6 py-3 flex items-center gap-3 cursor-pointer hover:bg-[var(--hover)]">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleConn(c.id)}
                      className="w-4 h-4 accent-[#1858da] shrink-0"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="text-[13.5px] font-semibold truncate">
                        {c.process || '未知进程'} <span className="font-normal font-mono text-[12.5px]" style={{ color: 'var(--txt)' }}>→ {hostLabel}:{c.destinationPort}</span>
                      </div>
                      <div className="text-[12px] truncate mt-0.5" style={{ color: 'var(--txt)' }}>
                        路径：{c.chains.join(' → ')} · 规则：{c.rule}
                      </div>
                    </div>
                    <div className="text-right text-[12px] font-mono shrink-0" style={{ color: 'var(--txt)' }}>
                      ↓ {formatBytes(c.download)} / ↑ {formatBytes(c.upload)}
                    </div>
                  </label>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* 子页 4：生效规则顺序查看器与内核日志 */}
      {subTab === 'rules' && (
        <div className="p-6 border-t grid grid-cols-1 lg:grid-cols-2 gap-5" style={{ borderColor: 'var(--soft)' }}>
          <div>
            <h3 className="m-0 mb-2 text-[14.5px] font-bold flex items-center gap-1.5">
              <ShieldCheck size={15} style={{ color: 'var(--brand)' }} />当前生效规则顺序（{effectiveRules.length}）
            </h3>
            <div className="rounded-xl border max-h-[48vh] overflow-y-auto divide-y font-mono text-[12px]" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
              {effectiveRules.length === 0 ? (
                <div className="p-6 text-center font-sans" style={{ color: 'var(--txt)' }}>连接后展示真实编译下发的规则顺序。</div>
              ) : (
                effectiveRules.map((r) => (
                  <div key={r.index} className="px-3 py-2">
                    <div className="font-sans text-[11.5px]" style={{ color: 'var(--txt)' }}>#{r.index} · {r.source}</div>
                    <div className="break-all mt-0.5">{r.expression}</div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div>
            <h3 className="m-0 mb-2 text-[14.5px] font-bold">内核日志（脱敏 · {logs.length}）</h3>
            <div className="rounded-xl border max-h-[48vh] overflow-y-auto divide-y font-mono text-[12px]" style={{ borderColor: 'var(--line)', background: 'var(--light)' }}>
              {logs.length === 0 ? (
                <div className="p-6 text-center font-sans" style={{ color: 'var(--txt)' }}>暂无内核日志。</div>
              ) : (
                logs.slice(-150).reverse().map((l, i) => (
                  <div key={i} className="px-3 py-1.5 break-all">
                    <span style={{ color: 'var(--txt)' }}>[{l.time}]</span> {sanitizeIpInText(l.message, privacyMaskIp)}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
