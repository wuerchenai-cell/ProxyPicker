import React, { useState } from 'react';
import {
  Plus, RefreshCw, Trash2, Pencil, Code2, ChevronRight, X, Link2, FileText, ClipboardPaste, Server,
} from 'lucide-react';
import { AppIcon, SourceStamp } from '../components/AppIcon';
import { formatBytes, formatRelativeTime } from '../lib/format';
import type { SourceRecord, RouteProfile, AppBindingRecord, OperationResult } from '../types';

interface SourcesPageProps {
  sources: SourceRecord[];
  routes: RouteProfile[];
  apps: AppBindingRecord[];
  defaultSourceId: string;
  onAddSource: () => void;
  onRefreshSource: (id: string) => Promise<void>;
  onDeleteSource: (id: string) => Promise<void>;
  onRenameSource: (id: string, name: string, autoUpdateHours: number) => Promise<void>;
  onLoadRawYaml: (id: string) => Promise<string>;
  onSaveRawYaml: (id: string, yaml: string) => Promise<OperationResult>;
  onOpenAppPolicy: (app: AppBindingRecord) => void;
  onAddAppForSource: (sourceId: string) => void;
}

export const SourcesPage: React.FC<SourcesPageProps> = ({
  sources,
  routes,
  apps,
  defaultSourceId,
  onAddSource,
  onRefreshSource,
  onDeleteSource,
  onRenameSource,
  onLoadRawYaml,
  onSaveRawYaml,
  onOpenAppPolicy,
  onAddAppForSource,
}) => {
  const [busyId, setBusyId] = useState('');
  const [renaming, setRenaming] = useState<{ id: string; name: string; hours: number } | null>(null);
  const [yamlModal, setYamlModal] = useState<{ id: string; name: string; content: string } | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<SourceRecord | null>(null);

  const routeMap = new Map(routes.map((r) => [r.id, r]));

  const getUsersOfSource = (sourceId: string) =>
    apps.filter((a) => {
      if (a.directOverride || !a.routeId) return false;
      const r = routeMap.get(a.routeId);
      return !!r && r.allowedSourceIds.includes(sourceId);
    });

  return (
    <section className="pp8-sheet">
      <div className="pp8-toolbar">
        <h2>
          订阅与独立落地
          <span className="pp8-count">{sources.length}</span>
        </h2>
        <span className="text-[13px]" style={{ color: 'var(--txt)' }}>
          多份订阅完全独立并行，同名节点与规则互不冲突。
        </span>
        <button className="pp8-btn pp8-btn-primary ml-auto" onClick={onAddSource}>
          <Plus size={16} />
          新增订阅
        </button>
      </div>

      {sources.length === 0 ? (
        <div className="py-14 px-6 text-center">
          <p className="m-0 text-[15px] font-semibold">还没有添加任何订阅或独立落地</p>
          <p className="m-0 mt-1.5 text-[13.5px]" style={{ color: 'var(--txt)' }}>
            支持同时导入任意多份 Clash 订阅链接、本地 YAML、分享链接，或独立 SOCKS5/HTTP 固定落地。
          </p>
          <button className="pp8-btn pp8-btn-primary mt-5" onClick={onAddSource}>
            <Plus size={16} />
            立即添加第一份订阅
          </button>
        </div>
      ) : (
        sources.map((src, idx) => {
          const users = getUsersOfSource(src.id);
          const isDefault = src.id === defaultSourceId;
          return (
            <div key={src.id} className="px-6 py-5 border-t" style={{ borderColor: 'var(--line)' }}>
              <div className="flex items-center gap-3 flex-wrap">
                <SourceStamp index={idx} />
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h3 className="m-0 text-[16px] font-bold">{src.name}</h3>
                    {src.kind === 'StaticChannel' && (
                      <span className="text-[11.5px] font-semibold px-2 py-0.5 rounded-md" style={{ background: 'var(--tint)', color: 'var(--brand)' }}>
                        独立静态落地
                      </span>
                    )}
                    {isDefault && (
                      <span className="text-[11.5px] font-semibold px-2 py-0.5 rounded-md" style={{ background: 'var(--mute)', color: 'var(--fg)' }}>
                        当前默认来源
                      </span>
                    )}
                  </div>
                  <div className="text-[12.5px] mt-0.5 flex items-center gap-2 flex-wrap" style={{ color: src.lastError ? 'var(--warn)' : 'var(--txt)' }}>
                    <span>{src.enabled ? `${src.nodeCount} 个节点` : '已停用'}</span>
                    <span>·</span>
                    <span>更新于 {formatRelativeTime(src.lastUpdatedAtUtc)}</span>
                    {src.hasQuota && src.totalBytes > 0 && (
                      <>
                        <span>·</span>
                        <span>已用 {formatBytes(src.uploadBytes + src.downloadBytes)} / {formatBytes(src.totalBytes)}</span>
                      </>
                    )}
                    {src.autoUpdateHours > 0 && (
                      <>
                        <span>·</span>
                        <span>每 {src.autoUpdateHours} 小时自动更新</span>
                      </>
                    )}
                    {src.lastError && <span>· 异常：{src.lastError}</span>}
                  </div>
                </div>

                <div className="flex items-center gap-1.5 ml-auto flex-wrap">
                  <button
                    className="pp8-btn pp8-btn-plain text-[13px] py-1 px-2.5 min-h-[32px]"
                    onClick={() => setRenaming({ id: src.id, name: src.name, hours: src.autoUpdateHours })}
                  >
                    <Pencil size={13} />
                    改名
                  </button>
                  {src.kind === 'SubscriptionUrl' && (
                    <button
                      className="pp8-btn pp8-btn-outline text-[13px] py-1 px-2.5 min-h-[32px]"
                      disabled={busyId === src.id}
                      onClick={async () => {
                        setBusyId(src.id);
                        try { await onRefreshSource(src.id); } finally { setBusyId(''); }
                      }}
                    >
                      <RefreshCw size={13} className={busyId === src.id ? 'animate-spin' : ''} />
                      刷新
                    </button>
                  )}
                  {src.kind !== 'StaticChannel' && (
                    <button
                      className="pp8-btn pp8-btn-outline text-[13px] py-1 px-2.5 min-h-[32px]"
                      onClick={async () => {
                        const yaml = await onLoadRawYaml(src.id);
                        setYamlModal({ id: src.id, name: src.name, content: yaml });
                      }}
                    >
                      <Code2 size={13} />
                      YAML
                    </button>
                  )}
                  <button
                    className="pp8-btn pp8-btn-plain text-[13px] py-1 px-2.5 min-h-[32px]"
                    style={{ color: 'var(--danger)' }}
                    onClick={() => setConfirmDelete(src)}
                  >
                    <Trash2 size={13} />
                    删除
                  </button>
                </div>
              </div>

              {/* 来源反查：展示当前使用此订阅的全部软件胶囊（点击直达编辑）+ 直接添加软件 */}
              <div className="flex items-center gap-2 flex-wrap mt-3.5">
                {users.map((app) => (
                  <button
                    key={app.id}
                    className="pp8-btn pp8-btn-outline py-1 px-2.5 min-h-[34px] text-[13px] font-medium"
                    style={{ background: 'var(--light)' }}
                    onClick={() => onOpenAppPolicy(app)}
                  >
                    <AppIcon iconDataUrl={app.iconDataUrl} needsLightBackdrop={app.iconNeedsLightBackdrop} size={20} />
                    <span>{app.displayName}</span>
                    <ChevronRight size={13} style={{ color: 'var(--txt)' }} />
                  </button>
                ))}
                <button
                  className="pp8-btn pp8-btn-plain py-1 px-2.5 min-h-[34px] text-[13px]"
                  style={{ color: 'var(--brand)' }}
                  disabled={!src.enabled}
                  onClick={() => onAddAppForSource(src.id)}
                >
                  <Plus size={14} />
                  添加软件到此订阅
                </button>
              </div>
            </div>
          );
        })
      )}

      {/* 改名与定时更新弹窗 */}
      {renaming && (
        <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) setRenaming(null); }}>
          <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="修改订阅设置">
            <div className="flex items-center justify-between mb-3">
              <h2 className="m-0 text-[18px] font-bold">修改订阅名称与更新周期</h2>
              <button className="pp8-btn pp8-btn-plain p-1.5" onClick={() => setRenaming(null)}><X size={17} /></button>
            </div>
            <label className="block text-[13.5px] font-semibold mb-1.5">显示名称</label>
            <input
              className="pp8-input"
              value={renaming.name}
              onChange={(e) => setRenaming({ ...renaming, name: e.target.value })}
            />
            <label className="block text-[13.5px] font-semibold mt-4 mb-1.5">自动更新间隔（小时，0 为手动更新）</label>
            <input
              type="number"
              min={0}
              max={168}
              className="pp8-input"
              value={renaming.hours}
              onChange={(e) => setRenaming({ ...renaming, hours: Math.max(0, Number(e.target.value) || 0) })}
            />
            <div className="flex justify-end gap-2 mt-5">
              <button className="pp8-btn pp8-btn-plain" onClick={() => setRenaming(null)}>取消</button>
              <button
                className="pp8-btn pp8-btn-primary"
                disabled={!renaming.name.trim()}
                onClick={async () => {
                  await onRenameSource(renaming.id, renaming.name.trim(), renaming.hours);
                  setRenaming(null);
                }}
              >
                保存名称
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 原始 YAML 编辑器 */}
      {yamlModal && (
        <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) setYamlModal(null); }}>
          <div className="pp8-modal wide" role="dialog" aria-modal="true" aria-label="编辑订阅原始 YAML">
            <div className="flex items-center justify-between mb-2">
              <h2 className="m-0 text-[18px] font-bold">原始配置 · {yamlModal.name}</h2>
              <button className="pp8-btn pp8-btn-plain p-1.5" onClick={() => setYamlModal(null)}><X size={17} /></button>
            </div>
            <p className="m-0 mb-3 text-[12.5px]" style={{ color: 'var(--txt)' }}>
              保存前会经过内置 Mihomo 内核语法预检；未通过预检绝不覆盖原配置。
            </p>
            <textarea
              className="pp8-textarea font-mono text-[12.5px]"
              rows={16}
              value={yamlModal.content}
              onChange={(e) => setYamlModal({ ...yamlModal, content: e.target.value })}
            />
            <div className="flex justify-end gap-2 mt-4">
              <button className="pp8-btn pp8-btn-plain" onClick={() => setYamlModal(null)}>取消</button>
              <button
                className="pp8-btn pp8-btn-primary"
                onClick={async () => {
                  const res = await onSaveRawYaml(yamlModal.id, yamlModal.content);
                  if (res.ok) setYamlModal(null);
                }}
              >
                预检并保存
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 删除订阅影响确认 */}
      {confirmDelete && (
        <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) setConfirmDelete(null); }}>
          <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="确认删除订阅">
            <div className="flex items-center justify-between mb-2">
              <h2 className="m-0 text-[18px] font-bold">删除「{confirmDelete.name}」</h2>
              <button className="pp8-btn pp8-btn-plain p-1.5" onClick={() => setConfirmDelete(null)}><X size={17} /></button>
            </div>
            <p className="text-[13.5px] leading-relaxed" style={{ color: 'var(--txt)' }}>
              当前有 {getUsersOfSource(confirmDelete.id).length} 款软件正在使用此订阅。删除后这些软件的新连接将暂停保护，绝不会自动改走其他订阅或偷走直连。其他订阅与软件不受影响。
            </p>
            <div className="flex justify-end gap-2 mt-5">
              <button className="pp8-btn pp8-btn-plain" onClick={() => setConfirmDelete(null)}>取消</button>
              <button
                className="pp8-btn pp8-btn-danger"
                onClick={async () => {
                  const id = confirmDelete.id;
                  setConfirmDelete(null);
                  await onDeleteSource(id);
                }}
              >
                确认删除
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};

/* 新增订阅弹窗（支持首次多选软件后创建并一次完成分配，绝不强制选用途！） */
export const AddSourceModal: React.FC<{
  pendingAssignApps: { displayName: string }[];
  onAddUrl: (url: string, name: string, downloadMode: string, autoUpdateHours: number) => Promise<OperationResult<{ source?: SourceRecord }>>;
  onAddText: (name: string, text: string) => Promise<OperationResult<{ source?: SourceRecord }>>;
  onImportClipboard: () => Promise<OperationResult<{ source?: SourceRecord }>>;
  onImportFile: () => Promise<OperationResult<{ source?: SourceRecord }>>;
  onAddStatic: (payload: Record<string, unknown>) => Promise<OperationResult<{ source?: SourceRecord }>>;
  onClose: () => void;
}> = ({
  pendingAssignApps,
  onAddUrl,
  onAddText,
  onImportClipboard,
  onImportFile,
  onAddStatic,
  onClose,
}) => {
  const [kind, setKind] = useState<'url' | 'text' | 'static'>('url');
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [dlMode, setDlMode] = useState('Auto');
  const [autoHours, setAutoHours] = useState(12);
  const [rawText, setRawText] = useState('');
  const [stProto, setStProto] = useState('socks5');
  const [stServer, setStServer] = useState('');
  const [stPort, setStPort] = useState(1080);
  const [stUser, setStUser] = useState('');
  const [stPwd, setStPwd] = useState('');
  const [stExpectedIp, setStExpectedIp] = useState('');
  const [stUdp, setStUdp] = useState(false);
  const [busy, setBusy] = useState(false);

  const submitLabel = pendingAssignApps.length > 0
    ? `创建并分配给 ${pendingAssignApps.length} 款软件`
    : '添加订阅';

  return (
    <div className="pp8-backdrop" onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="pp8-modal" role="dialog" aria-modal="true" aria-label="添加订阅或独立落地">
        <div className="flex items-center justify-between mb-3">
          <h2 className="m-0 text-[18px] font-bold">添加订阅或独立落地</h2>
          <button className="pp8-btn pp8-btn-plain p-1.5" onClick={onClose}><X size={17} /></button>
        </div>

        {pendingAssignApps.length > 0 && (
          <div className="pp8-callout mb-3">
            添加成功后将直接分配给：{pendingAssignApps.map((a) => a.displayName).join('、')}（默认不限地区，稍后可随时单独调整）。
          </div>
        )}

        <div className="flex items-center gap-1.5 flex-wrap mb-4">
          <button className={`pp8-pill ${kind === 'url' ? 'active' : ''}`} onClick={() => setKind('url')}>
            <Link2 size={13} />订阅链接
          </button>
          <button className={`pp8-pill ${kind === 'text' ? 'active' : ''}`} onClick={() => setKind('text')}>
            <FileText size={13} />YAML / 分享文本
          </button>
          <button className={`pp8-pill ${kind === 'static' ? 'active' : ''}`} onClick={() => setKind('static')}>
            <Server size={13} />独立 SOCKS5 / HTTP 落地
          </button>
          <button
            className="pp8-pill ml-auto"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                const res = await onImportClipboard();
                if (res.ok) onClose();
              } finally { setBusy(false); }
            }}
          >
            <ClipboardPaste size={13} />剪贴板导入
          </button>
          <button
            className="pp8-pill"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                const res = await onImportFile();
                if (res.ok) onClose();
              } finally { setBusy(false); }
            }}
          >
            本地文件
          </button>
        </div>

        <label className="block text-[13.5px] font-semibold mb-1.5">自定义名称（可随时修改，不限制用途）</label>
        <input
          className="pp8-input"
          placeholder="例如：主订阅、备用订阅、东京独享等"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />

        {kind === 'url' && (
          <div className="mt-3.5 flex flex-col gap-3">
            <div>
              <label className="block text-[13.5px] font-semibold mb-1.5">订阅链接 URL</label>
              <input
                className="pp8-input"
                placeholder="https://..."
                value={url}
                onChange={(e) => setUrl(e.target.value)}
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[13px] font-semibold mb-1">拉取通道</label>
                <select className="pp8-select" value={dlMode} onChange={(e) => setDlMode(e.target.value)}>
                  <option value="Auto">自动（直连优先）</option>
                  <option value="Direct">仅直连拉取</option>
                  <option value="CoreProxy">仅经当前代理拉取</option>
                </select>
              </div>
              <div>
                <label className="block text-[13px] font-semibold mb-1">定时更新（小时）</label>
                <input
                  type="number"
                  min={0}
                  max={168}
                  className="pp8-input"
                  value={autoHours}
                  onChange={(e) => setAutoHours(Math.max(0, Number(e.target.value) || 0))}
                />
              </div>
            </div>
          </div>
        )}

        {kind === 'text' && (
          <div className="mt-3.5">
            <label className="block text-[13.5px] font-semibold mb-1.5">Clash YAML 或分享链接（支持 vless / vmess / trojan / ss / hysteria2）</label>
            <textarea
              className="pp8-textarea font-mono text-[12.5px]"
              rows={8}
              placeholder="粘贴订阅 YAML 或多行节点链接…"
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
            />
          </div>
        )}

        {kind === 'static' && (
          <div className="mt-3.5 flex flex-col gap-3">
            <div className="grid grid-cols-3 gap-2.5">
              <div>
                <label className="block text-[13px] font-semibold mb-1">协议</label>
                <select className="pp8-select" value={stProto} onChange={(e) => setStProto(e.target.value)}>
                  <option value="socks5">SOCKS5</option>
                  <option value="http">HTTP</option>
                </select>
              </div>
              <div>
                <label className="block text-[13px] font-semibold mb-1">入口服务器</label>
                <input className="pp8-input" placeholder="IP 或域名" value={stServer} onChange={(e) => setStServer(e.target.value)} />
              </div>
              <div>
                <label className="block text-[13px] font-semibold mb-1">端口</label>
                <input type="number" className="pp8-input" value={stPort} onChange={(e) => setStPort(Number(e.target.value) || 1080)} />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-[13px] font-semibold mb-1">用户名（可选）</label>
                <input className="pp8-input" value={stUser} onChange={(e) => setStUser(e.target.value)} />
              </div>
              <div>
                <label className="block text-[13px] font-semibold mb-1">密码（本机 DPAPI 加密）</label>
                <input type="password" className="pp8-input" value={stPwd} onChange={(e) => setStPwd(e.target.value)} />
              </div>
            </div>
            <div>
              <label className="block text-[13px] font-semibold mb-1">预期公网出口 IP（可选，用于固定出口漂移核对）</label>
              <input className="pp8-input" placeholder="留空则不限制预期出口 IP" value={stExpectedIp} onChange={(e) => setStExpectedIp(e.target.value)} />
            </div>
            <label className="flex items-center gap-2 text-[13px]">
              <input type="checkbox" checked={stUdp} onChange={(e) => setStUdp(e.target.checked)} className="w-4 h-4 accent-[#1858da]" />
              允许 UDP 转发（关闭时对绑定该通道的 UDP/QUIC 明确拦截防直连泄露）
            </label>
          </div>
        )}

        <div className="flex justify-end gap-2 mt-5">
          <button className="pp8-btn pp8-btn-plain" onClick={onClose}>取消</button>
          <button
            className="pp8-btn pp8-btn-primary"
            disabled={
              busy ||
              (kind === 'url' && !url.trim()) ||
              (kind === 'text' && !rawText.trim()) ||
              (kind === 'static' && (!stServer.trim() || stPort <= 0))
            }
            onClick={async () => {
              setBusy(true);
              try {
                let res: OperationResult<{ source?: SourceRecord }>;
                if (kind === 'url') res = await onAddUrl(url.trim(), name.trim(), dlMode, autoHours);
                else if (kind === 'text') res = await onAddText(name.trim() || '本地订阅', rawText);
                else res = await onAddStatic({
                  name: name.trim() || `${stServer}:${stPort}`,
                  protocol: stProto,
                  server: stServer.trim(),
                  port: stPort,
                  username: stUser.trim(),
                  plainPasswordInput: stPwd,
                  expectedExitIp: stExpectedIp.trim(),
                  allowUdp: stUdp,
                  createRoute: false,
                });
                if (res.ok) onClose();
              } finally { setBusy(false); }
            }}
          >
            {busy ? '正在校验并保存…' : submitLabel}
          </button>
        </div>
      </div>
    </div>
  );
};
