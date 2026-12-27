import React from 'react';
import { AppWindow, ArrowRight } from 'lucide-react';
import type { RouteProfile, SourceRecord } from '../types';

export const REGION_OPTIONS: { code: string; label: string }[] = [
  { code: 'JP', label: '日本' },
  { code: 'SG', label: '新加坡' },
  { code: 'US', label: '美国' },
  { code: 'HK', label: '中国香港' },
  { code: 'TW', label: '中国台湾' },
  { code: 'KR', label: '韩国' },
  { code: 'DE', label: '德国' },
  { code: 'GB', label: '英国' },
  { code: 'NL', label: '荷兰' },
  { code: 'CA', label: '加拿大' },
  { code: 'AU', label: '澳大利亚' },
  { code: 'FR', label: '法国' },
];

export function formatRegionLabel(code?: string): string {
  if (!code) return '不限地区';
  const hit = REGION_OPTIONS.find((r) => r.code.toUpperCase() === code.toUpperCase());
  return hit ? hit.label : code.toUpperCase();
}

export function formatRouteRegions(route?: RouteProfile): string {
  if (!route) return '—';
  if (route.regionMode === 'Any') return '不限地区';
  if (route.regionMode === 'SameAsAnchor') return `同区 (${formatRegionLabel(route.anchorRegionCode)})`;
  if (!route.allowedRegions || route.allowedRegions.length === 0) return '不限地区';
  return route.allowedRegions.map(formatRegionLabel).join(' / ');
}

export function formatRouteMethod(route?: RouteProfile, sources?: SourceRecord[]): string {
  if (!route) return '直接连接';
  const nodeId = route.switchMode === 'Locked'
    ? (route.manualLockNodeId || route.currentNodeId)
    : route.currentNodeId;
  const curNode = sources
    ?.flatMap((s) => s.nodes)
    .find((n) => n.nodeId === nodeId);

  if (route.switchMode === 'Locked') {
    return curNode ? `固定 · ${curNode.displayName}` : '固定节点（待选）';
  }
  const suffix = route.switchMode === 'FaultAndSustainedSlow' ? '慢速换' : '故障换';
  if (curNode) {
    const delayLabel = curNode.lastDelayMs > 0 ? ` (${curNode.lastDelayMs}ms)` : '';
    return `${curNode.displayName}${delayLabel} · ${suffix}`;
  }
  return route.switchMode === 'FaultAndSustainedSlow' ? '持续变慢也切换' : '故障时切换';
}

/**
 * 真实本机原生应用图标渲染器：
 * - 有本机提取的原生 PNG（96px）时始终展示原色真实图标，绝不用通用线条或首字母替代；
 * - 后端通用像素亮度计算判定深色单色图标（needsLightBackdrop=true）时，暗色主题自动衬柔白圆角底托，绝不反色；
 * - 仅当确实无法获取图标时回退到克制中性占位。
 */
export const AppIcon: React.FC<{
  iconDataUrl?: string;
  needsLightBackdrop?: boolean;
  size?: number;
}> = ({ iconDataUrl, needsLightBackdrop, size = 32 }) => {
  if (iconDataUrl) {
    return (
      <img
        src={iconDataUrl}
        alt=""
        className={`pp8-app-icon ${needsLightBackdrop ? 'needs-light-bg' : ''}`}
        style={{ width: size, height: size }}
      />
    );
  }
  return (
    <span className="pp8-app-fallback" style={{ width: size, height: size }}>
      <AppWindow size={Math.round(size * 0.56)} />
    </span>
  );
};

/** 订阅来源字母徽章（蓝/墨蓝/琥珀/板岩四色循环，绝无绿色） */
export const SourceStamp: React.FC<{
  index: number;
  direct?: boolean;
}> = ({ index, direct }) => {
  if (direct || index < 0) {
    return (
      <span className="pp8-stamp direct" aria-hidden="true">
        <ArrowRight size={14} />
      </span>
    );
  }
  const label = index < 26 ? String.fromCharCode(65 + index) : String(index + 1);
  return (
    <span className={`pp8-stamp s${index % 4}`} aria-hidden="true">
      {label}
    </span>
  );
};
