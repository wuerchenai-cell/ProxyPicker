export function formatSpeedParts(bytesPerSec: number): { value: string; unit: string } {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return { value: '0.00', unit: 'KB/s' };
  if (bytesPerSec < 1024) return { value: `${Math.round(bytesPerSec)}`, unit: 'B/s' };
  if (bytesPerSec < 1024 * 1024) return { value: (bytesPerSec / 1024).toFixed(1), unit: 'KB/s' };
  if (bytesPerSec < 1024 * 1024 * 1024) return { value: (bytesPerSec / (1024 * 1024)).toFixed(2), unit: 'MB/s' };
  return { value: (bytesPerSec / (1024 * 1024 * 1024)).toFixed(2), unit: 'GB/s' };
}

export function formatSpeed(bytesPerSec: number): string {
  const { value, unit } = formatSpeedParts(bytesPerSec);
  return `${value} ${unit}`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function maskIp(ip: string | undefined | null, masked: boolean): string {
  if (!ip) return '—';
  if (!masked) return ip;
  const s = ip.trim();
  if (s.includes('.')) {
    const parts = s.split('.');
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.•••.•••`;
  }
  if (s.includes(':')) {
    const parts = s.split(':');
    return `${parts.slice(0, 2).join(':')}:••••:••••`;
  }
  return '•••';
}

/** 统一脱敏文本中的 IPv4 / IPv6 地址，保证打码状态下 Toast 与错误详情也不泄露完整 IP（根治 P1-06）。 */
export function sanitizeIpInText(text: string | undefined, masked: boolean): string {
  if (!text || !masked) return text ?? '';
  let out = text.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, '$1.$2.•••.•••');
  out = out.replace(/\b([0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]{1,}\b/g, (m) => {
    const segs = m.split(':');
    return `${segs.slice(0, 2).join(':')}:••••:••••`;
  });
  return out;
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return '未记录';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '未记录';
  const diffSec = Math.floor((Date.now() - dt.getTime()) / 1000);
  if (diffSec < 10) return '刚刚';
  if (diffSec < 60) return `${diffSec} 秒前`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return dt.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

export function formatExpireDate(iso: string | null | undefined): string {
  if (!iso) return '长期 / 未提供';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '未提供';
  const days = Math.ceil((dt.getTime() - Date.now()) / 86400000);
  const dateStr = dt.toLocaleDateString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' });
  if (days < 0) return `已过期 (${dateStr})`;
  return `${dateStr} (剩 ${days} 天)`;
}

export function inferRegionCode(nodeName: string): string {
  const s = nodeName || '';
  if (/香港|HK|Hong\s*Kong|🇭🇰/i.test(s)) return 'HK';
  if (/日本|东京|大阪|JP|Japan|Tokyo|🇯🇵/i.test(s)) return 'JP';
  if (/新加坡|狮城|SG|Singapore|🇸🇬/i.test(s)) return 'SG';
  if (/美国|洛杉矶|硅谷|圣何塞|西雅图|纽约|US|USA|United\s*States|🇺🇸/i.test(s)) return 'US';
  if (/台湾|台北|TW|Taiwan|🇹🇼/i.test(s)) return 'TW';
  if (/韩国|首尔|KR|Korea|🇰🇷/i.test(s)) return 'KR';
  if (/英国|伦敦|UK|GB|London|🇬🇧/i.test(s)) return 'UK';
  if (/德国|法兰克福|DE|Germany|🇩🇪/i.test(s)) return 'DE';
  if (/法国|巴黎|FR|France|🇫🇷/i.test(s)) return 'FR';
  if (/加拿大|CA|Canada|🇨🇦/i.test(s)) return 'CA';
  if (/澳洲|澳大利亚|悉尼|AU|Australia|🇦🇺/i.test(s)) return 'AU';
  if (/DIRECT/i.test(s)) return 'DIR';
  if (/自动|Auto|故障|Fallback|Select/i.test(s)) return 'AUTO';
  return 'NET';
}
