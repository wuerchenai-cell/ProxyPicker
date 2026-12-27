// WebView2 强类型异步 RPC 客户端（支持超时自动发送 cancel 通知宿主取消服务端任务，根治 P1-18）

declare global {
  interface Window {
    chrome?: {
      webview?: {
        postMessage: (message: unknown) => void;
        addEventListener: (event: 'message', handler: (ev: { data: unknown }) => void) => void;
      };
    };
  }
}

type PendingCall = {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
};

type EventListenerFn = (data: unknown) => void;

class HostBridge {
  private seq = 1;
  private pending = new Map<string, PendingCall>();
  private listeners = new Map<string, Set<EventListenerFn>>();
  private initialized = false;

  public get isDesktopHost(): boolean {
    return typeof window !== 'undefined' && !!window.chrome?.webview;
  }

  private ensureInit() {
    if (this.initialized || !this.isDesktopHost) return;
    this.initialized = true;
    window.chrome!.webview!.addEventListener('message', (ev) => {
      const msg = typeof ev.data === 'string' ? JSON.parse(ev.data) : ev.data;
      if (!msg || typeof msg !== 'object') return;
      const record = msg as Record<string, unknown>;

      if (record.type === 'response') {
        const id = String(record.id ?? '');
        const entry = this.pending.get(id);
        if (!entry) return;
        this.pending.delete(id);
        if (record.ok) entry.resolve(record.data);
        else entry.reject(new Error(String(record.error ?? '未知宿主错误')));
      } else if (record.type === 'event') {
        const eventName = String(record.event ?? '');
        const set = this.listeners.get(eventName);
        if (set) {
          for (const fn of set) {
            try { fn(record.data); } catch { /* ignore listener errors */ }
          }
        }
      }
    });
  }

  public invoke<T = unknown>(method: string, params?: Record<string, unknown>, timeoutMs = 45000): Promise<T> {
    this.ensureInit();
    if (!this.isDesktopHost) {
      return Promise.reject(new Error('当前未运行在 ProxyPicker 桌面宿主环境中'));
    }
    const id = `rpc_${this.seq++}_${Date.now()}`;
    return new Promise<T>((resolve, reject) => {
      const timer = window.setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          // 同步通知宿主取消正在进行的异步任务（如下载或探测），避免过时写入
          try {
            window.chrome!.webview!.postMessage({ type: 'cancel', id });
          } catch { /* ignore */ }
          reject(new Error(`调用 ${method} 超时，已通知后端取消`));
        }
      }, timeoutMs);

      this.pending.set(id, {
        resolve: (v) => { window.clearTimeout(timer); resolve(v as T); },
        reject: (e) => { window.clearTimeout(timer); reject(e); },
      });
      window.chrome!.webview!.postMessage({ id, method, params: params ?? {} });
    });
  }

  public on<T = unknown>(eventName: string, fn: (data: T) => void): () => void {
    this.ensureInit();
    let set = this.listeners.get(eventName);
    if (!set) {
      set = new Set();
      this.listeners.set(eventName, set);
    }
    const wrapped = fn as EventListenerFn;
    set.add(wrapped);
    return () => { set?.delete(wrapped); };
  }
}

export const bridge = new HostBridge();
