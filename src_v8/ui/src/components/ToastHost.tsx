import React from 'react';
import { X } from 'lucide-react';
import type { ToastItem } from '../types';

export const ToastHost: React.FC<{
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}> = ({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;
  return (
    <div className="pp8-toast-host" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className="pp8-toast">
          <div className="flex-1 min-w-0">
            <div className="font-semibold leading-snug">{t.title}</div>
            {t.detail && <div className="text-[12px] opacity-80 mt-0.5 break-all">{t.detail}</div>}
          </div>
          <button
            className="p-1 rounded-md hover:bg-white/15 bg-transparent border-0 text-white"
            aria-label="关闭提示"
            onClick={() => onDismiss(t.id)}
          >
            <X size={15} />
          </button>
        </div>
      ))}
    </div>
  );
};
