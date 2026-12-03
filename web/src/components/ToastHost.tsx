import React, { createContext, useCallback, useContext, useState } from 'react';
import { AlertCircle, CheckCircle2, Info, MessageSquare, PhoneIncoming, X } from 'lucide-react';

export type ToastKind = 'success' | 'error' | 'info' | 'sms' | 'call';

export interface ToastItem {
  id: string;
  kind: ToastKind;
  title: string;
  detail?: string;
  onClick?: () => void;
}

interface ToastContextValue {
  pushToast: (toast: Omit<ToastItem, 'id'>, durationMs?: number) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [items, setItems] = useState<ToastItem[]>([]);

  const removeToast = useCallback((id: string) => {
    setItems((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    (toast: Omit<ToastItem, 'id'>, durationMs = 4500) => {
      const id = `toast_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
      setItems((prev) => [...prev.slice(-4), { ...toast, id }]);
      if (durationMs > 0) {
        window.setTimeout(() => removeToast(id), durationMs);
      }
    },
    [removeToast]
  );

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div className="toast-stack" role="region" aria-label="Notifications">
        {items.map((item) => (
          <div
            key={item.id}
            className={`toast-card toast-${item.kind} ${item.onClick ? 'clickable' : ''}`}
            onClick={() => {
              if (item.onClick) {
                item.onClick();
                removeToast(item.id);
              }
            }}
          >
            <div className="toast-icon">
              {item.kind === 'success' && <CheckCircle2 size={18} />}
              {item.kind === 'error' && <AlertCircle size={18} />}
              {item.kind === 'info' && <Info size={18} />}
              {item.kind === 'sms' && <MessageSquare size={18} />}
              {item.kind === 'call' && <PhoneIncoming size={18} />}
            </div>
            <div className="toast-body">
              <div className="toast-title">{item.title}</div>
              {item.detail && <div className="toast-detail">{item.detail}</div>}
            </div>
            <button
              type="button"
              className="icon-btn-sm"
              aria-label="Close"
              onClick={(e) => {
                e.stopPropagation();
                removeToast(item.id);
              }}
            >
              <X size={15} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
};

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}
