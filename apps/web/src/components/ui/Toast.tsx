'use client';

import React, { createContext, useCallback, useContext, useId, useState } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';
import { cn } from './cn';

export type ToastTone = 'info' | 'success' | 'warning' | 'error';

export interface ToastItem {
  id: string;
  title: string;
  description?: string;
  tone: ToastTone;
}

interface ToastContextValue {
  toasts: ToastItem[];
  pushToast: (toast: Omit<ToastItem, 'id'> & { durationMs?: number }) => string;
  dismissToast: (id: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const TONE_CLASSES: Record<ToastTone, { box: string; Icon: React.ComponentType<{ className?: string }> }> = {
  info: { box: 'bg-status-info-bg text-status-info-fg border-status-info-border', Icon: Info },
  success: { box: 'bg-status-success-bg text-status-success-fg border-status-success-border', Icon: CheckCircle2 },
  warning: { box: 'bg-status-warning-bg text-status-warning-fg border-status-warning-border', Icon: AlertTriangle },
  error: { box: 'bg-status-error-bg text-status-error-fg border-status-error-border', Icon: AlertCircle },
};

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const baseId = useId();
  const counterRef = React.useRef(0);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    ({ durationMs = 4500, ...rest }: Omit<ToastItem, 'id'> & { durationMs?: number }) => {
      counterRef.current += 1;
      const id = `${baseId}-${counterRef.current}`;
      setToasts((prev) => [...prev.slice(-3), { id, ...rest }]);
      if (durationMs > 0) {
        setTimeout(() => {
          dismissToast(id);
        }, durationMs);
      }
      return id;
    },
    [baseId, dismissToast],
  );

  return (
    <ToastContext.Provider value={{ toasts, pushToast, dismissToast }}>
      {children}
      <ToastViewport />
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    return {
      toasts: [],
      pushToast: () => '',
      dismissToast: () => {},
    };
  }
  return ctx;
}

export function ToastViewport() {
  const { toasts, dismissToast } = useToast();
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      aria-label="Notifications"
      className="fixed bottom-4 right-4 z-toast flex flex-col gap-2 w-[min(360px,calc(100vw-2rem))]"
    >
      {toasts.map((t) => {
        const { box, Icon } = TONE_CLASSES[t.tone];
        return (
          <div
            key={t.id}
            role={t.tone === 'error' ? 'alert' : 'status'}
            className={cn(
              'flex items-start gap-2.5 rounded-lg border px-3.5 py-3 shadow-elevated text-sm transition-opacity duration-fast motion-reduce:transition-none',
              box,
            )}
          >
            <Icon className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="flex-1 min-w-0">
              <div className="font-semibold leading-snug">{t.title}</div>
              {t.description && <p className="text-xs mt-0.5 opacity-95">{t.description}</p>}
            </div>
            <button
              type="button"
              onClick={() => dismissToast(t.id)}
              aria-label={`Dismiss ${t.title}`}
              className="inline-flex items-center justify-center min-w-[28px] min-h-[28px] rounded hover:bg-surface/20 transition-colors shrink-0"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
