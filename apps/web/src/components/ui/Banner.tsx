import React from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';
import { cn } from './cn';

export type BannerTone = 'info' | 'warning' | 'error' | 'success';

export interface BannerProps {
  tone?: BannerTone;
  title?: string;
  children: React.ReactNode;
  actions?: React.ReactNode;
  onDismiss?: () => void;
  className?: string;
}

const TONE_STYLES: Record<
  BannerTone,
  { classes: string; role: 'status' | 'alert'; Icon: React.ComponentType<{ className?: string }> }
> = {
  info: {
    classes: 'bg-status-info-bg text-status-info-fg border-status-info-border',
    role: 'status',
    Icon: Info,
  },
  success: {
    classes: 'bg-status-success-bg text-status-success-fg border-status-success-border',
    role: 'status',
    Icon: CheckCircle2,
  },
  warning: {
    classes: 'bg-status-warning-bg text-status-warning-fg border-status-warning-border',
    role: 'alert',
    Icon: AlertTriangle,
  },
  error: {
    classes: 'bg-status-error-bg text-status-error-fg border-status-error-border',
    role: 'alert',
    Icon: AlertCircle,
  },
};

export function Banner({
  tone = 'info',
  title,
  children,
  actions,
  onDismiss,
  className,
}: BannerProps) {
  const { classes, role, Icon } = TONE_STYLES[tone];

  return (
    <div
      role={role}
      className={cn(
        'flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm',
        classes,
        className,
      )}
    >
      <div className="flex items-start gap-2.5 min-w-0">
        <Icon className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
        <div className="space-y-0.5 min-w-0">
          {title && <div className="font-semibold">{title}</div>}
          <div className="text-sm leading-snug">{children}</div>
        </div>
      </div>

      {(actions || onDismiss) && (
        <div className="flex items-center gap-2 shrink-0 self-end sm:self-center">
          {actions}
          {onDismiss && (
            <button
              type="button"
              onClick={onDismiss}
              aria-label="Dismiss notification"
              className="inline-flex items-center justify-center min-w-[28px] min-h-[28px] rounded-md border border-transparent hover:border-current/30 transition-colors"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          )}
        </div>
      )}
    </div>
  );
}
