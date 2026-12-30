import React from 'react';
import { Check, Info, Minus, X, AlertTriangle } from 'lucide-react';
import { cn } from './cn';

export type ChipTone = 'pass' | 'fail' | 'warning' | 'neutral' | 'info';
export type ChipVariant = 'subtle' | 'dot';

export interface ChipProps {
  label: string;
  value?: string;
  tone?: ChipTone;
  variant?: ChipVariant;
  className?: string;
}

const TONE_MAP: Record<
  ChipTone,
  {
    classes: string;
    dotColor: string;
    textColor: string;
    Icon: React.ComponentType<{ className?: string }>;
  }
> = {
  pass: {
    classes: 'bg-status-success-bg text-status-success-fg border-status-success-border',
    dotColor: 'bg-verdict-benign-accent',
    textColor: 'text-ink-secondary',
    Icon: Check,
  },
  fail: {
    classes: 'bg-status-error-bg text-status-error-fg border-status-error-border',
    dotColor: 'bg-verdict-malicious-accent',
    textColor: 'text-status-error-fg',
    Icon: X,
  },
  warning: {
    classes: 'bg-status-warning-bg text-status-warning-fg border-status-warning-border',
    dotColor: 'bg-verdict-suspicious-accent',
    textColor: 'text-status-warning-fg',
    Icon: AlertTriangle,
  },
  info: {
    classes: 'bg-status-info-bg text-status-info-fg border-status-info-border',
    dotColor: 'bg-accent',
    textColor: 'text-ink-secondary',
    Icon: Info,
  },
  neutral: {
    classes: 'bg-surface-elevated text-ink-secondary border-line-subtle',
    dotColor: 'bg-verdict-unknown-accent',
    textColor: 'text-ink-muted',
    Icon: Minus,
  },
};

export function toneFromAuthResult(result?: string | null): ChipTone {
  const norm = (result || 'none').toLowerCase().trim();
  if (norm === 'pass') return 'pass';
  if (norm === 'fail' || norm === 'permerror') return 'fail';
  if (norm === 'softfail' || norm === 'temperror') return 'warning';
  return 'neutral';
}

/**
 * Compact status/protocol chip for SPF, DKIM, DMARC, and metadata flags.
 * Supports quiet 'dot' mode for dense enterprise tables and command bars.
 */
export function Chip({ label, value, tone = 'neutral', variant = 'subtle', className }: ChipProps) {
  const { classes, dotColor, textColor, Icon } = TONE_MAP[tone];
  if (variant === 'dot') {
    return (
      <span
        className={cn(
          'inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap',
          textColor,
          className,
        )}
      >
        <span className={cn('w-1.5 h-1.5 rounded-full shrink-0', dotColor)} aria-hidden="true" />
        <span>{label}</span>
        {value !== undefined && value !== '' && (
          <span className="font-mono font-semibold text-ink-primary">{value}</span>
        )}
      </span>
    );
  }
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap',
        classes,
        className,
      )}
    >
      <Icon className="w-3 h-3 shrink-0" aria-hidden="true" />
      <span>{label}</span>
      {value !== undefined && value !== '' && (
        <span className="font-mono font-semibold">{value}</span>
      )}
    </span>
  );
}
