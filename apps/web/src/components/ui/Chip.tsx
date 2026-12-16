import React from 'react';
import { Check, Info, Minus, X, AlertTriangle } from 'lucide-react';
import { cn } from './cn';

export type ChipTone = 'pass' | 'fail' | 'warning' | 'neutral' | 'info';

export interface ChipProps {
  label: string;
  value?: string;
  tone?: ChipTone;
  className?: string;
}

const TONE_MAP: Record<ChipTone, { classes: string; Icon: React.ComponentType<{ className?: string }> }> = {
  pass: {
    classes: 'bg-status-success-bg text-status-success-fg border-status-success-border',
    Icon: Check,
  },
  fail: {
    classes: 'bg-status-error-bg text-status-error-fg border-status-error-border',
    Icon: X,
  },
  warning: {
    classes: 'bg-status-warning-bg text-status-warning-fg border-status-warning-border',
    Icon: AlertTriangle,
  },
  info: {
    classes: 'bg-status-info-bg text-status-info-fg border-status-info-border',
    Icon: Info,
  },
  neutral: {
    classes: 'bg-verdict-unknown-bg text-verdict-unknown-fg border-verdict-unknown-border',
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
 */
export function Chip({ label, value, tone = 'neutral', className }: ChipProps) {
  const { classes, Icon } = TONE_MAP[tone];
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap',
        classes,
        className,
      )}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
      {value !== undefined && value !== '' && (
        <span className="font-mono font-semibold">{value}</span>
      )}
    </span>
  );
}
