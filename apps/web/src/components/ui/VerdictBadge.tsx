import React from 'react';
import { cn } from './cn';

export type VerdictVariant = 'malicious' | 'phishing' | 'suspicious' | 'benign' | 'unknown';
export type VerdictSize = 'sm' | 'md' | 'lg';

interface VerdictStyle {
  symbol: string;
  label: string;
  symbolColor: string;
  classes: string;
}

const VERDICT_CONFIG: Record<VerdictVariant, VerdictStyle> = {
  malicious: {
    symbol: '▲',
    label: 'MALICIOUS',
    symbolColor: 'text-verdict-malicious-accent',
    classes: 'bg-verdict-malicious-bg text-verdict-malicious-fg border-verdict-malicious-border border-l-2 border-l-verdict-malicious-accent',
  },
  phishing: {
    symbol: '▲',
    label: 'PHISHING',
    symbolColor: 'text-verdict-phishing-accent',
    classes: 'bg-verdict-phishing-bg text-verdict-phishing-fg border-verdict-phishing-border border-l-2 border-l-verdict-phishing-accent',
  },
  suspicious: {
    symbol: '●',
    label: 'SUSPICIOUS',
    symbolColor: 'text-verdict-suspicious-accent',
    classes: 'bg-verdict-suspicious-bg text-verdict-suspicious-fg border-verdict-suspicious-border border-l-2 border-l-verdict-suspicious-accent',
  },
  benign: {
    symbol: '✓',
    label: 'BENIGN',
    symbolColor: 'text-verdict-benign-accent',
    classes: 'bg-surface-elevated text-ink-secondary border-line-subtle border-l-2 border-l-verdict-benign-accent',
  },
  unknown: {
    symbol: '?',
    label: 'UNKNOWN',
    symbolColor: 'text-verdict-unknown-accent',
    classes: 'bg-verdict-unknown-bg text-verdict-unknown-fg border-verdict-unknown-border border-l-2 border-l-verdict-unknown-accent',
  },
};

const SIZE_CLASSES: Record<VerdictSize, string> = {
  sm: 'px-2 py-0.5 text-xs gap-1.5',
  md: 'px-2.5 py-1 text-xs gap-1.5',
  lg: 'px-3 py-1.5 text-sm gap-2',
};

export function normalizeVerdictVariant(raw?: string | null): VerdictVariant {
  const norm = (raw || 'unknown').toLowerCase().trim();
  if (norm === 'malicious') return 'malicious';
  if (norm === 'phishing') return 'phishing';
  if (norm === 'suspicious' || norm === 'spam') return 'suspicious';
  if (norm === 'benign' || norm === 'safe') return 'benign';
  return 'unknown';
}

export interface VerdictBadgeProps {
  verdict: VerdictVariant | string;
  label?: string;
  size?: VerdictSize;
  className?: string;
}

/**
 * Displays a verdict badge using paired symbol, text label, and semantic theme tokens.
 * Matches SENTINEL terminal verdict symbols: ▲ MALICIOUS, ● SUSPICIOUS, ✓ BENIGN, ? UNKNOWN.
 */
export function VerdictBadge({ verdict, label, size = 'md', className }: VerdictBadgeProps) {
  const variant = normalizeVerdictVariant(verdict);
  const cfg = VERDICT_CONFIG[variant];
  const displayLabel = label ?? cfg.label;

  return (
    <span
      className={cn(
        'inline-flex items-center rounded-sm border font-medium tracking-wide whitespace-nowrap select-none leading-none',
        cfg.classes,
        SIZE_CLASSES[size],
        className,
      )}
    >
      <span aria-hidden="true" className={cn('leading-none', cfg.symbolColor)}>
        {cfg.symbol}
      </span>
      <span>{displayLabel}</span>
    </span>
  );
}
