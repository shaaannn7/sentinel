import React from 'react';
import { cn } from './cn';
import { normalizeVerdictVariant, type VerdictVariant } from './VerdictBadge';

export interface ScoreBarProps {
  score: number;
  max?: number;
  verdict?: VerdictVariant | string;
  showValue?: boolean;
  showThresholds?: boolean;
  label?: string;
  className?: string;
}

const FILL_CLASSES: Record<VerdictVariant, string> = {
  malicious: 'bg-verdict-malicious-accent',
  phishing: 'bg-verdict-phishing-accent',
  suspicious: 'bg-verdict-suspicious-accent',
  benign: 'bg-verdict-benign-accent',
  unknown: 'bg-verdict-unknown-accent',
};

function inferVerdictFromScore(clamped: number): VerdictVariant {
  if (clamped >= 70) return 'malicious';
  if (clamped >= 55) return 'phishing';
  if (clamped >= 35) return 'suspicious';
  return 'benign';
}

/**
 * Numeric risk meter (0-100) with optional rule threshold markers (35, 55, 70).
 */
export function ScoreBar({
  score,
  max = 100,
  verdict,
  showValue = true,
  showThresholds = false,
  label = 'Risk score',
  className,
}: ScoreBarProps) {
  const safeMax = max > 0 ? max : 100;
  const clamped = Math.max(0, Math.min(safeMax, Number.isFinite(score) ? score : 0));
  const pct = Math.round((clamped / safeMax) * 100);
  const variant = verdict ? normalizeVerdictVariant(verdict) : inferVerdictFromScore(pct);

  return (
    <div className={cn('flex items-center gap-2.5 min-w-0', className)}>
      <div
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={safeMax}
        aria-valuenow={Math.round(clamped)}
        aria-valuetext={`${Math.round(clamped)} out of ${safeMax}`}
        className="relative flex-1 h-2 min-w-[64px] rounded-full bg-surface-inset border border-line-subtle overflow-hidden"
      >
        <div
          className={cn(
            'h-full rounded-full sentinel-score-fill transition-[width] duration-slow ease-out motion-reduce:transition-none',
            FILL_CLASSES[variant],
          )}
          style={{ width: `${pct}%` }}
        />
        {showThresholds && (
          <>
            <span aria-hidden="true" title="Suspicious threshold (35)" className="absolute top-0 bottom-0 left-[35%] w-px bg-line-strong/80" />
            <span aria-hidden="true" title="Phishing threshold (55)" className="absolute top-0 bottom-0 left-[55%] w-px bg-line-strong/80" />
            <span aria-hidden="true" title="Malicious threshold (70)" className="absolute top-0 bottom-0 left-[70%] w-px bg-line-strong/80" />
          </>
        )}
      </div>
      {showValue && (
        <span className="font-mono text-xs font-semibold text-ink-primary tabular-nums whitespace-nowrap">
          {Math.round(clamped)}
          <span className="text-ink-muted font-normal">/{safeMax}</span>
        </span>
      )}
    </div>
  );
}
