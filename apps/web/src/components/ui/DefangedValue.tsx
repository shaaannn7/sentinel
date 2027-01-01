import React, { useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import { defangObservable, type ObservableKind } from '../../lib/utils/security';
import { CopyButton } from './CopyButton';
import { cn } from './cn';

export interface DefangedValueProps {
  value: string;
  kind?: ObservableKind;
  allowReveal?: boolean;
  onRevealRaw?: (rawValue: string, kind: ObservableKind) => void;
  className?: string;
}

/**
 * Safely renders untrusted URLs, IPs, domains, or email addresses in defanged form.
 * Copies the defanged representation cleanly and never renders a live clickable link.
 */
export function DefangedValue({
  value,
  kind = 'auto',
  allowReveal = true,
  onRevealRaw,
  className,
}: DefangedValueProps) {
  const [revealed, setRevealed] = useState(false);
  const defanged = defangObservable(value, kind);
  const hasDiff = defanged !== value;

  const handleToggleReveal = (e: React.MouseEvent) => {
    e.stopPropagation();
    const next = !revealed;
    setRevealed(next);
    if (next) {
      onRevealRaw?.(value, kind);
    }
  };

  return (
    <span className={cn('inline-flex flex-wrap items-center gap-2 min-w-0', className)}>
      <code
        className={cn(
          'font-mono text-xs break-all px-1.5 py-0.5 rounded bg-surface-inset border border-line-subtle',
          revealed ? 'text-status-warning-fg border-status-warning-border' : 'text-ink-primary',
        )}
      >
        {revealed ? value : defanged}
      </code>

      <CopyButton
        value={defanged}
        ariaLabel={`Copy defanged value ${defanged}`}
        label="Copy defanged"
      />

      {allowReveal && hasDiff && (
        <button
          type="button"
          onClick={handleToggleReveal}
          aria-pressed={revealed}
          className="inline-flex items-center gap-1 rounded-md border border-line-control/70 bg-surface-raised px-2 py-1 text-xs font-medium text-ink-secondary hover:text-ink-primary hover:border-line-strong transition-colors min-h-[28px]"
        >
          {revealed ? (
            <>
              <EyeOff className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>Hide raw</span>
            </>
          ) : (
            <>
              <Eye className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>Show raw</span>
            </>
          )}
        </button>
      )}
    </span>
  );
}
