import React from 'react';
import { cn } from './cn';

export interface KeyboardHintProps {
  keys: string | string[];
  separator?: string;
  label?: string;
  className?: string;
}

/**
 * Readable 12px keycap indicator for global and table keyboard shortcuts.
 */
export function KeyboardHint({ keys, separator = 'then', label, className }: KeyboardHintProps) {
  const keyList = Array.isArray(keys) ? keys : [keys];
  return (
    <span className={cn('inline-flex items-center gap-1 text-xs text-ink-muted', className)}>
      {keyList.map((k, idx) => (
        <React.Fragment key={`${k}-${idx}`}>
          {idx > 0 && <span aria-hidden="true">{separator}</span>}
          <kbd className="kbd-key min-w-[22px] justify-center font-mono text-xs text-ink-secondary">
            {k}
          </kbd>
        </React.Fragment>
      ))}
      {label && <span className="ml-1 text-ink-secondary">{label}</span>}
    </span>
  );
}
