import React, { useId, useState } from 'react';
import { cn } from './cn';

export interface TooltipProps {
  content: React.ReactNode;
  children: React.ReactNode;
  side?: 'top' | 'bottom' | 'right';
  className?: string;
}

export function Tooltip({ content, children, side = 'top', className }: TooltipProps) {
  const [open, setOpen] = useState(false);
  const tooltipId = useId();

  const enhancedChild = React.isValidElement(children)
    ? React.cloneElement(children as React.ReactElement<{ 'aria-describedby'?: string }>, {
        'aria-describedby': open ? tooltipId : undefined,
      })
    : children;

  return (
    <span
      className={cn('relative inline-flex items-center', className)}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
      onKeyDown={(e) => {
        if (e.key === 'Escape') setOpen(false);
      }}
    >
      {enhancedChild}
      {open && (
        <span
          id={tooltipId}
          role="tooltip"
          className={cn(
            'pointer-events-none absolute z-tooltip whitespace-nowrap rounded-md border border-line-strong bg-surface-elevated px-2.5 py-1.5 text-xs text-ink-primary shadow-elevated',
            side === 'right'
              ? 'left-full top-1/2 -translate-y-1/2 ml-2'
              : side === 'top'
                ? 'left-1/2 -translate-x-1/2 bottom-full mb-1.5'
                : 'left-1/2 -translate-x-1/2 top-full mt-1.5',
          )}
        >
          {content}
        </span>
      )}
    </span>
  );
}
