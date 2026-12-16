import React, { useSyncExternalStore } from 'react';
import { formatDistance } from 'date-fns';
import { Tooltip } from './Tooltip';
import { cn } from './cn';

export interface RelativeTimeProps {
  iso: string;
  now?: Date;
  className?: string;
}

const emptySubscribe = () => () => {};

function formatUtcFallback(date: Date): string {
  return date.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export function RelativeTime({ iso, now, className }: RelativeTimeProps) {
  const isClient = useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false,
  );

  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return <span className={cn('text-xs text-ink-muted', className)}>{iso || 'Unknown time'}</span>;
  }

  const utcAbsolute = formatUtcFallback(parsed);
  const localAbsolute = parsed.toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });

  const displayText =
    isClient || now
      ? formatDistance(parsed, now ?? new Date(), { addSuffix: true })
      : utcAbsolute;

  return (
    <Tooltip content={`${localAbsolute} · ${utcAbsolute}`}>
      <time
        dateTime={parsed.toISOString()}
        tabIndex={0}
        className={cn(
          'text-xs text-ink-secondary tabular-nums underline decoration-dotted decoration-line-control underline-offset-2 cursor-help rounded-sm',
          className,
        )}
      >
        {displayText}
      </time>
    </Tooltip>
  );
}
