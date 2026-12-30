import React, { useSyncExternalStore } from 'react';
import { formatDistance } from 'date-fns';
import { Tooltip } from './Tooltip';
import { cn } from './cn';

export interface RelativeTimeProps {
  iso: string;
  now?: Date;
  showTooltip?: boolean;
  className?: string;
}

const emptySubscribe = () => () => {};

function parseIsoDate(raw: string): Date {
  if (!raw) return new Date(NaN);
  const trimmed = raw.trim();
  // Backend SQLite/SQLAlchemy DateTime columns serialize UTC without a 'Z' suffix.
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(trimmed)) {
    return new Date(`${trimmed.replace(' ', 'T')}Z`);
  }
  return new Date(trimmed);
}

function formatUtcFallback(date: Date): string {
  return date.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export function RelativeTime({ iso, now, showTooltip = true, className }: RelativeTimeProps) {
  const isClient = useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false,
  );

  const parsed = parseIsoDate(iso);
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

  const timeEl = (
    <time
      dateTime={parsed.toISOString()}
      tabIndex={showTooltip ? 0 : undefined}
      className={cn(
        'text-xs text-ink-secondary tabular-nums rounded-sm',
        showTooltip && 'hover:underline hover:decoration-dotted hover:decoration-line-control hover:text-ink-primary focus-visible:underline underline-offset-2 cursor-help transition-colors',
        className,
      )}
    >
      {displayText}
    </time>
  );

  if (!showTooltip) {
    return timeEl;
  }

  return (
    <Tooltip content={`${localAbsolute} · ${utcAbsolute}`}>
      {timeEl}
    </Tooltip>
  );
}
