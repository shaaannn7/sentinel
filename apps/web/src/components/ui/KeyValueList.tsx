import React from 'react';
import { cn } from './cn';

export interface KeyValueListProps {
  children: React.ReactNode;
  columns?: 1 | 2 | 3;
  className?: string;
}

const COLUMN_CLASSES: Record<1 | 2 | 3, string> = {
  1: 'grid-cols-1',
  2: 'grid-cols-1 sm:grid-cols-2',
  3: 'grid-cols-1 sm:grid-cols-2 lg:grid-cols-3',
};

function KeyValueListRoot({ children, columns = 1, className }: KeyValueListProps) {
  return (
    <dl className={cn('grid gap-x-6 gap-y-3', COLUMN_CLASSES[columns], className)}>
      {children}
    </dl>
  );
}

export interface KeyValueItemProps {
  label: string;
  children: React.ReactNode;
  mono?: boolean;
  className?: string;
}

function KeyValueItem({ label, children, mono = false, className }: KeyValueItemProps) {
  return (
    <div className={cn('border-b border-line-subtle/70 pb-2.5 last:border-b-0 sm:last:border-b', className)}>
      <dt className="text-xs font-medium text-ink-muted">{label}</dt>
      <dd
        className={cn(
          'mt-0.5 text-sm text-ink-primary break-words',
          mono && 'font-mono tabular-nums',
        )}
      >
        {children}
      </dd>
    </div>
  );
}

export const KeyValueList = Object.assign(KeyValueListRoot, {
  Item: KeyValueItem,
});
