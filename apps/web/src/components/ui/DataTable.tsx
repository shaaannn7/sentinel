import React, { createContext, useContext, useState } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import { Skeleton } from './Skeleton';
import { cn } from './cn';

export type SortDirection = 'asc' | 'desc';

interface DataTableContextValue {
  rowIds: string[];
  activeRowId: string | null;
  setActiveRowId: (id: string | null) => void;
  selectedIds: Set<string>;
  onToggleRow?: (id: string) => void;
  onActivateRow?: (id: string) => void;
  sortKey?: string;
  sortOrder?: SortDirection;
  onSortChange?: (key: string) => void;
}

const DataTableContext = createContext<DataTableContextValue>({
  rowIds: [],
  activeRowId: null,
  setActiveRowId: () => {},
  selectedIds: new Set(),
});

export interface DataTableRootProps {
  children: React.ReactNode;
  caption?: string;
  rowIds?: string[];
  selectedIds?: Set<string>;
  onToggleRow?: (id: string) => void;
  onActivateRow?: (id: string) => void;
  sortKey?: string;
  sortOrder?: SortDirection;
  onSortChange?: (key: string) => void;
  scrollLabel?: string;
  className?: string;
}

function DataTableRoot({
  children,
  caption,
  rowIds = [],
  selectedIds = new Set(),
  onToggleRow,
  onActivateRow,
  sortKey,
  sortOrder,
  onSortChange,
  scrollLabel = 'Data table',
  className,
}: DataTableRootProps) {
  const [activeRowId, setActiveRowId] = useState<string | null>(rowIds[0] ?? null);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const tag = (e.target as HTMLElement)?.tagName?.toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select') return;
    if (rowIds.length === 0) return;

    const currentIdx = activeRowId ? rowIds.indexOf(activeRowId) : -1;
    if (e.key === 'j' || e.key === 'ArrowDown') {
      e.preventDefault();
      const nextIdx = Math.min(rowIds.length - 1, currentIdx + 1);
      setActiveRowId(rowIds[nextIdx]);
    } else if (e.key === 'k' || e.key === 'ArrowUp') {
      e.preventDefault();
      const prevIdx = currentIdx <= 0 ? 0 : currentIdx - 1;
      setActiveRowId(rowIds[prevIdx]);
    } else if (e.key === 'x' && activeRowId && onToggleRow) {
      e.preventDefault();
      onToggleRow(activeRowId);
    } else if (e.key === 'Enter' && activeRowId && onActivateRow) {
      if (tag !== 'a' && tag !== 'button') {
        e.preventDefault();
        onActivateRow(activeRowId);
      }
    }
  };

  return (
    <DataTableContext.Provider
      value={{
        rowIds,
        activeRowId,
        setActiveRowId,
        selectedIds,
        onToggleRow,
        onActivateRow,
        sortKey,
        sortOrder,
        onSortChange,
      }}
    >
      <div
        tabIndex={0}
        role="region"
        aria-label={scrollLabel}
        onKeyDown={handleKeyDown}
        className={cn(
          'w-full overflow-x-auto rounded-lg border border-line-subtle bg-surface-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focusRing',
          className,
        )}
      >
        <table className="w-full border-collapse text-left text-sm">
          {caption && <caption className="sr-only">{caption}</caption>}
          {children}
        </table>
      </div>
    </DataTableContext.Provider>
  );
}

function DataTableHeader({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <thead className={cn('sticky top-0 z-sticky bg-surface-elevated border-b border-line-default text-xs font-semibold text-ink-secondary', className)}>
      <tr>{children}</tr>
    </thead>
  );
}

export interface DataTableColumnProps {
  children: React.ReactNode;
  sortKey?: string;
  align?: 'left' | 'right';
  className?: string;
}

function DataTableColumn({ children, sortKey: colKey, align = 'left', className }: DataTableColumnProps) {
  const { sortKey, sortOrder, onSortChange } = useContext(DataTableContext);
  const isSorted = Boolean(colKey && sortKey === colKey);
  const ariaSort = colKey
    ? isSorted
      ? sortOrder === 'asc'
        ? 'ascending'
        : 'descending'
      : 'none'
    : undefined;

  return (
    <th
      scope="col"
      aria-sort={ariaSort}
      className={cn('px-4 py-3 whitespace-nowrap', align === 'right' && 'text-right', className)}
    >
      {colKey && onSortChange ? (
        <button
          type="button"
          onClick={() => onSortChange(colKey)}
          className={cn(
            'inline-flex items-center gap-1.5 font-semibold hover:text-ink-primary transition-colors',
            align === 'right' && 'flex-row-reverse',
          )}
        >
          <span>{children}</span>
          {isSorted ? (
            sortOrder === 'asc' ? (
              <ArrowUp className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
            ) : (
              <ArrowDown className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
            )
          ) : (
            <ArrowUpDown className="w-3.5 h-3.5 text-ink-muted shrink-0" aria-hidden="true" />
          )}
        </button>
      ) : (
        children
      )}
    </th>
  );
}

function DataTableBody({ children, className }: { children: React.ReactNode; className?: string }) {
  return <tbody className={cn('divide-y divide-line-subtle', className)}>{children}</tbody>;
}

export interface DataTableRowProps {
  rowId: string;
  children: React.ReactNode;
  className?: string;
}

function DataTableRow({ rowId, children, className }: DataTableRowProps) {
  const { activeRowId, selectedIds, setActiveRowId, onActivateRow } = useContext(DataTableContext);
  const isActive = activeRowId === rowId;
  const isSelected = selectedIds.has(rowId);

  return (
    <tr
      data-row-id={rowId}
      data-active={isActive ? 'true' : undefined}
      aria-selected={selectedIds.size > 0 ? isSelected : undefined}
      onMouseEnter={() => setActiveRowId(rowId)}
      onClick={(e) => {
        const target = e.target as HTMLElement;
        if (target.closest('a,button,input,select,label')) return;
        setActiveRowId(rowId);
        onActivateRow?.(rowId);
      }}
      className={cn(
        'transition-colors',
        onActivateRow && 'cursor-pointer',
        isSelected
          ? 'bg-accent/10'
          : isActive
          ? 'bg-surface-elevated/70'
          : 'hover:bg-surface-elevated/50',
        className,
      )}
    >
      {children}
    </tr>
  );
}

function DataTableSelectCell({
  rowId,
  label,
}: {
  rowId: string;
  label: string;
}) {
  const { selectedIds, onToggleRow } = useContext(DataTableContext);
  const checked = selectedIds.has(rowId);
  return (
    <td className="px-3 py-2 w-11">
      <label className="inline-flex items-center justify-center min-w-[44px] min-h-[44px] md:min-w-[28px] md:min-h-[28px] cursor-pointer">
        <input
          type="checkbox"
          checked={checked}
          onChange={() => onToggleRow?.(rowId)}
          aria-label={label}
          className="h-4 w-4 rounded border-line-control bg-surface-inset text-accent"
        />
      </label>
    </td>
  );
}

function DataTableCell({
  children,
  align = 'left',
  className,
}: {
  children: React.ReactNode;
  align?: 'left' | 'right';
  className?: string;
}) {
  return (
    <td
      className={cn(
        'px-4 py-3 align-middle text-ink-primary',
        align === 'right' && 'text-right',
        className,
      )}
    >
      {children}
    </td>
  );
}

function DataTableEmpty({
  colSpan,
  title,
  description,
  action,
}: {
  colSpan: number;
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <tr>
      <td colSpan={colSpan} className="px-6 py-12 text-center">
        <p className="text-base font-medium text-ink-primary">{title}</p>
        {description && <p className="mt-1 text-sm text-ink-secondary">{description}</p>}
        {action && <div className="mt-4">{action}</div>}
      </td>
    </tr>
  );
}

function DataTableLoading({ colSpan, rows = 5 }: { colSpan: number; rows?: number }) {
  return (
    <>
      {Array.from({ length: rows }).map((_, rowIdx) => (
        <tr key={rowIdx}>
          {Array.from({ length: colSpan }).map((__, colIdx) => (
            <td key={colIdx} className="px-4 py-3.5">
              <Skeleton className="h-4 w-full" />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

export const DataTable = Object.assign(DataTableRoot, {
  Header: DataTableHeader,
  Column: DataTableColumn,
  Body: DataTableBody,
  Row: DataTableRow,
  SelectCell: DataTableSelectCell,
  Cell: DataTableCell,
  Empty: DataTableEmpty,
  Loading: DataTableLoading,
});
