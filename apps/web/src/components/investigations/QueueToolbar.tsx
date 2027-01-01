import React, { useState } from 'react';
import { ArrowDownUp, ChevronDown, RotateCcw, Search, SlidersHorizontal } from 'lucide-react';
import type { InvestigationListParams } from '../../lib/api/types';
import { Card } from '../ui/Card';
import { KeyboardHint } from '../ui/KeyboardHint';
import { cn } from '../ui/cn';

export interface QueueFilterState {
  mailbox: string;
  verdict: string;
  status: string;
  minScore: string;
  maxScore: string;
  startDate: string;
  endDate: string;
  sortBy: NonNullable<InvestigationListParams['sortBy']>;
  sortOrder: NonNullable<InvestigationListParams['sortOrder']>;
}

export interface QueueToolbarProps {
  filters: QueueFilterState;
  mailboxDraft: string;
  searchInputRef: React.RefObject<HTMLInputElement>;
  activeFilterCount: number;
  onMailboxChange: (value: string) => void;
  onFilterChange: (patch: Partial<QueueFilterState>) => void;
  onToggleSortOrder: () => void;
  onResetFilters: () => void;
}

export function QueueToolbar({
  filters,
  mailboxDraft,
  searchInputRef,
  activeFilterCount,
  onMailboxChange,
  onFilterChange,
  onToggleSortOrder,
  onResetFilters,
}: QueueToolbarProps) {
  const advancedActiveCount = [
    filters.minScore,
    filters.maxScore,
    filters.startDate,
    filters.endDate,
    filters.sortBy !== 'created_at' ? filters.sortBy : '',
    filters.sortOrder !== 'desc' ? filters.sortOrder : '',
  ].filter(Boolean).length;

  const [expanded, setExpanded] = useState(advancedActiveCount > 0);

  const inputCls =
    'w-full min-h-[34px] rounded-md border border-line-default bg-surface-inset px-2.5 py-1 text-xs sm:text-sm text-ink-primary placeholder:text-ink-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring focus:border-accent';

  return (
    <section aria-label="Investigation queue filters">
      <Card>
        <Card.Body className="p-3 space-y-2.5">
          {/* Primary single-row command toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-center gap-2.5">
            <div className="relative flex-1 min-w-0">
              <label htmlFor="filter-mailbox" className="sr-only">
                Search (sender, subject, ID, recipient)
              </label>
              <Search
                className="w-3.5 h-3.5 text-ink-muted absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                ref={searchInputRef}
                id="filter-mailbox"
                type="search"
                value={mailboxDraft}
                onChange={(e) => onMailboxChange(e.target.value)}
                placeholder="Search sender, subject, INV-..., or recipient"
                className={`${inputCls} pl-8`}
              />
            </div>

            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 shrink-0">
              <div className="relative w-[144px]">
                <label htmlFor="filter-verdict" className="sr-only">
                  Verdict
                </label>
                <select
                  id="filter-verdict"
                  value={filters.verdict}
                  onChange={(e) => onFilterChange({ verdict: e.target.value })}
                  className={`${inputCls} appearance-none pr-8`}
                >
                  <option value="">All verdicts</option>
                  <option value="malicious">Malicious</option>
                  <option value="phishing">Phishing</option>
                  <option value="suspicious">Suspicious</option>
                  <option value="benign">Benign</option>
                  <option value="unknown">Unknown</option>
                </select>
                <ChevronDown
                  className="w-3.5 h-3.5 text-ink-muted absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
              </div>

              <div className="relative w-[144px]">
                <label htmlFor="filter-status" className="sr-only">
                  Status
                </label>
                <select
                  id="filter-status"
                  value={filters.status}
                  onChange={(e) => onFilterChange({ status: e.target.value })}
                  className={`${inputCls} appearance-none pr-8`}
                >
                  <option value="">All statuses</option>
                  <option value="completed">Completed</option>
                  <option value="queued">Queued</option>
                  <option value="processing">Processing</option>
                  <option value="partial">Partial</option>
                  <option value="failed">Failed</option>
                </select>
                <ChevronDown
                  className="w-3.5 h-3.5 text-ink-muted absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
              </div>

              <button
                type="button"
                aria-expanded={expanded}
                onClick={() => setExpanded((prev) => !prev)}
                className={cn(
                  'inline-flex items-center gap-1.5 min-h-[34px] px-2.5 rounded-md border text-xs font-medium transition-colors whitespace-nowrap',
                  expanded || advancedActiveCount > 0
                    ? 'border-line-control bg-surface-elevated text-ink-primary'
                    : 'border-line-default bg-surface-raised text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated',
                )}
              >
                <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Filters</span>
                {activeFilterCount > 0 && (
                  <span className="inline-flex items-center justify-center min-w-[18px] h-[18px] rounded-sm bg-accent-fill text-accent-fill-fg text-xs px-1 font-medium tabular-nums">
                    {activeFilterCount}
                  </span>
                )}
                <ChevronDown
                  className={cn('w-3.5 h-3.5 transition-transform', expanded && 'rotate-180')}
                  aria-hidden="true"
                />
              </button>

              {activeFilterCount > 0 && (
                <button
                  type="button"
                  onClick={onResetFilters}
                  className="inline-flex items-center gap-1 min-h-[34px] px-2.5 rounded-md border border-transparent text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Clear filters</span>
                </button>
              )}
            </div>
          </div>

          {/* Collapsible secondary filters (score range, dates, sort) */}
          {expanded && (
            <div className="pt-3 border-t border-line-subtle grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 text-xs">
              <div>
                <label htmlFor="filter-min-score" className="block text-ink-muted font-medium mb-1">
                  Min score
                </label>
                <input
                  id="filter-min-score"
                  type="number"
                  min={0}
                  max={100}
                  value={filters.minScore}
                  onChange={(e) => onFilterChange({ minScore: e.target.value })}
                  placeholder="0"
                  className={`${inputCls} tabular-nums`}
                />
              </div>

              <div>
                <label htmlFor="filter-max-score" className="block text-ink-muted font-medium mb-1">
                  Max score
                </label>
                <input
                  id="filter-max-score"
                  type="number"
                  min={0}
                  max={100}
                  value={filters.maxScore}
                  onChange={(e) => onFilterChange({ maxScore: e.target.value })}
                  placeholder="100"
                  className={`${inputCls} tabular-nums`}
                />
              </div>

              <div>
                <label htmlFor="filter-start-date" className="block text-ink-muted font-medium mb-1">
                  From date
                </label>
                <input
                  id="filter-start-date"
                  type="date"
                  value={filters.startDate}
                  onChange={(e) => onFilterChange({ startDate: e.target.value })}
                  className={`${inputCls} tabular-nums`}
                />
              </div>

              <div>
                <label htmlFor="filter-end-date" className="block text-ink-muted font-medium mb-1">
                  To date
                </label>
                <input
                  id="filter-end-date"
                  type="date"
                  value={filters.endDate}
                  onChange={(e) => onFilterChange({ endDate: e.target.value })}
                  className={`${inputCls} tabular-nums`}
                />
              </div>

              <div>
                <label htmlFor="sort-by" className="block text-ink-muted font-medium mb-1">
                  Sort by
                </label>
                <div className="relative">
                  <select
                    id="sort-by"
                    value={filters.sortBy}
                    onChange={(e) =>
                      onFilterChange({ sortBy: e.target.value as QueueFilterState['sortBy'] })
                    }
                    className={`${inputCls} appearance-none pr-8`}
                  >
                    <option value="created_at">Received date</option>
                    <option value="risk_score">Risk score</option>
                    <option value="verdict">Verdict</option>
                    <option value="status">Status</option>
                  </select>
                  <ChevronDown
                    className="w-3.5 h-3.5 text-ink-muted absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="sort-order" className="block text-ink-muted font-medium mb-1">
                  Sort order
                </label>
                <button
                  id="sort-order"
                  type="button"
                  onClick={onToggleSortOrder}
                  className={`${inputCls} flex items-center justify-between hover:border-line-control transition-colors`}
                >
                  <span className="truncate">{filters.sortOrder === 'desc' ? 'Descending' : 'Ascending'}</span>
                  <ArrowDownUp className="w-3.5 h-3.5 text-ink-muted shrink-0" aria-hidden="true" />
                </button>
              </div>
            </div>
          )}

          <div className="hidden sm:flex items-center justify-end gap-3 text-xs text-ink-muted pt-2 border-t border-line-subtle">
            <KeyboardHint keys="f" label="search" />
            <KeyboardHint keys="j/k" label="move" />
            <KeyboardHint keys="x" label="select" />
            <KeyboardHint keys="Enter" label="open" />
          </div>
        </Card.Body>
      </Card>
    </section>
  );
}
