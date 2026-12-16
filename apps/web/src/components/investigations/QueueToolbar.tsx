import React from 'react';
import { ArrowDownUp, Filter, RotateCcw, Search } from 'lucide-react';
import type { InvestigationListParams } from '../../lib/api/types';
import { Card } from '../ui/Card';
import { KeyboardHint } from '../ui/KeyboardHint';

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
  const inputCls =
    'w-full min-h-[38px] rounded-md border border-line-control bg-surface-inset px-3 py-1.5 text-sm text-ink-primary placeholder:text-ink-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring focus:border-accent';

  return (
    <section aria-label="Investigation queue filters">
      <Card>
        <Card.Body className="p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-medium text-ink-secondary">
            <Filter className="w-3.5 h-3.5 text-accent" aria-hidden="true" />
            <span>Filter &amp; sort queue</span>
            {activeFilterCount > 0 && (
              <span className="rounded-full bg-accent/15 border border-accent/30 px-2 py-0.5 text-xs font-mono text-accent tabular-nums">
                {activeFilterCount} active
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs text-ink-muted">
            <span className="hidden sm:inline-flex items-center gap-1.5">
              <KeyboardHint keys="f" label="search" />
              <KeyboardHint keys="j/k" label="move" />
              <KeyboardHint keys="x" label="select" />
              <KeyboardHint keys="Enter" label="open" />
            </span>
            {activeFilterCount > 0 && (
              <button
                type="button"
                onClick={onResetFilters}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary hover:bg-surface-raised transition-colors"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Clear filters</span>
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div>
            <label htmlFor="filter-mailbox" className="block text-ink-secondary font-medium mb-1">
              Search (sender, subject, ID, recipient)
            </label>
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-ink-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                ref={searchInputRef}
                id="filter-mailbox"
                type="search"
                value={mailboxDraft}
                onChange={(e) => onMailboxChange(e.target.value)}
                placeholder="sender, INV-..., recipient..."
                className={`${inputCls} pl-8`}
              />
            </div>
          </div>

          <div>
            <label htmlFor="filter-verdict" className="block text-ink-secondary font-medium mb-1">
              Verdict
            </label>
            <select
              id="filter-verdict"
              value={filters.verdict}
              onChange={(e) => onFilterChange({ verdict: e.target.value })}
              className={inputCls}
            >
              <option value="">All verdicts</option>
              <option value="malicious">Malicious</option>
              <option value="phishing">Phishing</option>
              <option value="suspicious">Suspicious</option>
              <option value="benign">Benign</option>
              <option value="unknown">Unknown</option>
            </select>
          </div>

          <div>
            <label htmlFor="filter-status" className="block text-ink-secondary font-medium mb-1">
              Status
            </label>
            <select
              id="filter-status"
              value={filters.status}
              onChange={(e) => onFilterChange({ status: e.target.value })}
              className={inputCls}
            >
              <option value="">All statuses</option>
              <option value="completed">Completed</option>
              <option value="queued">Queued</option>
              <option value="processing">Processing</option>
              <option value="partial">Partial</option>
              <option value="failed">Failed</option>
            </select>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="filter-min-score" className="block text-ink-secondary font-medium mb-1">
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
                className={`${inputCls} font-mono tabular-nums`}
              />
            </div>
            <div>
              <label htmlFor="filter-max-score" className="block text-ink-secondary font-medium mb-1">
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
                className={`${inputCls} font-mono tabular-nums`}
              />
            </div>
          </div>

          <div>
            <label htmlFor="filter-start-date" className="block text-ink-secondary font-medium mb-1">
              From date
            </label>
            <input
              id="filter-start-date"
              type="date"
              value={filters.startDate}
              onChange={(e) => onFilterChange({ startDate: e.target.value })}
              className={`${inputCls} font-mono`}
            />
          </div>

          <div>
            <label htmlFor="filter-end-date" className="block text-ink-secondary font-medium mb-1">
              To date
            </label>
            <input
              id="filter-end-date"
              type="date"
              value={filters.endDate}
              onChange={(e) => onFilterChange({ endDate: e.target.value })}
              className={`${inputCls} font-mono`}
            />
          </div>

          <div>
            <label htmlFor="sort-by" className="block text-ink-secondary font-medium mb-1">
              Sort by
            </label>
            <select
              id="sort-by"
              value={filters.sortBy}
              onChange={(e) =>
                onFilterChange({ sortBy: e.target.value as QueueFilterState['sortBy'] })
              }
              className={inputCls}
            >
              <option value="created_at">Received date</option>
              <option value="risk_score">Risk score</option>
              <option value="verdict">Verdict</option>
              <option value="status">Status</option>
            </select>
          </div>

          <div>
            <label htmlFor="sort-order" className="block text-ink-secondary font-medium mb-1">
              Sort order
            </label>
            <button
              id="sort-order"
              type="button"
              onClick={onToggleSortOrder}
              className={`${inputCls} flex items-center justify-between hover:border-line-strong transition-colors`}
            >
              <span className="truncate">{filters.sortOrder === 'desc' ? 'Descending' : 'Ascending'}</span>
              <ArrowDownUp className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
            </button>
          </div>
        </div>
        </Card.Body>
      </Card>
    </section>
  );
}
