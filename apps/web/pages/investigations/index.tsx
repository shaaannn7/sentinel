import React, { useState } from 'react';
import Link from 'next/link';
import { ArrowDownUp, Filter, Plus, RefreshCw } from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import PageHeader from '../../src/components/PageHeader';
import InvestigationTable from '../../src/components/InvestigationTable';
import ErrorState from '../../src/components/ErrorState';
import { ApiError } from '../../src/lib/api/client';
import type { InvestigationListParams } from '../../src/lib/api/types';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';

export default function InvestigationsPage() {
  const [verdict, setVerdict] = useState('');
  const [status, setStatus] = useState('');
  const [mailbox, setMailbox] = useState('');
  const [minScore, setMinScore] = useState('');
  const [maxScore, setMaxScore] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [sortBy, setSortBy] = useState<InvestigationListParams['sortBy']>('created_at');
  const [sortOrder, setSortOrder] = useState<InvestigationListParams['sortOrder']>('desc');
  const [page, setPage] = useState(1);

  const queryParams: InvestigationListParams = {
    page,
    pageSize: 25,
    verdict: verdict || undefined,
    status: status || undefined,
    mailbox: mailbox.trim() || undefined,
    minScore: minScore !== '' ? Number(minScore) : undefined,
    maxScore: maxScore !== '' ? Number(maxScore) : undefined,
    startDate: startDate ? `${startDate}T00:00:00Z` : undefined,
    endDate: endDate ? `${endDate}T23:59:59Z` : undefined,
    sortBy,
    sortOrder,
  };

  const { data, isLoading, isFetching, error, refetch } = useInvestigations(queryParams);

  const items = (data?.investigations || []).map((inv) => ({
    id: inv.id,
    externalId: inv.externalId,
    subject: inv.subject || '',
    sender: inv.sender || '',
    verdict: inv.verdict,
    riskScore: inv.riskScore,
    status: inv.status,
    createdAt: inv.createdAt,
  }));

  const apiError = error instanceof ApiError ? error : null;
  const totalPages = Math.max(1, Math.ceil((data?.total || 0) / 25));

  const resetFilters = () => {
    setVerdict('');
    setStatus('');
    setMailbox('');
    setMinScore('');
    setMaxScore('');
    setStartDate('');
    setEndDate('');
    setSortBy('created_at');
    setSortOrder('desc');
    setPage(1);
  };

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-4 md:px-8 py-8 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <PageHeader
            title="Investigation Queue"
            description="Evidence-backed email investigations with server-side filtering and live status"
          />
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void refetch()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border-default bg-bg-secondary hover:bg-bg-tertiary text-xs font-mono text-text-secondary"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isFetching ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            <Link
              href="/investigations/new"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-accent-cyan text-bg-primary font-semibold text-xs"
            >
              <Plus className="w-4 h-4" />
              <span>New Investigation</span>
            </Link>
          </div>
        </div>

        {/* Filter & Sorting Toolbar */}
        <section
          aria-label="Investigation queue filters"
          className="rounded-xl border border-border-default bg-bg-secondary p-4 space-y-3"
        >
          <div className="flex items-center justify-between text-xs font-mono text-text-muted">
            <span className="flex items-center gap-1.5">
              <Filter className="w-3.5 h-3.5 text-accent-cyan" /> FILTER &amp; SORT QUEUE
            </span>
            <button type="button" onClick={resetFilters} className="text-accent-cyan hover:underline">
              Reset
            </button>
          </div>

          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div>
              <label htmlFor="filter-mailbox" className="block text-text-muted mb-1">
                Mailbox / Sender / Subject
              </label>
              <input
                id="filter-mailbox"
                type="text"
                value={mailbox}
                onChange={(e) => {
                  setMailbox(e.target.value);
                  setPage(1);
                }}
                placeholder="ceo@, recipient@..."
                className="w-full rounded border border-border-default bg-bg-primary px-2.5 py-1.5 text-text-primary focus:outline-none focus:border-accent-cyan"
              />
            </div>

            <div>
              <label htmlFor="filter-verdict" className="block text-text-muted mb-1">
                Verdict
              </label>
              <select
                id="filter-verdict"
                value={verdict}
                onChange={(e) => {
                  setVerdict(e.target.value);
                  setPage(1);
                }}
                className="w-full rounded border border-border-default bg-bg-primary px-2.5 py-1.5 text-text-primary focus:outline-none focus:border-accent-cyan"
              >
                <option value="">All Verdicts</option>
                <option value="malicious">Malicious</option>
                <option value="phishing">Phishing</option>
                <option value="suspicious">Suspicious</option>
                <option value="benign">Benign</option>
              </select>
            </div>

            <div>
              <label htmlFor="filter-status" className="block text-text-muted mb-1">
                Status
              </label>
              <select
                id="filter-status"
                value={status}
                onChange={(e) => {
                  setStatus(e.target.value);
                  setPage(1);
                }}
                className="w-full rounded border border-border-default bg-bg-primary px-2.5 py-1.5 text-text-primary focus:outline-none focus:border-accent-cyan"
              >
                <option value="">All Statuses</option>
                <option value="completed">Completed</option>
                <option value="queued">Queued</option>
                <option value="processing">Processing</option>
                <option value="partial">Partial</option>
                <option value="failed">Failed</option>
              </select>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <label htmlFor="filter-min-score" className="block text-text-muted mb-1">
                  Min Score
                </label>
                <input
                  id="filter-min-score"
                  type="number"
                  min={0}
                  max={100}
                  value={minScore}
                  onChange={(e) => {
                    setMinScore(e.target.value);
                    setPage(1);
                  }}
                  placeholder="0"
                  className="w-full rounded border border-border-default bg-bg-primary px-2.5 py-1.5 font-mono text-text-primary focus:outline-none focus:border-accent-cyan"
                />
              </div>
              <div>
                <label htmlFor="filter-max-score" className="block text-text-muted mb-1">
                  Max Score
                </label>
                <input
                  id="filter-max-score"
                  type="number"
                  min={0}
                  max={100}
                  value={maxScore}
                  onChange={(e) => {
                    setMaxScore(e.target.value);
                    setPage(1);
                  }}
                  placeholder="100"
                  className="w-full rounded border border-border-default bg-bg-primary px-2.5 py-1.5 font-mono text-text-primary focus:outline-none focus:border-accent-cyan"
                />
              </div>
            </div>

            <div>
              <label htmlFor="filter-start-date" className="block text-text-muted mb-1">
                From Date
              </label>
              <input
                id="filter-start-date"
                type="date"
                value={startDate}
                onChange={(e) => {
                  setStartDate(e.target.value);
                  setPage(1);
                }}
                className="w-full rounded border border-border-default bg-bg-primary px-2.5 py-1.5 font-mono text-text-primary focus:outline-none focus:border-accent-cyan"
              />
            </div>

            <div>
              <label htmlFor="filter-end-date" className="block text-text-muted mb-1">
                To Date
              </label>
              <input
                id="filter-end-date"
                type="date"
                value={endDate}
                onChange={(e) => {
                  setEndDate(e.target.value);
                  setPage(1);
                }}
                className="w-full rounded border border-border-default bg-bg-primary px-2.5 py-1.5 font-mono text-text-primary focus:outline-none focus:border-accent-cyan"
              />
            </div>

            <div>
              <label htmlFor="sort-by" className="block text-text-muted mb-1">
                Sort Field
              </label>
              <select
                id="sort-by"
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as InvestigationListParams['sortBy'])}
                className="w-full rounded border border-border-default bg-bg-primary px-2.5 py-1.5 text-text-primary focus:outline-none focus:border-accent-cyan"
              >
                <option value="created_at">Created At</option>
                <option value="risk_score">Risk Score</option>
                <option value="verdict">Verdict</option>
                <option value="status">Status</option>
              </select>
            </div>

            <div>
              <label htmlFor="sort-order" className="block text-text-muted mb-1">
                Sort Order
              </label>
              <button
                id="sort-order"
                type="button"
                onClick={() => setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'))}
                className="w-full flex items-center justify-between rounded border border-border-default bg-bg-primary px-2.5 py-1.5 text-text-primary hover:border-accent-cyan"
              >
                <span>{sortOrder === 'desc' ? 'Descending' : 'Ascending'}</span>
                <ArrowDownUp className="w-3.5 h-3.5 text-accent-cyan" />
              </button>
            </div>
          </div>
        </section>

        {error ? (
          <div className="rounded-xl border border-border-default bg-bg-secondary">
            <ErrorState
              title="Unable to load investigation queue"
              message={error.message}
              code={apiError?.code}
              requestId={apiError?.requestId}
              onRetry={() => void refetch()}
            />
          </div>
        ) : (
          <>
            <InvestigationTable investigations={items} isLoading={isLoading} />

            <div className="flex items-center justify-between text-xs font-mono text-text-muted">
              <span>
                Showing {items.length} of {data?.total ?? 0} total investigations
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="px-3 py-1 rounded border border-border-default bg-bg-secondary disabled:opacity-40"
                >
                  Previous
                </button>
                <span>
                  Page {page} of {totalPages}
                </span>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => p + 1)}
                  className="px-3 py-1 rounded border border-border-default bg-bg-secondary disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </AppShell>
  );
}
