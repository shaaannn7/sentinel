import React, { useEffect, useMemo, useRef, useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { Download, FileUp, RefreshCw, Trash2 } from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import ErrorState from '../../src/components/ErrorState';
import { QueueTable } from '../../src/components/investigations/QueueTable';
import { QueueToolbar, type QueueFilterState } from '../../src/components/investigations/QueueToolbar';
import { Banner } from '../../src/components/ui/Banner';
import { Card } from '../../src/components/ui/Card';
import { Dialog } from '../../src/components/ui/Dialog';
import { Page } from '../../src/components/ui/Page';
import { useToast } from '../../src/components/ui/Toast';
import { ApiError } from '../../src/lib/api/client';
import type { FeedbackResponse, InvestigationListParams } from '../../src/lib/api/types';
import { useAuth } from '../../src/lib/auth/AuthContext';
import {
  useDeleteInvestigation,
  useInvestigations,
  useTenantFeedback,
} from '../../src/lib/hooks/useInvestigation';
import { downloadTextFile } from '../../src/lib/utils/security';

const PAGE_SIZE = 25;

function readQueryString(val: string | string[] | undefined): string {
  return typeof val === 'string' ? val : Array.isArray(val) && val[0] ? val[0] : '';
}

function normalizeSortBy(val: string): NonNullable<InvestigationListParams['sortBy']> {
  if (val === 'risk_score' || val === 'verdict' || val === 'status' || val === 'created_at') {
    return val;
  }
  return 'created_at';
}

function normalizeSortOrder(val: string): NonNullable<InvestigationListParams['sortOrder']> {
  return val === 'asc' ? 'asc' : 'desc';
}

export default function InvestigationsPage() {
  const router = useRouter();
  const { hasPermission } = useAuth();
  const { pushToast } = useToast();
  const canCreate = hasPermission('investigations:create');
  const canDelete = hasPermission('investigations:delete');

  const searchInputRef = useRef<HTMLInputElement>(null);
  const [mailboxTyping, setMailboxTyping] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [isDeleting, setIsDeleting] = useState(false);
  const deleteMutation = useDeleteInvestigation();

  const filters: QueueFilterState = useMemo(
    () => ({
      mailbox: readQueryString(router.query.mailbox || router.query.q),
      verdict: readQueryString(router.query.verdict),
      status: readQueryString(router.query.status),
      minScore: readQueryString(router.query.minScore),
      maxScore: readQueryString(router.query.maxScore),
      startDate: readQueryString(router.query.startDate),
      endDate: readQueryString(router.query.endDate),
      sortBy: normalizeSortBy(readQueryString(router.query.sortBy)),
      sortOrder: normalizeSortOrder(readQueryString(router.query.sortOrder)),
    }),
    [router.query],
  );

  const page = Math.max(1, Number.parseInt(readQueryString(router.query.page) || '1', 10) || 1);
  const effectiveMailboxDraft = mailboxTyping !== null ? mailboxTyping : filters.mailbox;

  const updateUrlParams = (patch: Partial<QueueFilterState> & { page?: number }) => {
    const nextFilters = { ...filters, ...patch };
    const nextPage = patch.page ?? 1;
    const query: Record<string, string> = {};

    if (nextFilters.mailbox.trim()) query.mailbox = nextFilters.mailbox.trim();
    if (nextFilters.verdict) query.verdict = nextFilters.verdict;
    if (nextFilters.status) query.status = nextFilters.status;
    if (nextFilters.minScore !== '') query.minScore = nextFilters.minScore;
    if (nextFilters.maxScore !== '') query.maxScore = nextFilters.maxScore;
    if (nextFilters.startDate) query.startDate = nextFilters.startDate;
    if (nextFilters.endDate) query.endDate = nextFilters.endDate;
    if (nextFilters.sortBy !== 'created_at') query.sortBy = nextFilters.sortBy;
    if (nextFilters.sortOrder !== 'desc') query.sortOrder = nextFilters.sortOrder;
    if (nextPage > 1) query.page = String(nextPage);

    setSelectedIds([]);
    void router.replace({ pathname: '/investigations', query }, undefined, { shallow: true });
  };

  // Debounce free-text mailbox/search updates cleanly into URL query state.
  useEffect(() => {
    if (mailboxTyping === null || mailboxTyping === filters.mailbox) return;
    const timer = window.setTimeout(() => {
      const next = mailboxTyping;
      setMailboxTyping(null);
      updateUrlParams({ mailbox: next, page: 1 });
    }, 260);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mailboxTyping, filters.mailbox]);

  // Press `f` anywhere outside text inputs to jump straight to queue search.
  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) {
        return;
      }
      if (e.key === 'f' || e.key === 'F') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, []);

  const queryParams: InvestigationListParams = {
    page,
    pageSize: PAGE_SIZE,
    verdict: filters.verdict || undefined,
    status: filters.status || undefined,
    mailbox: filters.mailbox.trim() || undefined,
    minScore: filters.minScore !== '' ? Number(filters.minScore) : undefined,
    maxScore: filters.maxScore !== '' ? Number(filters.maxScore) : undefined,
    startDate: filters.startDate ? `${filters.startDate}T00:00:00Z` : undefined,
    endDate: filters.endDate ? `${filters.endDate}T23:59:59Z` : undefined,
    sortBy: filters.sortBy,
    sortOrder: filters.sortOrder,
  };

  const { data, isLoading, isFetching, error, refetch } = useInvestigations(queryParams, {
    enabled: router.isReady,
    refetchInterval: 30_000,
    refetchOnWindowFocus: true,
  });

  const feedbackQuery = useTenantFeedback(200, router.isReady, 30_000);

  const feedbackByInvestigationId = useMemo(() => {
    const map = new Map<string, FeedbackResponse>();
    for (const item of feedbackQuery.data?.items || []) {
      if (!map.has(item.investigation_id)) {
        map.set(item.investigation_id, item);
      }
    }
    return map;
  }, [feedbackQuery.data]);

  const feedbackCapped =
    Boolean(feedbackQuery.error) ||
    (feedbackQuery.data?.total ?? 0) > (feedbackQuery.data?.items?.length ?? 0);

  const items = data?.investigations || [];
  const totalCount = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE));
  const apiError = error instanceof ApiError ? error : null;

  const activeFilterCount = [
    filters.mailbox.trim(),
    filters.verdict,
    filters.status,
    filters.minScore,
    filters.maxScore,
    filters.startDate,
    filters.endDate,
  ].filter(Boolean).length;

  const resetFilters = () => {
    setMailboxTyping(null);
    setSelectedIds([]);
    void router.replace({ pathname: '/investigations' }, undefined, { shallow: true });
  };

  const handleSortChange = (colKey: string) => {
    const nextSortBy = normalizeSortBy(colKey);
    const nextOrder =
      filters.sortBy === nextSortBy
        ? filters.sortOrder === 'desc'
          ? 'asc'
          : 'desc'
        : 'desc';
    updateUrlParams({ sortBy: nextSortBy, sortOrder: nextOrder, page: 1 });
  };

  const handleToggleRow = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleToggleAll = (checked: boolean) => {
    setSelectedIds(checked ? items.map((row) => row.id) : []);
  };

  const selectedItems = items.filter((row) => selectedIds.includes(row.id));

  const handleBulkExportJson = () => {
    const payload = {
      exported_at: new Date().toISOString(),
      count: selectedItems.length,
      investigations: selectedItems,
    };
    downloadTextFile(
      `sentinel_queue_export_${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(payload, null, 2),
      'application/json',
    );
    pushToast({
      title: `Exported ${selectedItems.length} investigations`,
      tone: 'success',
    });
  };

  const handleConfirmDelete = async () => {
    setIsDeleting(true);
    try {
      for (const id of selectedIds) {
        await deleteMutation.mutateAsync(id);
      }
      pushToast({
        title: `Deleted ${selectedIds.length} investigation${selectedIds.length === 1 ? '' : 's'}`,
        tone: 'success',
      });
      setSelectedIds([]);
      setDeleteDialogOpen(false);
    } catch (err) {
      pushToast({
        title: 'Delete failed',
        description: err instanceof Error ? err.message : 'Could not delete selected investigations',
        tone: 'error',
      });
    } finally {
      setIsDeleting(false);
    }
  };

  const emptyStateProps =
    activeFilterCount > 0
      ? {
          emptyTitle: 'No investigations match these filters',
          emptyDescription:
            'No emails in your tenant match the active query, verdict, status, or score bounds.',
          emptyAction: (
            <button
              type="button"
              onClick={resetFilters}
              className="inline-flex items-center justify-center min-h-[36px] rounded-md bg-accent-fill px-4 py-1.5 text-sm font-semibold text-accent-fill-fg hover:bg-accent-fill-hover transition-colors"
            >
              Clear filters
            </button>
          ),
        }
      : {
          emptyTitle: 'No investigations yet',
          emptyDescription:
            'Upload a .eml or .msg email artifact to inspect authentication headers, defanged URLs, and rule evidence.',
          emptyAction: canCreate ? (
            <Link
              href="/investigations/new"
              className="inline-flex items-center gap-2 min-h-[36px] rounded-md bg-accent-fill px-4 py-1.5 text-sm font-semibold text-accent-fill-fg hover:bg-accent-fill-hover transition-colors"
            >
              <FileUp className="w-4 h-4" aria-hidden="true" />
              <span>Upload your first email</span>
            </Link>
          ) : undefined,
        };

  return (
    <AppShell routeLabel="Investigations">
      <Head>
        <title>Investigations — SENTINEL</title>
      </Head>

      <Page.Frame>
        <Page.Header
          title="Investigations"
          description="Filter, sort, and triage analyzed email artifacts."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-mono text-ink-muted tabular-nums mr-1">
                {totalCount} total
              </span>
              <button
                type="button"
                onClick={() => void refetch()}
                aria-label="Refresh investigation queue"
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${isFetching ? 'motion-safe:animate-spin text-accent' : ''}`}
                  aria-hidden="true"
                />
                <span>Refresh</span>
              </button>
              {canCreate && (
                <Link
                  href="/investigations/new"
                  className="inline-flex items-center gap-1.5 min-h-[36px] px-3.5 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg font-semibold text-xs hover:bg-accent-fill-hover transition-colors"
                >
                  <FileUp className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Upload email</span>
                </Link>
              )}
            </div>
          }
        />

        <Page.Body>
          <QueueToolbar
            filters={filters}
            mailboxDraft={effectiveMailboxDraft}
            searchInputRef={searchInputRef}
            activeFilterCount={activeFilterCount}
            onMailboxChange={(val) => setMailboxTyping(val)}
            onFilterChange={(patch) => updateUrlParams({ ...patch, page: 1 })}
            onToggleSortOrder={() =>
              updateUrlParams({
                sortOrder: filters.sortOrder === 'desc' ? 'asc' : 'desc',
                page: 1,
              })
            }
            onResetFilters={resetFilters}
          />

          {selectedIds.length > 0 && (
            <Banner tone="info" title={`${selectedIds.length} investigation${selectedIds.length === 1 ? '' : 's'} selected`}>
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <span className="text-xs text-ink-secondary">
                  Export selected metadata as JSON or perform role-permitted queue actions.
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={handleBulkExportJson}
                    className="inline-flex items-center gap-1.5 min-h-[32px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-primary hover:bg-surface-elevated transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Export selected JSON</span>
                  </button>
                  {canDelete && (
                    <button
                      type="button"
                      onClick={() => setDeleteDialogOpen(true)}
                      className="inline-flex items-center gap-1.5 min-h-[32px] px-3 py-1 rounded-md border border-verdict-malicious-border bg-verdict-malicious-bg text-xs font-medium text-verdict-malicious-fg hover:opacity-90 transition-opacity"
                    >
                      <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Delete selected</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setSelectedIds([])}
                    className="text-xs text-ink-muted hover:text-ink-primary px-2 py-1"
                  >
                    Deselect
                  </button>
                </div>
              </div>
            </Banner>
          )}

          {error ? (
            <Card>
              <ErrorState
                title="Unable to load investigation queue"
                message={error.message}
                code={apiError?.code}
                requestId={apiError?.requestId}
                onRetry={() => void refetch()}
              />
            </Card>
          ) : (
            <>
              <QueueTable
                investigations={items}
                isLoading={isLoading || !router.isReady}
                selectedIds={selectedIds}
                onToggleRow={handleToggleRow}
                onToggleAll={handleToggleAll}
                sortBy={filters.sortBy}
                sortOrder={filters.sortOrder}
                onSortChange={handleSortChange}
                feedbackByInvestigationId={feedbackByInvestigationId}
                feedbackCapped={feedbackCapped}
                emptyTitle={emptyStateProps.emptyTitle}
                emptyDescription={emptyStateProps.emptyDescription}
                emptyAction={emptyStateProps.emptyAction}
              />

              <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-ink-muted">
                <span className="tabular-nums">
                  Showing <span className="font-mono text-ink-primary">{items.length}</span> of{' '}
                  <span className="font-mono text-ink-primary">{totalCount}</span> investigations
                  {feedbackCapped ? ' · Tenant feedback summary exceeds 200-item preview' : ''}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={page <= 1}
                    onClick={() => updateUrlParams({ page: Math.max(1, page - 1) })}
                    className="min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-ink-primary disabled:opacity-40 hover:bg-surface-elevated transition-colors"
                  >
                    Previous
                  </button>
                  <span className="font-mono tabular-nums">
                    Page {page} of {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={page >= totalPages}
                    onClick={() => updateUrlParams({ page: page + 1 })}
                    className="min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-ink-primary disabled:opacity-40 hover:bg-surface-elevated transition-colors"
                  >
                    Next
                  </button>
                </div>
              </div>
            </>
          )}
        </Page.Body>
      </Page.Frame>

      <Dialog
        open={deleteDialogOpen}
        onOpenChange={(next) => {
          if (!isDeleting) setDeleteDialogOpen(next);
        }}
      >
        <Dialog.Content>
          <Dialog.Header>
            <Dialog.Title>
              Delete {selectedIds.length} investigation{selectedIds.length === 1 ? '' : 's'}?
            </Dialog.Title>
            <Dialog.Description>
              This permanently removes selected investigations, findings, indicators, and stored artifacts for your tenant.
            </Dialog.Description>
          </Dialog.Header>
          <div className="rounded-md border border-line-subtle bg-surface-inset p-3 text-xs font-mono text-ink-secondary space-y-1 max-h-40 overflow-y-auto">
            {selectedItems.map((item) => (
              <div key={item.id} className="truncate">
                {item.externalId} — {item.subject || '(no subject)'}
              </div>
            ))}
          </div>
          <Dialog.Footer>
            <button
              type="button"
              onClick={() => setDeleteDialogOpen(false)}
              disabled={isDeleting}
              className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleConfirmDelete()}
              disabled={isDeleting}
              className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-verdict-malicious-border bg-verdict-malicious-bg text-verdict-malicious-fg text-xs font-semibold hover:opacity-90 disabled:opacity-50"
            >
              {isDeleting ? 'Deleting…' : 'Confirm Delete'}
            </button>
          </Dialog.Footer>
        </Dialog.Content>
      </Dialog>
    </AppShell>
  );
}
