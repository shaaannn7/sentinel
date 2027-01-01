import React, { useMemo, useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { useQueries } from '@tanstack/react-query';
import {
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  FileUp,
  Filter,
  Globe,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import ErrorState from '../../src/components/ErrorState';
import { Banner } from '../../src/components/ui/Banner';
import { Card } from '../../src/components/ui/Card';
import { Chip } from '../../src/components/ui/Chip';
import { DefangedValue } from '../../src/components/ui/DefangedValue';
import { Page } from '../../src/components/ui/Page';
import { RelativeTime } from '../../src/components/ui/RelativeTime';
import { SkeletonRows } from '../../src/components/ui/Skeleton';
import { useToast } from '../../src/components/ui/Toast';
import { VerdictBadge } from '../../src/components/ui/VerdictBadge';
import { ApiError, api } from '../../src/lib/api/client';
import type { InvestigationDetail } from '../../src/lib/api/types';
import { useAuth } from '../../src/lib/auth/AuthContext';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';
import {
  aggregateIndicatorsFromDetails,
  buildIndicatorsCsv,
  type AggregatedIndicator,
} from '../../src/lib/indicators/aggregate';
import { downloadTextFile } from '../../src/lib/utils/security';

const DETAIL_SCAN_LIMIT = 50;

function readQueryString(val: string | string[] | undefined): string {
  return typeof val === 'string' ? val : Array.isArray(val) && val[0] ? val[0] : '';
}

export default function IndicatorsPage() {
  const router = useRouter();
  const { hasPermission } = useAuth();
  const { pushToast } = useToast();
  const canCreate = hasPermission('investigations:create');

  const urlQ = readQueryString(router.query.q);
  const urlType = readQueryString(router.query.type).toUpperCase() || 'ALL';
  const urlVerdict = readQueryString(router.query.verdict).toLowerCase() || 'ALL';
  const urlKey = `${urlQ}|${urlType}|${urlVerdict}`;

  const [draft, setDraft] = useState<{
    baseUrlKey: string;
    q: string;
    type: string;
    verdict: string;
  } | null>(null);
  const activeDraft = draft && draft.baseUrlKey === urlKey ? draft : null;
  const searchQuery = activeDraft ? activeDraft.q : urlQ;
  const typeFilter = activeDraft ? activeDraft.type : urlType;
  const verdictFilter = activeDraft ? activeDraft.verdict : urlVerdict;

  const [expandedKeys, setExpandedKeys] = useState<Set<string>>(() => new Set());

  const applyFilterPatch = (patch: Partial<{ q: string; type: string; verdict: string }>) => {
    const nextQ = patch.q ?? searchQuery;
    const nextType = patch.type ?? typeFilter;
    const nextVerdict = patch.verdict ?? verdictFilter;
    setDraft({ baseUrlKey: urlKey, q: nextQ, type: nextType, verdict: nextVerdict });

    if (!router.isReady) return;
    const query: Record<string, string> = {};
    if (nextQ.trim()) query.q = nextQ.trim();
    if (nextType !== 'ALL') query.type = nextType;
    if (nextVerdict !== 'ALL') query.verdict = nextVerdict;
    void router.replace({ pathname: '/indicators', query }, undefined, { shallow: true });
  };

  const listQuery = useInvestigations(
    { pageSize: DETAIL_SCAN_LIMIT, sortBy: 'created_at', sortOrder: 'desc' },
    { refetchOnWindowFocus: false },
  );

  const investigationItems = useMemo(
    () => listQuery.data?.investigations || [],
    [listQuery.data?.investigations],
  );

  const detailQueries = useQueries({
    queries: investigationItems.map((inv) => ({
      queryKey: ['investigation-detail', inv.id],
      queryFn: () => api.investigations.get(inv.id),
      staleTime: 60_000,
    })),
  });

  const detailsLoading =
    listQuery.isLoading || (investigationItems.length > 0 && detailQueries.some((q) => q.isLoading));
  const isRefetching = listQuery.isRefetching || detailQueries.some((q) => q.isRefetching);

  const loadedDetails = useMemo(
    () =>
      detailQueries
        .map((q) => q.data)
        .filter((item): item is InvestigationDetail => Boolean(item)),
    [detailQueries],
  );
  const failedDetailCount = detailQueries.filter((q) => Boolean(q.error)).length;

  const aggregated = useMemo(
    () => aggregateIndicatorsFromDetails(loadedDetails),
    [loadedDetails],
  );

  const availableTypes = useMemo(() => {
    const types = new Set<string>(['URL', 'DOMAIN', 'IP', 'EMAIL', 'HASH']);
    for (const item of aggregated) types.add(item.type);
    return Array.from(types).sort();
  }, [aggregated]);

  const filteredIndicators = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return aggregated.filter((item) => {
      if (typeFilter !== 'ALL' && item.type !== typeFilter) return false;
      if (verdictFilter !== 'ALL' && item.threatVerdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        item.value.toLowerCase().includes(q) ||
        item.type.toLowerCase().includes(q) ||
        item.source.toLowerCase().includes(q) ||
        item.linkedInvestigations.some(
          (inv) =>
            inv.externalId.toLowerCase().includes(q) ||
            inv.subject.toLowerCase().includes(q),
        )
      );
    });
  }, [aggregated, searchQuery, typeFilter, verdictFilter]);

  const highRiskCount = useMemo(
    () => aggregated.filter((i) => i.threatVerdict === 'malicious' || i.threatVerdict === 'phishing').length,
    [aggregated],
  );
  const multiCaseCount = useMemo(
    () => aggregated.filter((i) => i.linkedInvestigations.length > 1).length,
    [aggregated],
  );

  const totalInvestigations = listQuery.data?.total ?? 0;
  const isTruncatedScan = !detailsLoading && totalInvestigations > loadedDetails.length;
  const hasFilters = Boolean(searchQuery.trim() || typeFilter !== 'ALL' || verdictFilter !== 'ALL');

  const clearAllFilters = () => {
    applyFilterPatch({ q: '', type: 'ALL', verdict: 'ALL' });
  };

  const toggleExpanded = (key: string) => {
    setExpandedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const handleExportCsv = () => {
    if (filteredIndicators.length === 0) return;
    const csv = buildIndicatorsCsv(filteredIndicators);
    downloadTextFile(
      `sentinel-indicators-${new Date().toISOString().slice(0, 10)}.csv`,
      csv,
      'text/csv;charset=utf-8',
    );
    pushToast({
      tone: 'success',
      title: `Exported ${filteredIndicators.length} defanged indicator(s) to CSV.`,
    });
  };

  const handleRefresh = () => {
    void listQuery.refetch();
    for (const dq of detailQueries) {
      void dq.refetch();
    }
  };

  const listApiErr = listQuery.error instanceof ApiError ? listQuery.error : null;

  return (
    <AppShell routeLabel="Threat Indicators">
      <Head>
        <title>Threat Indicators — SENTINEL</title>
      </Head>

      <Page.Frame>
        <Page.Header
          title="Threat Indicators"
          description="Deduplicated observables extracted across analyzed messages, defanged by default with case traceability."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleRefresh}
                disabled={detailsLoading || isRefetching}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${isRefetching ? 'motion-safe:animate-spin text-accent' : ''}`}
                  aria-hidden="true"
                />
                <span>Refresh</span>
              </button>
              <button
                type="button"
                onClick={handleExportCsv}
                disabled={filteredIndicators.length === 0}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-xs font-semibold hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export defanged CSV</span>
              </button>
            </div>
          }
        />

        {(isTruncatedScan || failedDetailCount > 0) && (
          <Banner tone="info" title="Scoped client-side aggregation">
            Aggregating observables from the latest {loadedDetails.length} of {totalInvestigations}{' '}
            investigations in this workspace (dedicated global IOC search index endpoint pending).
            {failedDetailCount > 0 ? ` ${failedDetailCount} investigation record(s) failed to load.` : ''}
          </Banner>
        )}

        {/* Summary Strip */}
        <section aria-label="Indicator summary" className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <Card>
            <Card.Body className="px-4 py-3 space-y-1">
              <p className="text-xs font-medium text-ink-muted">Unique observables</p>
              <p className="text-xl font-semibold text-ink-primary tabular-nums">{aggregated.length}</p>
            </Card.Body>
          </Card>
          <Card>
            <Card.Body className="px-4 py-3 space-y-1">
              <p className="text-xs font-medium text-ink-muted">Malicious or phishing</p>
              <p className="text-xl font-semibold text-verdict-malicious-fg tabular-nums">{highRiskCount}</p>
            </Card.Body>
          </Card>
          <Card>
            <Card.Body className="px-4 py-3 space-y-1">
              <p className="text-xs font-medium text-ink-muted">Multi-case sightings</p>
              <p className="text-xl font-semibold text-ink-primary tabular-nums">{multiCaseCount}</p>
            </Card.Body>
          </Card>
          <Card>
            <Card.Body className="px-4 py-3 space-y-1">
              <p className="text-xs font-medium text-ink-muted">Cases scanned</p>
              <p className="text-xl font-semibold text-ink-primary tabular-nums">{loadedDetails.length}</p>
            </Card.Body>
          </Card>
        </section>

        {/* Filter Bar */}
        <Card>
          <Card.Body className="p-3 sm:p-4 flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[220px]">
              <Search
                className="w-4 h-4 text-ink-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => {
                  applyFilterPatch({ q: e.target.value });
                }}
                placeholder="Search URL, domain, IP, hash, provider, or case ID..."
                aria-label="Search indicators"
                className="w-full min-h-[38px] pl-9 pr-8 py-1.5 rounded-md border border-line-control bg-surface-inset text-sm text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => applyFilterPatch({ q: '' })}
                  aria-label="Clear search query"
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-ink-muted hover:text-ink-primary p-1 rounded"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 text-xs font-medium text-ink-muted">
                <Filter className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Filter:</span>
              </span>
              <select
                value={typeFilter}
                onChange={(e) => {
                  applyFilterPatch({ type: e.target.value });
                }}
                aria-label="Filter by indicator type"
                className="min-h-[38px] px-2.5 py-1.5 rounded-md border border-line-control bg-surface-inset text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
              >
                <option value="ALL">All Types</option>
                {availableTypes.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>

              <select
                value={verdictFilter}
                onChange={(e) => {
                  applyFilterPatch({ verdict: e.target.value });
                }}
                aria-label="Filter by reputation verdict"
                className="min-h-[38px] px-2.5 py-1.5 rounded-md border border-line-control bg-surface-inset text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
              >
                <option value="ALL">All Verdicts</option>
                <option value="malicious">Malicious</option>
                <option value="phishing">Phishing</option>
                <option value="suspicious">Suspicious</option>
                <option value="benign">Benign</option>
                <option value="unknown">Unknown</option>
              </select>

              {hasFilters && (
                <button
                  type="button"
                  onClick={clearAllFilters}
                  className="min-h-[38px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
                >
                  Clear filters
                </button>
              )}
            </div>
          </Card.Body>
        </Card>

        <Page.Body>
          {listQuery.error ? (
            <Card>
              <ErrorState
                title="Unable to load Threat Indicators"
                message={listQuery.error.message}
                code={listApiErr?.code}
                requestId={listApiErr?.requestId}
                onRetry={handleRefresh}
              />
            </Card>
          ) : detailsLoading && loadedDetails.length === 0 ? (
            <Card>
              <Card.Body>
                <SkeletonRows rows={6} />
              </Card.Body>
            </Card>
          ) : aggregated.length === 0 ? (
            <Card>
              <Card.Body className="p-8 sm:p-10 text-center space-y-4">
                <div className="w-11 h-11 rounded-lg bg-accent/15 border border-accent/30 text-accent flex items-center justify-center mx-auto">
                  <Globe className="w-5 h-5" aria-hidden="true" />
                </div>
                <div className="max-w-md mx-auto space-y-1.5">
                  <h2 className="text-lg font-semibold text-ink-primary">No threat indicators extracted yet</h2>
                  <p className="text-sm text-ink-secondary">
                    Analyze raw email files to extract URLs, sender domains, IP addresses, and attachment hashes with safe defanging and case counts.
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
                  {canCreate && (
                    <Link
                      href="/investigations/new"
                      className="inline-flex items-center gap-2 min-h-[38px] px-4 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-sm font-semibold hover:bg-accent-fill-hover transition-colors"
                    >
                      <FileUp className="w-4 h-4" aria-hidden="true" />
                      <span>Upload email</span>
                    </Link>
                  )}
                  <Link
                    href="/investigations"
                    className="inline-flex items-center gap-2 min-h-[38px] px-4 py-1.5 rounded-md border border-line-control bg-surface-elevated text-sm font-medium text-ink-primary hover:bg-surface-raised transition-colors"
                  >
                    <span>Browse investigations</span>
                  </Link>
                </div>
              </Card.Body>
            </Card>
          ) : filteredIndicators.length === 0 ? (
            <Card>
              <Card.Body className="p-8 text-center space-y-3">
                <ShieldAlert className="w-6 h-6 text-ink-muted mx-auto" aria-hidden="true" />
                <p className="text-sm font-medium text-ink-primary">No indicators match your current filters</p>
                <p className="text-xs text-ink-muted">
                  Try widening your search query or clearing the type and verdict filters.
                </p>
                <div>
                  <button
                    type="button"
                    onClick={clearAllFilters}
                    className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary hover:bg-surface-raised transition-colors"
                  >
                    Clear all filters
                  </button>
                </div>
              </Card.Body>
            </Card>
          ) : (
            <Card>
              {/* Desktop / Tablet Table */}
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                    <tr>
                      <th scope="col" className="px-4 py-3">Type</th>
                      <th scope="col" className="px-4 py-3">Observable (Defanged)</th>
                      <th scope="col" className="px-4 py-3">Reputation</th>
                      <th scope="col" className="px-4 py-3">Linked Cases</th>
                      <th scope="col" className="px-4 py-3 text-right">Last Seen</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line-subtle">
                    {filteredIndicators.map((item) => (
                      <IndicatorDesktopRow
                        key={item.key}
                        item={item}
                        expanded={expandedKeys.has(item.key)}
                        onToggleExpand={() => toggleExpanded(item.key)}
                      />
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Mobile Stacked Cards */}
              <div className="md:hidden divide-y divide-line-subtle">
                {filteredIndicators.map((item) => {
                  const primary = item.linkedInvestigations[0];
                  const isMock = item.source.toLowerCase().includes('mock');
                  return (
                    <div key={item.key} className="p-4 space-y-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <Chip label={item.type} tone="neutral" />
                          <VerdictBadge verdict={item.threatVerdict} size="sm" />
                          {isMock && <Chip label="Mock provider" tone="warning" />}
                        </div>
                        <RelativeTime iso={item.lastSeen} className="text-xs text-ink-muted shrink-0" />
                      </div>
                      <DefangedValue value={item.value} kind={item.kind} allowReveal />
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <span className="text-ink-muted">
                          {item.linkedInvestigations.length}{' '}
                          {item.linkedInvestigations.length === 1 ? 'linked case' : 'linked cases'}
                          {item.maxConfidencePct > 0 ? ` · ${item.maxConfidencePct}% confidence` : ''}
                        </span>
                        {primary && (
                          <Link
                            href={`/investigations/${primary.id}/indicators`}
                            className="inline-flex items-center gap-1 font-mono text-accent hover:underline"
                          >
                            <span>{primary.externalId}</span>
                            <ExternalLink className="w-3 h-3" aria-hidden="true" />
                          </Link>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="px-4 py-2.5 bg-surface-elevated/60 border-t border-line-subtle flex flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
                <span>
                  Showing {filteredIndicators.length} of {aggregated.length} deduplicated indicator(s)
                </span>
                <span>All observables defanged by default — raw reveal never creates clickable links</span>
              </div>
            </Card>
          )}
        </Page.Body>
      </Page.Frame>
    </AppShell>
  );
}

interface IndicatorDesktopRowProps {
  item: AggregatedIndicator;
  expanded: boolean;
  onToggleExpand: () => void;
}

function IndicatorDesktopRow({ item, expanded, onToggleExpand }: IndicatorDesktopRowProps) {
  const primary = item.linkedInvestigations[0];
  const hasMultiple = item.linkedInvestigations.length > 1;
  const isMock = item.source.toLowerCase().includes('mock');

  return (
    <>
      <tr className="hover:bg-surface-elevated/40 transition-colors">
        <td className="px-4 py-3 align-top whitespace-nowrap">
          <Chip label={item.type} tone="neutral" />
        </td>
        <td className="px-4 py-3 align-top max-w-[360px]">
          <DefangedValue value={item.value} kind={item.kind} allowReveal />
        </td>
        <td className="px-4 py-3 align-top">
          <div className="flex flex-wrap items-center gap-1.5">
            <VerdictBadge verdict={item.threatVerdict} size="sm" />
            <span className="text-xs text-ink-secondary">{item.source}</span>
            {isMock && <Chip label="Mock provider" tone="warning" />}
          </div>
          {item.maxConfidencePct > 0 && (
            <p className="text-xs text-ink-muted mt-1 tabular-nums">{item.maxConfidencePct}% confidence</p>
          )}
        </td>
        <td className="px-4 py-3 align-top">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center px-2 py-0.5 rounded bg-surface-elevated border border-line-subtle font-mono text-xs font-semibold text-ink-primary tabular-nums">
              {item.linkedInvestigations.length}{' '}
              {item.linkedInvestigations.length === 1 ? 'case' : 'cases'}
            </span>
            {primary && (
              <Link
                href={`/investigations/${primary.id}/indicators`}
                className="inline-flex items-center gap-1 font-mono text-xs text-accent hover:underline whitespace-nowrap"
              >
                <span>{primary.externalId}</span>
                <ExternalLink className="w-3 h-3" aria-hidden="true" />
              </Link>
            )}
            {hasMultiple && (
              <button
                type="button"
                onClick={onToggleExpand}
                aria-expanded={expanded}
                className="inline-flex items-center gap-1 text-xs font-medium text-ink-secondary hover:text-ink-primary transition-colors"
              >
                <span>{expanded ? 'Hide all' : `+${item.linkedInvestigations.length - 1} more`}</span>
                {expanded ? (
                  <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                )}
              </button>
            )}
          </div>
        </td>
        <td className="px-4 py-3 align-top text-right whitespace-nowrap">
          <RelativeTime iso={item.lastSeen} className="text-xs text-ink-muted" />
        </td>
      </tr>
      {hasMultiple && expanded && (
        <tr className="bg-surface-elevated/30">
          <td colSpan={5} className="px-4 py-3">
            <div className="space-y-1.5">
              <p className="text-xs font-semibold text-ink-secondary">
                All linked investigations ({item.linkedInvestigations.length}):
              </p>
              <ul className="flex flex-wrap gap-2">
                {item.linkedInvestigations.map((inv) => (
                  <li key={inv.id}>
                    <Link
                      href={`/investigations/${inv.id}/indicators`}
                      className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md border border-line-control bg-surface-raised text-xs text-ink-primary hover:border-accent/50 transition-colors"
                    >
                      <span className="font-mono text-accent">{inv.externalId}</span>
                      <span className="truncate max-w-[220px]">{inv.subject}</span>
                      <ExternalLink className="w-3 h-3 text-ink-muted shrink-0" aria-hidden="true" />
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
