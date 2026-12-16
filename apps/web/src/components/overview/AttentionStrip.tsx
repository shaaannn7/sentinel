import React from 'react';
import Link from 'next/link';
import { Activity, Clock, Layers, Plug, ShieldAlert } from 'lucide-react';
import { ApiError } from '../../lib/api/client';
import type {
  ConnectorListResponse,
  FeedbackListResponse,
  InvestigationListResponse,
  QueueStatusResponse,
} from '../../lib/api/types';
import { defangObservable } from '../../lib/utils/security';
import { Card } from '../ui/Card';
import { Chip } from '../ui/Chip';
import { RelativeTime } from '../ui/RelativeTime';
import { Skeleton } from '../ui/Skeleton';

export interface AttentionStripProps {
  maliciousData?: InvestigationListResponse;
  maliciousLoading: boolean;
  maliciousError: unknown;
  phishingData?: InvestigationListResponse;
  suspiciousData?: InvestigationListResponse;
  suspiciousLoading: boolean;
  suspiciousError: unknown;
  feedbackData?: FeedbackListResponse;
  feedbackError: unknown;
  jobsData?: QueueStatusResponse;
  jobsLoading: boolean;
  jobsError: unknown;
  recentData?: InvestigationListResponse;
  recentLoading: boolean;
  recentError: unknown;
  canReadConnectors: boolean;
  connectorsData?: ConnectorListResponse;
  connectorsLoading: boolean;
  connectorsError: unknown;
}

function errorReason(err: unknown, fallback: string): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

function countUnreviewed(
  listData: InvestigationListResponse | undefined,
  feedbackData: FeedbackListResponse | undefined,
  feedbackError: unknown,
): { count: number; isExactUnreviewed: boolean; total: number } {
  if (!listData) return { count: 0, isExactUnreviewed: false, total: 0 };
  const total = listData.total;
  const feedbackItems = feedbackData?.items;
  const withinBounds =
    !feedbackError &&
    Array.isArray(feedbackItems) &&
    total <= listData.investigations.length &&
    (feedbackData?.total ?? 0) <= feedbackItems.length;

  if (!withinBounds) {
    return { count: total, isExactUnreviewed: false, total };
  }

  const reviewedIds = new Set(feedbackItems.map((item) => item.investigation_id));
  const unreviewed = listData.investigations.filter((inv) => !reviewedIds.has(inv.id)).length;
  return { count: unreviewed, isExactUnreviewed: true, total };
}

export function AttentionStrip({
  maliciousData,
  maliciousLoading,
  maliciousError,
  phishingData,
  suspiciousData,
  suspiciousLoading,
  suspiciousError,
  feedbackData,
  feedbackError,
  jobsData,
  jobsLoading,
  jobsError,
  recentData,
  recentLoading,
  recentError,
  canReadConnectors,
  connectorsData,
  connectorsLoading,
  connectorsError,
}: AttentionStripProps) {
  const maliciousStats = countUnreviewed(maliciousData, feedbackData, feedbackError);
  const suspiciousStats = countUnreviewed(suspiciousData, feedbackData, feedbackError);
  const phishingTotal = phishingData?.total ?? 0;

  const queueDepth = jobsData ? jobsData.tenant_queued + jobsData.tenant_active : 0;
  const failedJobs = jobsData?.global_failed_registry ?? 0;
  const latestInvestigation = recentData?.investigations?.[0];

  const cardBase =
    'block rounded-lg border border-line-subtle bg-surface-raised p-4 hover:border-line-strong transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring';

  return (
    <section aria-label="Attention summary" className="space-y-3">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* 1. Unreviewed Malicious */}
        <Link href="/investigations?verdict=malicious" className={cardBase}>
          <div className="flex items-center justify-between gap-2 text-xs font-medium text-ink-secondary">
            <span>Malicious to review</span>
            <ShieldAlert className="w-4 h-4 text-verdict-malicious-fg shrink-0" aria-hidden="true" />
          </div>
          {maliciousLoading ? (
            <div className="mt-2 space-y-2">
              <Skeleton className="h-7 w-16" />
              <Skeleton className="h-4 w-36" />
            </div>
          ) : maliciousError ? (
            <div className="mt-2 space-y-1">
              <div className="text-base font-semibold text-status-warning-fg">Unavailable</div>
              <p className="text-xs text-ink-muted line-clamp-2">
                {errorReason(maliciousError, 'Failed to query malicious queue')}
              </p>
            </div>
          ) : (
            <div className="mt-2 space-y-1">
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-verdict-malicious-fg">
                  {maliciousStats.count}
                </span>
                {phishingTotal > 0 && (
                  <span className="text-xs font-mono text-verdict-phishing-fg">
                    +{phishingTotal} phishing
                  </span>
                )}
              </div>
              <p className="text-xs text-ink-muted">
                {maliciousStats.isExactUnreviewed
                  ? `${maliciousStats.total} total malicious · Filter queue →`
                  : `${maliciousStats.total} total · Review status capped`}
              </p>
            </div>
          )}
        </Link>

        {/* 2. Unreviewed Suspicious */}
        <Link href="/investigations?verdict=suspicious" className={cardBase}>
          <div className="flex items-center justify-between gap-2 text-xs font-medium text-ink-secondary">
            <span>Suspicious to review</span>
            <Activity className="w-4 h-4 text-verdict-suspicious-fg shrink-0" aria-hidden="true" />
          </div>
          {suspiciousLoading ? (
            <div className="mt-2 space-y-2">
              <Skeleton className="h-7 w-16" />
              <Skeleton className="h-4 w-36" />
            </div>
          ) : suspiciousError ? (
            <div className="mt-2 space-y-1">
              <div className="text-base font-semibold text-status-warning-fg">Unavailable</div>
              <p className="text-xs text-ink-muted line-clamp-2">
                {errorReason(suspiciousError, 'Failed to query suspicious queue')}
              </p>
            </div>
          ) : (
            <div className="mt-2 space-y-1">
              <div className="text-2xl font-semibold font-mono tabular-nums text-verdict-suspicious-fg">
                {suspiciousStats.count}
              </div>
              <p className="text-xs text-ink-muted">
                {suspiciousStats.isExactUnreviewed
                  ? `${suspiciousStats.total} total suspicious · Filter queue →`
                  : `${suspiciousStats.total} total · Review status capped`}
              </p>
            </div>
          )}
        </Link>

        {/* 3. Queue Depth */}
        <Link
          href={failedJobs > 0 ? '/investigations?status=failed' : '/investigations?status=queued'}
          className={cardBase}
        >
          <div className="flex items-center justify-between gap-2 text-xs font-medium text-ink-secondary">
            <span>Queue depth</span>
            <Layers className="w-4 h-4 text-accent shrink-0" aria-hidden="true" />
          </div>
          {jobsLoading ? (
            <div className="mt-2 space-y-2">
              <Skeleton className="h-7 w-16" />
              <Skeleton className="h-4 w-36" />
            </div>
          ) : jobsError || !jobsData ? (
            <div className="mt-2 space-y-1">
              <div className="text-base font-semibold text-status-warning-fg">Unavailable</div>
              <p className="text-xs text-ink-muted line-clamp-2">
                {errorReason(jobsError, 'Queue telemetry unavailable')}
              </p>
            </div>
          ) : (
            <div className="mt-2 space-y-1">
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-ink-primary">
                  {queueDepth}
                </span>
                {failedJobs > 0 && (
                  <span className="text-xs font-medium text-verdict-malicious-fg">
                    {failedJobs} failed
                  </span>
                )}
              </div>
              <p className="text-xs text-ink-muted">
                Worker mode: {jobsData.mode} · View queued →
              </p>
            </div>
          )}
        </Link>

        {/* 4. Last Ingested Message */}
        <Link href="/investigations?sortBy=created_at&sortOrder=desc" className={cardBase}>
          <div className="flex items-center justify-between gap-2 text-xs font-medium text-ink-secondary">
            <span>Last ingested</span>
            <Clock className="w-4 h-4 text-ink-muted shrink-0" aria-hidden="true" />
          </div>
          {recentLoading ? (
            <div className="mt-2 space-y-2">
              <Skeleton className="h-7 w-28" />
              <Skeleton className="h-4 w-40" />
            </div>
          ) : recentError ? (
            <div className="mt-2 space-y-1">
              <div className="text-base font-semibold text-status-warning-fg">Unavailable</div>
              <p className="text-xs text-ink-muted line-clamp-2">
                {errorReason(recentError, 'Unable to read latest investigation')}
              </p>
            </div>
          ) : !latestInvestigation ? (
            <div className="mt-2 space-y-1">
              <div className="text-base font-semibold text-ink-secondary">None yet</div>
              <p className="text-xs text-ink-muted">No messages ingested</p>
            </div>
          ) : (
            <div className="mt-2 space-y-1 min-w-0">
              <div className="text-lg font-semibold text-ink-primary truncate">
                <RelativeTime
                  iso={latestInvestigation.createdAt}
                  showTooltip={false}
                  className="text-lg font-semibold text-ink-primary"
                />
              </div>
              <p className="text-xs font-mono text-ink-muted truncate">
                {latestInvestigation.externalId} ·{' '}
                {defangObservable(latestInvestigation.sender || 'unknown', 'email')}
              </p>
            </div>
          )}
        </Link>
      </div>

      {/* 5. Connector Health Bar (role-honest) */}
      <Card>
        <Card.Body className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0 text-sm">
            <Plug className="w-4 h-4 text-ink-muted shrink-0" aria-hidden="true" />
            <span className="font-medium text-ink-primary whitespace-nowrap shrink-0">Connector health:</span>
            {!canReadConnectors ? (
              <span className="text-xs text-ink-muted">
                Unavailable — requires admin permission (connectors:read)
              </span>
            ) : connectorsLoading ? (
              <Skeleton className="h-4 w-44" />
            ) : connectorsError || !connectorsData ? (
              <span className="text-xs text-status-warning-fg">
                Unavailable — {errorReason(connectorsError, 'Unable to load mail connectors')}
              </span>
            ) : connectorsData.total === 0 ? (
              <span className="text-xs text-ink-secondary">
                No mailbox connectors configured; ingest runs via upload or CLI
              </span>
            ) : (
              (() => {
                const enabled = connectorsData.items.filter((c) => c.enabled);
                const failing = connectorsData.items.filter((c) => (c.consecutive_failures ?? 0) > 0);
                return (
                  <span className="flex flex-wrap items-center gap-2 text-xs text-ink-secondary">
                    <Chip
                      label={`${enabled.length}/${connectorsData.total} active`}
                      tone={failing.length > 0 ? 'warning' : enabled.length > 0 ? 'pass' : 'neutral'}
                    />
                    {failing.length > 0 && (
                      <span className="text-verdict-malicious-fg">
                        {failing.length} reporting sync failures
                      </span>
                    )}
                  </span>
                );
              })()
            )}
          </div>

          {canReadConnectors && (
            <Link
              href="/admin"
              className="text-xs font-medium text-accent hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded px-1"
            >
              Manage connectors →
            </Link>
          )}
        </Card.Body>
      </Card>
    </section>
  );
}
