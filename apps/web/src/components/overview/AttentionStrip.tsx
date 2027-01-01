import React from 'react';
import Link from 'next/link';
import { Activity, ChevronRight, Clock, Layers, Plug, ShieldAlert } from 'lucide-react';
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
    'flex flex-col justify-between min-h-[112px] rounded-lg border border-line-subtle bg-surface-raised p-4 hover:border-line-control transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring';

  return (
    <section aria-label="Attention summary" className="space-y-3">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5">
        {/* 1. Unreviewed Malicious */}
        <Link href="/investigations?verdict=malicious" className={cardBase}>
          <div className="flex items-center justify-between gap-2 text-xs font-medium text-ink-secondary">
            <span>Malicious to review</span>
            <ShieldAlert className="w-4 h-4 text-verdict-malicious-accent shrink-0" aria-hidden="true" />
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
            <div className="mt-2 flex flex-col justify-between flex-1 gap-2">
              <div className="flex items-baseline gap-2">
                <span
                  className={
                    maliciousStats.count > 0
                      ? 'text-[28px] leading-none font-semibold tabular-nums text-verdict-malicious-fg'
                      : 'text-[28px] leading-none font-semibold tabular-nums text-ink-primary'
                  }
                >
                  {maliciousStats.count}
                </span>
                {phishingTotal > 0 && (
                  <span className="text-xs font-medium tabular-nums text-verdict-phishing-fg">
                    +{phishingTotal} phishing
                  </span>
                )}
              </div>
              <p className="text-xs text-ink-muted inline-flex items-center gap-1">
                <span>
                  {maliciousStats.isExactUnreviewed
                    ? `${maliciousStats.total} total malicious · Filter queue`
                    : `${maliciousStats.total} total · Review status capped`}
                </span>
                {maliciousStats.isExactUnreviewed && (
                  <ChevronRight className="w-3 h-3 shrink-0" aria-hidden="true" />
                )}
              </p>
            </div>
          )}
        </Link>

        {/* 2. Unreviewed Suspicious */}
        <Link href="/investigations?verdict=suspicious" className={cardBase}>
          <div className="flex items-center justify-between gap-2 text-xs font-medium text-ink-secondary">
            <span>Suspicious to review</span>
            <Activity className="w-4 h-4 text-verdict-suspicious-accent shrink-0" aria-hidden="true" />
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
            <div className="mt-2 flex flex-col justify-between flex-1 gap-2">
              <div
                className={
                  suspiciousStats.count > 0
                    ? 'text-[28px] leading-none font-semibold tabular-nums text-verdict-suspicious-fg'
                    : 'text-[28px] leading-none font-semibold tabular-nums text-ink-primary'
                }
              >
                {suspiciousStats.count}
              </div>
              <p className="text-xs text-ink-muted inline-flex items-center gap-1">
                <span>
                  {suspiciousStats.isExactUnreviewed
                    ? `${suspiciousStats.total} total suspicious · Filter queue`
                    : `${suspiciousStats.total} total · Review status capped`}
                </span>
                {suspiciousStats.isExactUnreviewed && (
                  <ChevronRight className="w-3 h-3 shrink-0" aria-hidden="true" />
                )}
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
            <div className="mt-2 flex flex-col justify-between flex-1 gap-2">
              <div className="flex items-baseline gap-2">
                <span className="text-[28px] leading-none font-semibold tabular-nums text-ink-primary">
                  {queueDepth}
                </span>
                {failedJobs > 0 && (
                  <span className="text-xs font-medium text-verdict-malicious-fg">
                    {failedJobs} failed
                  </span>
                )}
              </div>
              <p className="text-xs text-ink-muted inline-flex items-center gap-1">
                <span>Worker mode: {jobsData.mode} · View queued</span>
                <ChevronRight className="w-3 h-3 shrink-0" aria-hidden="true" />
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
            <div className="mt-2 flex flex-col justify-between flex-1 gap-2">
              <div className="text-base font-semibold text-ink-secondary">None yet</div>
              <p className="text-xs text-ink-muted">No messages ingested</p>
            </div>
          ) : (
            <div className="mt-2 flex flex-col justify-between flex-1 gap-2 min-w-0">
              <div className="text-base font-semibold text-ink-primary truncate leading-snug pt-0.5">
                <RelativeTime
                  iso={latestInvestigation.createdAt}
                  showTooltip={false}
                  className="text-base font-semibold text-ink-primary"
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

      {/* 5. Connector Health Bar (role-honest, calm enterprise copy) */}
      <Card>
        <Card.Body className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0 text-xs sm:text-sm">
            <Plug className="w-4 h-4 text-ink-muted shrink-0" aria-hidden="true" />
            <span className="font-medium text-ink-primary whitespace-nowrap shrink-0">Connector health:</span>
            {!canReadConnectors ? (
              <span className="text-xs text-ink-muted">
                Unavailable — requires admin permission (connectors:read)
              </span>
            ) : connectorsLoading ? (
              <Skeleton className="h-4 w-44" />
            ) : connectorsError || !connectorsData ? (
              (() => {
                const rawReason = errorReason(connectorsError, 'Unable to load mail connectors');
                const isDisabledHint = /connectors_enabled|disabled/i.test(rawReason);
                return isDisabledHint ? (
                  <span
                    className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-ink-secondary"
                    title={rawReason}
                  >
                    <Chip label="Disabled" tone="neutral" variant="dot" />
                    <span className="text-ink-muted">Mail ingestion connectors are turned off; upload or CLI active.</span>
                  </span>
                ) : (
                  <span className="text-xs text-status-warning-fg">
                    Unavailable — {rawReason}
                  </span>
                );
              })()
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
                      variant="dot"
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
              className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded px-1"
            >
              <span>Manage connectors</span>
              <ChevronRight className="w-3 h-3" aria-hidden="true" />
            </Link>
          )}
        </Card.Body>
      </Card>
    </section>
  );
}
