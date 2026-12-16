import React, { useEffect, useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { RefreshCw } from 'lucide-react';
import AppShell from '../src/components/AppShell';
import ErrorState from '../src/components/ErrorState';
import InvestigationTable from '../src/components/InvestigationTable';
import UploadDropzone from '../src/components/UploadDropzone';
import { AttentionStrip } from '../src/components/overview/AttentionStrip';
import { FirstRunState } from '../src/components/overview/FirstRunState';
import { SecondaryMetrics } from '../src/components/overview/SecondaryMetrics';
import { Banner } from '../src/components/ui/Banner';
import { Card } from '../src/components/ui/Card';
import { KeyboardHint } from '../src/components/ui/KeyboardHint';
import { Page, Section } from '../src/components/ui/Page';
import { ApiError } from '../src/lib/api/client';
import { useAuth } from '../src/lib/auth/AuthContext';
import { useBrainStatus } from '../src/lib/hooks/useBrain';
import {
  useConnectorsHealth,
  useInvestigations,
  useJobsStatus,
  useTenantFeedback,
  useUploadInvestigation,
} from '../src/lib/hooks/useInvestigation';

function formatFreshness(dataUpdatedAt: number, nowMs: number, isFetching: boolean): string {
  if (isFetching) return 'Updating…';
  if (!dataUpdatedAt) return 'Waiting for data';
  const diffSec = Math.max(0, Math.round((nowMs - dataUpdatedAt) / 1000));
  if (diffSec < 5) return 'Updated just now';
  if (diffSec < 60) return `Updated ${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  return `Updated ${diffMin}m ago`;
}

export default function DashboardPage() {
  const router = useRouter();
  const { hasPermission } = useAuth();
  const canUpload = hasPermission('investigations:create');
  const canReadConnectors = hasPermission('connectors:read');
  const canManageConnectors = hasPermission('connectors:manage');

  const pollOptions = { refetchInterval: 30_000, refetchOnWindowFocus: true } as const;

  const recentQuery = useInvestigations(
    { pageSize: 10, sortBy: 'created_at', sortOrder: 'desc' },
    pollOptions,
  );
  const maliciousQuery = useInvestigations({ verdict: 'malicious', pageSize: 100 }, pollOptions);
  const phishingQuery = useInvestigations({ verdict: 'phishing', pageSize: 100 }, pollOptions);
  const suspiciousQuery = useInvestigations({ verdict: 'suspicious', pageSize: 100 }, pollOptions);
  const feedbackQuery = useTenantFeedback(200, true, 30_000);
  const jobsQuery = useJobsStatus(true, 30_000);
  const connectorsQuery = useConnectorsHealth(canReadConnectors, 60_000);
  const brainQuery = useBrainStatus({ refetchInterval: 60_000, refetchOnWindowFocus: true });

  const {
    mutate: uploadInvestigation,
    isPending: isUploading,
    error: uploadError,
  } = useUploadInvestigation();

  const [nowMs, setNowMs] = useState<number>(() => recentQuery.dataUpdatedAt || 0);
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => {
      setNowMs(Date.now());
    }, 5000);
    return () => window.clearInterval(id);
  }, []);

  const refreshAll = () => {
    setNowMs(Date.now());
    void Promise.all([
      recentQuery.refetch(),
      maliciousQuery.refetch(),
      phishingQuery.refetch(),
      suspiciousQuery.refetch(),
      feedbackQuery.refetch(),
      jobsQuery.refetch(),
      canReadConnectors ? connectorsQuery.refetch() : Promise.resolve(),
      brainQuery.refetch(),
    ]);
  };

  const handleUpload = (file: File) => {
    setUploadNotice(null);
    uploadInvestigation(file, {
      onSuccess: (result) => {
        if (result.status === 'queued') {
          setUploadNotice(`Queued ${result.externalId} for background worker analysis.`);
        }
        void router.push(`/investigations/${encodeURIComponent(result.investigationId)}/overview`);
      },
    });
  };

  const items = recentQuery.data?.investigations || [];
  const totalCount = recentQuery.data?.total ?? 0;
  const isFirstRun = !recentQuery.isLoading && !recentQuery.error && totalCount === 0;
  const listErr = recentQuery.error instanceof ApiError ? recentQuery.error : null;
  const uploadErr = uploadError instanceof ApiError ? uploadError : null;
  const effectiveNow = nowMs || recentQuery.dataUpdatedAt;
  const freshnessText = formatFreshness(recentQuery.dataUpdatedAt, effectiveNow, recentQuery.isFetching);

  return (
    <AppShell routeLabel="Overview">
      <Head>
        <title>Overview — SENTINEL</title>
      </Head>

      <Page.Frame>
        <Page.Header
          title="Overview"
          description="Prioritize suspicious emails and review recent triage."
          actions={
            <div className="flex items-center gap-2 text-xs text-ink-muted">
              <span aria-live="polite" className="tabular-nums">
                {freshnessText}
              </span>
              <button
                type="button"
                onClick={refreshAll}
                aria-label="Refresh overview"
                title="Refresh overview"
                className="inline-flex items-center justify-center min-w-[36px] min-h-[36px] rounded-md border border-line-control bg-surface-raised text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
              >
                <RefreshCw
                  className={`w-4 h-4 ${recentQuery.isFetching ? 'motion-safe:animate-spin text-accent' : ''}`}
                  aria-hidden="true"
                />
              </button>
            </div>
          }
        />

        <Page.Body>
          {uploadError && (
            <Banner tone="error" title="Upload failed">
              {uploadError.message}
              {uploadErr?.code ? ` (${uploadErr.code})` : ''}
            </Banner>
          )}

          {isFirstRun ? (
            <FirstRunState
              canUpload={canUpload}
              canManageConnectors={canManageConnectors}
              onUpload={handleUpload}
              uploading={isUploading}
            />
          ) : (
            <>
              <AttentionStrip
                maliciousData={maliciousQuery.data}
                maliciousLoading={maliciousQuery.isLoading}
                maliciousError={maliciousQuery.error}
                phishingData={phishingQuery.data}
                suspiciousData={suspiciousQuery.data}
                suspiciousLoading={suspiciousQuery.isLoading}
                suspiciousError={suspiciousQuery.error}
                feedbackData={feedbackQuery.data}
                feedbackError={feedbackQuery.error}
                jobsData={jobsQuery.data}
                jobsLoading={jobsQuery.isLoading}
                jobsError={jobsQuery.error}
                recentData={recentQuery.data}
                recentLoading={recentQuery.isLoading}
                recentError={recentQuery.error}
                canReadConnectors={canReadConnectors}
                connectorsData={connectorsQuery.data}
                connectorsLoading={connectorsQuery.isLoading}
                connectorsError={connectorsQuery.error}
              />

              {canUpload && (
                <UploadDropzone
                  variant="compact"
                  onUpload={handleUpload}
                  disabled={isUploading}
                  statusMessage={uploadNotice}
                />
              )}

              <Section
                title="Recent investigations"
                description="Latest 10 analyzed messages sorted newest first. Use j/k and Enter to inspect."
                actions={
                  <Link
                    href="/investigations"
                    className="text-sm font-medium text-accent hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded px-1"
                  >
                    View all ({totalCount})
                  </Link>
                }
              >
                {recentQuery.error ? (
                  <Card>
                    <ErrorState
                      title="Failed to load investigations"
                      message={recentQuery.error.message}
                      code={listErr?.code}
                      requestId={listErr?.requestId}
                      onRetry={() => void recentQuery.refetch()}
                    />
                  </Card>
                ) : (
                  <InvestigationTable
                    investigations={items}
                    isLoading={recentQuery.isLoading}
                    caption="Recent investigations"
                  />
                )}
              </Section>
            </>
          )}

          <SecondaryMetrics
            brainData={brainQuery.data}
            brainLoading={brainQuery.isLoading}
            brainError={brainQuery.error}
            feedbackData={feedbackQuery.data}
            feedbackLoading={feedbackQuery.isLoading}
            feedbackError={feedbackQuery.error}
          />

          <footer className="pt-4 border-t border-line-subtle flex flex-wrap items-center justify-between gap-3 text-xs text-ink-muted">
            <span>
              Using the terminal? Run{' '}
              <code className="font-mono text-ink-secondary">./sentinel analyze &lt;file.eml&gt;</code>
            </span>
            <KeyboardHint keys="?" label="for keyboard shortcuts" />
          </footer>
        </Page.Body>
      </Page.Frame>
    </AppShell>
  );
}
