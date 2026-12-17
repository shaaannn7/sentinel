import React, { useRef, useState } from 'react';
import dynamic from 'next/dynamic';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { useQueryClient } from '@tanstack/react-query';
import {
  BarChart2,
  Clock,
  Code,
  FileText,
  History,
  MapPin,
  Shield,
  Sparkles,
  TrendingUp,
} from 'lucide-react';
import AppShell from '../../../src/components/AppShell';
import ErrorState from '../../../src/components/ErrorState';
import { CaseHeader } from '../../../src/components/investigations/detail/CaseHeader';
import {
  AuthenticationPanel,
  EmailPanel,
} from '../../../src/components/investigations/detail/EmailAndAuthPanels';
import { IndicatorsPanel } from '../../../src/components/investigations/detail/IndicatorsPanel';
import {
  AiEnrichmentPanel,
  CaseAuditPanel,
  ReportAndFeedbackPanel,
} from '../../../src/components/investigations/detail/ReportAiAuditPanels';
import { TimelinePanel } from '../../../src/components/investigations/detail/TimelinePanel';
import { WhyPanel } from '../../../src/components/investigations/detail/WhyPanel';
import { Banner } from '../../../src/components/ui/Banner';
import { Card } from '../../../src/components/ui/Card';
import { Page } from '../../../src/components/ui/Page';
import { Skeleton } from '../../../src/components/ui/Skeleton';
import { useToast } from '../../../src/components/ui/Toast';
import { cn } from '../../../src/components/ui/cn';
import { api, ApiError } from '../../../src/lib/api/client';
import type { EnrichedIndicatorResult } from '../../../src/lib/api/types';
import { useAuth } from '../../../src/lib/auth/AuthContext';
import {
  useAiAnalysis,
  useDeleteInvestigation,
  useEnrichInvestigation,
  useInvestigation,
  useInvestigationEvents,
  useRequeueInvestigation,
} from '../../../src/lib/hooks/useInvestigation';
import { downloadTextFile } from '../../../src/lib/utils/security';

const ThreatRelationshipGraph = dynamic(
  () =>
    import('../../../src/components/ThreatRelationshipGraph').then(
      (mod) => mod.ThreatRelationshipGraph,
    ),
  {
    ssr: false,
    loading: () => (
      <div className="space-y-3" role="status" aria-label="Loading relationship graph">
        <Skeleton className="h-6 w-56" />
        <Skeleton className="h-[460px] w-full rounded-lg" />
      </div>
    ),
  },
);

const TABS = [
  { id: 'overview', label: 'Overview', icon: FileText },
  { id: 'email', label: 'Email', icon: Code },
  { id: 'authentication', label: 'Authentication', icon: Shield },
  { id: 'indicators', label: 'Indicators', icon: TrendingUp },
  { id: 'timeline', label: 'Timeline', icon: Clock },
  { id: 'graph', label: 'Graph', icon: MapPin },
  { id: 'report', label: 'Report & Feedback', icon: BarChart2 },
  { id: 'ai', label: 'AI Enrichment', icon: Sparkles },
  { id: 'audit', label: 'Audit Log', icon: History },
] as const;

type TabId = (typeof TABS)[number]['id'];

export default function InvestigationDetailTabPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();
  const { pushToast } = useToast();

  const id = typeof router.query.id === 'string' ? router.query.id : undefined;
  const queryTab = typeof router.query.tab === 'string' ? router.query.tab.toLowerCase() : 'overview';
  const currentTab = TABS.find((t) => t.id === (queryTab as TabId)) || TABS[0];

  const { data: investigation, isLoading, error, refetch } = useInvestigation(id);
  const { liveStage, streamConnected } = useInvestigationEvents(id, investigation?.status);

  const requeueMutation = useRequeueInvestigation(id || '');
  const enrichMutation = useEnrichInvestigation(id || '');
  const aiMutation = useAiAnalysis(id || '');
  const deleteMutation = useDeleteInvestigation();

  const [actionError, setActionError] = useState<ApiError | null>(null);
  const [exportErr, setExportErr] = useState<string | null>(null);
  const tabRefs = useRef<Array<HTMLAnchorElement | null>>([]);

  const canAnalyze = hasPermission('investigations:analyze');
  const canEnrich = hasPermission('enrich:run');
  const canRunAi = hasPermission('ai:run');
  const canDelete = hasPermission('investigations:delete');
  const canReadAudit = hasPermission('audit:read');

  const cachedEnrich = id
    ? queryClient.getQueryData<EnrichedIndicatorResult[]>(['investigation', id, 'enrich'])
    : undefined;

  const runAction = async (successTitle: string, fn: () => Promise<unknown>) => {
    setActionError(null);
    try {
      await fn();
      pushToast({ title: successTitle, tone: 'success' });
    } catch (err) {
      const apiErr =
        err instanceof ApiError
          ? err
          : new ApiError(err instanceof Error ? err.message : 'Action failed', 500);
      setActionError(apiErr);
      pushToast({ title: 'Action failed', description: apiErr.message, tone: 'error' });
    }
  };

  const handleDownloadReport = async (format: 'json' | 'html') => {
    if (!investigation) return;
    setExportErr(null);
    try {
      const res = await api.investigations.report(investigation.id, format);
      const body = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
      downloadTextFile(
        `${investigation.externalId}_report.${format}`,
        body,
        format === 'json' ? 'application/json' : 'text/html',
      );
      pushToast({ title: `Exported ${format.toUpperCase()} report`, tone: 'success' });
    } catch (err) {
      setExportErr(err instanceof Error ? err.message : 'Report download failed');
    }
  };

  const handleDownloadExport = async (format: 'stix' | 'cef' | 'jsonl') => {
    if (!investigation) return;
    setExportErr(null);
    try {
      const res = await api.investigations.exportBundle(investigation.id, format);
      const body = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
      const ext = format === 'stix' ? 'stix.json' : format;
      downloadTextFile(
        `${investigation.externalId}_export.${ext}`,
        body,
        format === 'stix' ? 'application/json' : 'text/plain',
      );
      pushToast({ title: `Exported ${format.toUpperCase()} bundle`, tone: 'success' });
    } catch (err) {
      setExportErr(err instanceof Error ? err.message : 'SIEM export failed');
    }
  };

  const handleDelete = async () => {
    if (!investigation) return;
    await deleteMutation.mutateAsync(investigation.id);
    pushToast({ title: `Deleted ${investigation.externalId}`, tone: 'success' });
    await router.push('/investigations');
  };

  const handleTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = TABS.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      tabRefs.current[nextIdx]?.focus();
    }
  };

  if (isLoading || !router.isReady) {
    return (
      <AppShell routeLabel="Investigation">
        <Head>
          <title>Loading Investigation — SENTINEL</title>
        </Head>
        <Page.Frame>
          <div className="space-y-6" role="status" aria-label="Loading investigation detail">
            <div className="space-y-2">
              <Skeleton className="h-4 w-32" />
              <Skeleton className="h-8 w-3/4 max-w-lg" />
              <Skeleton className="h-4 w-2/3 max-w-md" />
            </div>
            <Skeleton className="h-32 w-full rounded-lg" />
            <Skeleton className="h-10 w-full rounded-md" />
            <Skeleton className="h-64 w-full rounded-lg" />
          </div>
        </Page.Frame>
      </AppShell>
    );
  }

  if (error) {
    const apiErr = error instanceof ApiError ? error : null;
    return (
      <AppShell routeLabel="Investigation Error">
        <Head>
          <title>Investigation Error — SENTINEL</title>
        </Head>
        <Page.Frame>
          <Card>
            <ErrorState
              title="Failed to load investigation"
              message={error.message}
              code={apiErr?.code}
              requestId={apiErr?.requestId}
              onRetry={() => void refetch()}
            />
          </Card>
        </Page.Frame>
      </AppShell>
    );
  }

  if (!investigation) {
    return (
      <AppShell routeLabel="Not Found">
        <Head>
          <title>Investigation Not Found — SENTINEL</title>
        </Head>
        <Page.Frame>
          <Card>
            <Card.Body className="p-8 text-center space-y-3">
              <h1 className="text-lg font-semibold text-ink-primary">Investigation not found</h1>
              <p className="text-sm text-ink-secondary">
                This investigation does not exist or belongs to another tenant.
              </p>
              <Link
                href="/investigations"
                className="inline-flex items-center justify-center min-h-[36px] px-4 py-1.5 rounded-md bg-accent text-accent-fg text-xs font-semibold"
              >
                Return to queue
              </Link>
            </Card.Body>
          </Card>
        </Page.Frame>
      </AppShell>
    );
  }

  return (
    <AppShell routeLabel={`${investigation.externalId} · ${currentTab.label}`}>
      <Head>
        <title>
          {investigation.externalId} · {currentTab.label} — SENTINEL
        </title>
      </Head>

      <Page.Frame>
        <CaseHeader
          investigation={investigation}
          canAnalyze={canAnalyze}
          canEnrich={canEnrich}
          canRunAi={canRunAi}
          canDelete={canDelete}
          requeuePending={requeueMutation.isPending}
          enrichPending={enrichMutation.isPending}
          aiPending={aiMutation.isPending}
          deletePending={deleteMutation.isPending}
          liveStage={liveStage}
          streamConnected={streamConnected}
          onReanalyze={() =>
            void runAction('Investigation queued for re-analysis.', () => requeueMutation.mutateAsync())
          }
          onEnrich={() =>
            void runAction('Indicator enrichment completed.', () => enrichMutation.mutateAsync())
          }
          onRunAi={() =>
            void runAction('Advisory AI enrichment completed.', () => aiMutation.mutateAsync())
          }
          onDelete={handleDelete}
          onExportReport={(fmt) => void handleDownloadReport(fmt)}
          onExportBundle={(fmt) => void handleDownloadExport(fmt)}
          onRefetch={() => void refetch()}
        />

        {actionError && (
          <Banner tone="error" title="Investigation action failed">
            {actionError.message}
            {actionError.code ? ` (${actionError.code})` : ''}
            {actionError.requestId ? ` · req=${actionError.requestId}` : ''}
          </Banner>
        )}

        {/* Accessible Deep-Linked Tab Strip */}
        <nav className="border-b border-line-subtle overflow-x-auto no-print" aria-label="Investigation sections">
          <ul className="flex items-center gap-0.5 min-w-max">
            {TABS.map((t, idx) => {
              const Icon = t.icon;
              const isSelected = t.id === currentTab.id;
              return (
                <li key={t.id}>
                  <Link
                    ref={(el) => {
                      tabRefs.current[idx] = el;
                    }}
                    href={`/investigations/${encodeURIComponent(investigation.id)}/${t.id}`}
                    aria-current={isSelected ? 'page' : undefined}
                    onKeyDown={(e) => handleTabKeyDown(e, idx)}
                    className={cn(
                      'inline-flex items-center gap-1.5 px-2.5 sm:px-3 min-h-[40px] text-xs font-medium border-b-2 whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring rounded-t-md',
                      isSelected
                        ? 'border-accent text-accent bg-surface-raised'
                        : 'border-transparent text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated/60',
                    )}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                    <span>{t.label}</span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>

        <div key={currentTab.id} className="sentinel-tab-panel">
          {currentTab.id === 'overview' && <WhyPanel investigation={investigation} />}
          {currentTab.id === 'email' && <EmailPanel artifact={investigation.artifact} />}
          {currentTab.id === 'authentication' && (
            <AuthenticationPanel authResults={investigation.artifact?.authResults || []} />
          )}
          {currentTab.id === 'indicators' && (
            <IndicatorsPanel
              indicators={investigation.artifact?.indicators || []}
              enrichedResults={cachedEnrich || enrichMutation.data?.results}
              createdAt={investigation.createdAt}
            />
          )}
          {currentTab.id === 'timeline' && (
            <TimelinePanel
              receivedHops={investigation.artifact?.receivedHops || []}
              timeline={investigation.timeline || []}
              stages={investigation.analysisStages || []}
            />
          )}
          {currentTab.id === 'graph' && (
            <Card>
              <Card.Body className="p-4 sm:p-6">
                <ThreatRelationshipGraph investigation={investigation} />
              </Card.Body>
            </Card>
          )}
          {currentTab.id === 'report' && (
            <ReportAndFeedbackPanel
              investigation={investigation}
              onDownloadReport={handleDownloadReport}
              onDownloadExport={handleDownloadExport}
              exportErr={exportErr}
            />
          )}
          {currentTab.id === 'ai' && (
            <AiEnrichmentPanel
              investigation={investigation}
              canRunAi={canRunAi}
              aiPending={aiMutation.isPending}
              onRunAi={() =>
                void runAction('Advisory AI enrichment completed.', () => aiMutation.mutateAsync())
              }
            />
          )}
          {currentTab.id === 'audit' && (
            <CaseAuditPanel
              investigationId={investigation.id}
              externalId={investigation.externalId}
              canReadAudit={canReadAudit}
            />
          )}
        </div>
      </Page.Frame>
    </AppShell>
  );
}
