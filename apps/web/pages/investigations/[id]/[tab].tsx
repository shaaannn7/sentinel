import React, { useState } from 'react';
import { useRouter } from 'next/router';
import Link from 'next/link';
import {
  AlertCircle,
  BarChart2,
  Check,
  Clock,
  Code,
  Copy,
  Download,
  FileText,
  Loader,
  MapPin,
  MessageSquarePlus,
  Printer,
  RefreshCw,
  Shield,
  Sparkles,
  TrendingUp,
} from 'lucide-react';
import { api, ApiError } from '../../../src/lib/api/client';
import type { FeedbackCreateRequest, InvestigationDetail, InvestigationStatus, Verdict } from '../../../src/lib/api/types';
import {
  useAiAnalysis,
  useEnrichInvestigation,
  useInvestigation,
  useInvestigationEvents,
  useInvestigationFeedback,
  useRequeueInvestigation,
  useSubmitFeedback,
} from '../../../src/lib/hooks/useInvestigation';
import { defangUrl, downloadTextFile } from '../../../src/lib/utils/security';
import AppShell from '../../../src/components/AppShell';
import PageHeader from '../../../src/components/PageHeader';
import StatCard from '../../../src/components/StatCard';
import StatusBadge from '../../../src/components/StatusBadge';
import SeverityBadge from '../../../src/components/SeverityBadge';
import ErrorState from '../../../src/components/ErrorState';
import { BrainForensicCard } from '../../../src/components/BrainForensicCard';
import { ThreatRelationshipGraph } from '../../../src/components/ThreatRelationshipGraph';
import SafeEmailBody from '../../../src/components/SafeEmailBody';

export default function TabPage() {
  const router = useRouter();
  const id = typeof router.query.id === 'string' ? router.query.id : undefined;
  const tab = typeof router.query.tab === 'string' ? router.query.tab : 'overview';

  const { data: investigation, isLoading, error, refetch } = useInvestigation(id);
  const { liveStage, streamConnected } = useInvestigationEvents(id, investigation?.status);

  const requeueMutation = useRequeueInvestigation(id || '');
  const enrichMutation = useEnrichInvestigation(id || '');
  const aiMutation = useAiAnalysis(id || '');
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<ApiError | null>(null);

  if (isLoading) {
    return (
      <AppShell>
        <div className="flex items-center justify-center min-h-[400px]" role="status">
          <Loader className="w-8 h-8 text-accent-cyan animate-spin" />
        </div>
      </AppShell>
    );
  }

  if (error) {
    const apiErr = error instanceof ApiError ? error : null;
    return (
      <AppShell>
        <div className="mx-auto max-w-3xl px-4 py-12">
          <ErrorState
            title="Failed to load investigation"
            message={error.message}
            code={apiErr?.code}
            requestId={apiErr?.requestId}
            onRetry={() => void refetch()}
          />
        </div>
      </AppShell>
    );
  }

  if (!investigation) {
    return (
      <AppShell>
        <div className="p-8 text-center text-text-muted">Investigation not found</div>
      </AppShell>
    );
  }

  const tabs = [
    { id: 'overview', label: 'Overview', icon: FileText },
    { id: 'email', label: 'Email', icon: Code },
    { id: 'authentication', label: 'Authentication', icon: Shield },
    { id: 'indicators', label: 'Indicators', icon: TrendingUp },
    { id: 'graph', label: 'Graph', icon: MapPin },
    { id: 'timeline', label: 'Timeline', icon: Clock },
    { id: 'report', label: 'Report & Feedback', icon: BarChart2 },
  ];

  const currentTab = tabs.find((t) => t.id === tab) || tabs[0];
  const isActiveJob =
    investigation.status === 'queued' ||
    investigation.status === 'pending' ||
    investigation.status === 'processing';

  const runAction = async (label: string, fn: () => Promise<unknown>) => {
    setActionNotice(null);
    setActionError(null);
    try {
      await fn();
      setActionNotice(label);
    } catch (err) {
      setActionError(err instanceof ApiError ? err : new ApiError(err instanceof Error ? err.message : 'Action failed', 500));
    }
  };

  return (
    <AppShell>
      <div className="container mx-auto px-4 py-8 space-y-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <PageHeader
            title={investigation.subject || `Investigation ${investigation.externalId}`}
            description={`${investigation.externalId} • Status: ${investigation.status} • Verdict: ${investigation.verdict}`}
          />
          <div className="flex flex-wrap items-center gap-2 no-print">
            <button
              type="button"
              onClick={() => void runAction('Investigation queued for re-analysis.', () => requeueMutation.mutateAsync())}
              disabled={requeueMutation.isPending}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border-default bg-bg-secondary hover:bg-bg-tertiary text-xs font-mono text-text-secondary disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${requeueMutation.isPending ? 'animate-spin' : ''}`} />
              <span>Re-analyze</span>
            </button>
            <button
              type="button"
              onClick={() => void runAction('IOC enrichment triggered.', () => enrichMutation.mutateAsync())}
              disabled={enrichMutation.isPending}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border-default bg-bg-secondary hover:bg-bg-tertiary text-xs font-mono text-text-secondary disabled:opacity-50"
            >
              <Shield className="w-3.5 h-3.5 text-accent-cyan" />
              <span>Enrich IOCs</span>
            </button>
            <button
              type="button"
              onClick={() => void runAction('AI advisory analysis completed.', () => aiMutation.mutateAsync())}
              disabled={aiMutation.isPending}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-accent-purple/30 bg-accent-purple/10 hover:bg-accent-purple/20 text-xs font-mono text-accent-purple disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>Run Opt-in AI</span>
            </button>
          </div>
        </div>

        {isActiveJob && (
          <div
            role="status"
            className="flex items-center justify-between gap-3 rounded-lg border border-accent-cyan/30 bg-accent-cyan/10 px-4 py-3 text-xs font-mono text-accent-cyan"
          >
            <div className="flex items-center gap-2">
              <Loader className="w-4 h-4 animate-spin" />
              <span>
                Background analysis active ({liveStage || investigation.status})
                {streamConnected ? ' · SSE live stream connected' : ' · Polling updates'}
              </span>
            </div>
            <button type="button" onClick={() => void refetch()} className="underline">
              Refresh now
            </button>
          </div>
        )}

        {actionNotice && (
          <div role="status" className="rounded-lg border border-accent-green/30 bg-accent-green/10 px-4 py-2.5 text-xs font-mono text-accent-green">
            {actionNotice}
          </div>
        )}

        {actionError && (
          <div role="alert" className="rounded-lg border border-accent-red/30 bg-accent-red/10 px-4 py-2.5 text-xs text-accent-red">
            <span className="font-semibold">{actionError.message}</span>
            <span className="ml-2 font-mono text-text-muted">
              ({actionError.code}{actionError.requestId ? ` · req=${actionError.requestId}` : ''})
            </span>
          </div>
        )}

        <nav className="border-b border-border-default overflow-x-auto no-print" aria-label="Investigation tabs">
          <ul className="flex gap-2">
            {tabs.map((t) => {
              const Icon = t.icon;
              const isSelected = t.id === currentTab.id;
              return (
                <li key={t.id}>
                  <Link
                    href={`/investigations/${encodeURIComponent(investigation.id)}/${t.id}`}
                    aria-current={isSelected ? 'page' : undefined}
                    className={`flex items-center gap-2 px-3 py-2.5 text-xs md:text-sm font-medium border-b-2 whitespace-nowrap transition-colors ${
                      isSelected
                        ? 'border-accent-cyan text-accent-cyan bg-bg-tertiary/50'
                        : 'border-transparent text-text-secondary hover:bg-bg-tertiary hover:text-text-primary'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    <span>{t.label}</span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="rounded-lg border border-border-default bg-bg-secondary p-6">
          {currentTab.id === 'overview' && <OverviewTab investigation={investigation} />}
          {currentTab.id === 'email' && <EmailTab artifact={investigation.artifact} />}
          {currentTab.id === 'authentication' && (
            <AuthenticationTab authResults={investigation.artifact?.authResults || []} />
          )}
          {currentTab.id === 'indicators' && (
            <IndicatorsTab indicators={investigation.artifact?.indicators || []} />
          )}
          {currentTab.id === 'graph' && <ThreatRelationshipGraph investigation={investigation} />}
          {currentTab.id === 'timeline' && (
            <TimelineTab
              receivedHops={investigation.artifact?.receivedHops || []}
              timeline={investigation.timeline || []}
              stages={investigation.analysisStages || []}
            />
          )}
          {currentTab.id === 'report' && <ReportTab investigation={investigation} />}
        </div>
      </div>
    </AppShell>
  );
}

function OverviewTab({ investigation }: { investigation: InvestigationDetail }) {
  const confidencePct = investigation.confidence <= 1 ? Math.round(investigation.confidence * 100) : Math.round(investigation.confidence);
  const needsReview =
    investigation.confidenceLevel === 'MEDIUM' ||
    (investigation.confidence >= 0.35 && investigation.confidence <= 0.65);

  return (
    <div className="space-y-6">
      <div className="grid gap-4 md:grid-cols-4">
        <StatCard label="Threat Score" value={Math.round(investigation.riskScore)} change="/100" changeType="neutral">
          <SeverityBadge
            label={
              investigation.riskScore >= 80
                ? 'Critical'
                : investigation.riskScore >= 60
                ? 'High'
                : investigation.riskScore >= 30
                ? 'Medium'
                : 'Low'
            }
            severity={
              investigation.riskScore >= 80
                ? 'critical'
                : investigation.riskScore >= 60
                ? 'high'
                : investigation.riskScore >= 30
                ? 'medium'
                : 'low'
            }
          />
        </StatCard>

        <StatCard label="Verdict" value={investigation.verdict.toUpperCase()} changeType="neutral">
          <StatusBadge label={investigation.verdict} type={investigation.verdict as Verdict} />
        </StatCard>

        <StatCard label="Confidence" value={`${confidencePct}%`} changeType="neutral">
          <StatusBadge
            label={needsReview ? 'NEEDS REVIEW' : investigation.confidenceLevel}
            type={(needsReview ? 'suspicious' : 'completed') as InvestigationStatus}
          />
        </StatCard>

        <StatCard
          label="Evidence Count"
          value={(investigation.artifact?.indicators?.length || 0) + (investigation.artifact?.attachments?.length || 0)}
          changeType="neutral"
        >
          <StatusBadge label={investigation.status} type={investigation.status} />
        </StatCard>
      </div>

      {investigation.analysisWarnings.length > 0 && (
        <div className="rounded-lg border border-accent-amber/30 bg-accent-amber/10 p-4 space-y-1 text-xs font-mono text-accent-amber">
          <div className="font-bold uppercase">Analysis Warnings</div>
          {investigation.analysisWarnings.map((w, i) => (
            <div key={i}>• {w}</div>
          ))}
        </div>
      )}

      {/* Score Breakdown */}
      {Object.keys(investigation.scoreBreakdown || {}).length > 0 && (
        <div className="rounded-lg border border-border-default bg-bg-primary/60 p-4 space-y-3">
          <h2 className="text-sm font-mono uppercase tracking-wider text-text-muted">
            Deterministic Score Breakdown ({investigation.scoreVersion || 'current'})
          </h2>
          <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
            {Object.entries(investigation.scoreBreakdown).map(([category, pts]) => (
              <div key={category} className="p-3 rounded border border-border-default bg-bg-secondary flex items-center justify-between">
                <span className="text-text-secondary uppercase">{category}</span>
                <span className="text-accent-cyan font-bold">+{pts} pts</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Rule Breakdown Table */}
      <div className="space-y-3">
        <h2 className="text-lg font-medium text-text-primary">Triggered Security Rules ({investigation.findings.length})</h2>
        {investigation.findings.length === 0 ? (
          <p className="text-sm text-text-secondary">No heuristic or structural threat rules triggered.</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-border-default bg-bg-primary/50">
            <table className="w-full text-left text-xs">
              <thead className="bg-bg-tertiary/60 font-mono uppercase text-text-muted">
                <tr>
                  <th className="p-3">Rule ID</th>
                  <th className="p-3">Title &amp; Description</th>
                  <th className="p-3">Category</th>
                  <th className="p-3">Severity</th>
                  <th className="p-3 text-right">Points</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-default">
                {investigation.findings.map((f) => (
                  <tr key={f.id}>
                    <td className="p-3 font-mono text-accent-cyan whitespace-nowrap">{f.rule_id || 'RULE'}</td>
                    <td className="p-3 space-y-0.5">
                      <div className="font-semibold text-text-primary">{f.title}</div>
                      <div className="text-text-secondary">{f.description}</div>
                    </td>
                    <td className="p-3 font-mono text-text-muted uppercase">{f.category}</td>
                    <td className="p-3 font-mono uppercase">{f.severity}</td>
                    <td className="p-3 font-mono text-right text-text-primary">+{f.points}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <BrainForensicCard investigationId={investigation.id} />

      <div className="space-y-2">
        <h2 className="text-lg font-medium text-text-primary">Executive Summary</h2>
        <p className="text-text-secondary text-sm leading-relaxed">{investigation.summary || 'No summary generated.'}</p>
      </div>

      <div>
        <h2 className="text-lg font-medium text-text-primary mb-2">Attachments (Hashes &amp; Static Metadata)</h2>
        {investigation.artifact.attachments.length === 0 ? (
          <p className="text-text-secondary text-sm">No attachments present</p>
        ) : (
          <div className="space-y-2">
            {investigation.artifact.attachments.map((att) => (
              <div key={att.id} className="flex items-center justify-between gap-3 p-3 bg-bg-tertiary rounded border border-border-default">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="flex-shrink-0 w-9 h-9 rounded bg-accent-cyan/10 flex items-center justify-center text-accent-cyan">
                    {att.isSuspicious ? <AlertCircle className="w-4 h-4 text-accent-red" /> : <FileText className="w-4 h-4" />}
                  </div>
                  <div className="min-w-0">
                    <p className="font-mono text-sm text-text-primary truncate">{att.filename}</p>
                    <p className="text-text-tertiary text-xs font-mono truncate">
                      {(att.size / 1024).toFixed(1)} KB • SHA-256: {att.sha256}
                    </p>
                  </div>
                </div>
                <span className={`text-xs font-mono px-2 py-0.5 rounded ${att.isSuspicious ? 'bg-accent-red/15 text-accent-red' : 'bg-bg-primary text-text-muted'}`}>
                  {att.isSuspicious ? 'Suspicious' : 'Not Executed'}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function EmailTab({ artifact }: { artifact: InvestigationDetail['artifact'] }) {
  return (
    <div className="space-y-6">
      <div className="space-y-3">
        <h2 className="text-lg font-medium text-text-primary">Envelope &amp; Message Headers</h2>
        <div className="grid gap-3 md:grid-cols-2 text-xs font-mono p-4 rounded-lg border border-border-default bg-bg-primary/60">
          <div>
            <span className="text-text-muted block">From</span>
            <span className="text-text-primary break-all">{artifact.from}</span>
          </div>
          <div>
            <span className="text-text-muted block">To</span>
            <span className="text-text-primary break-all">{artifact.to.join(', ') || '(none)'}</span>
          </div>
          <div>
            <span className="text-text-muted block">Reply-To</span>
            <span className="text-text-primary break-all">{artifact.replyTo.join(', ') || '(none)'}</span>
          </div>
          <div>
            <span className="text-text-muted block">Message-ID</span>
            <span className="text-text-secondary break-all">{artifact.messageId || '(none)'}</span>
          </div>
        </div>
      </div>

      <div className="space-y-2">
        <h2 className="text-lg font-medium text-text-primary">Sandboxed Message Preview</h2>
        <SafeEmailBody htmlBody={artifact.htmlBody} textBody={artifact.textBody} />
      </div>

      <div className="space-y-2">
        <h2 className="text-lg font-medium text-text-primary">All RFC 822 Headers ({artifact.headers.length})</h2>
        <div className="overflow-x-auto rounded border border-border-default bg-bg-primary/40">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="text-text-muted uppercase bg-bg-tertiary/50">
                <th className="p-2.5">Header</th>
                <th className="p-2.5">Value</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-default">
              {artifact.headers.map((header, idx) => (
                <tr key={`${header.name}-${idx}`}>
                  <td className="p-2.5 text-accent-cyan whitespace-nowrap align-top">{header.name}</td>
                  <td className="p-2.5 break-all text-text-primary">{header.value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function AuthenticationTab({ authResults }: { authResults: InvestigationDetail['artifact']['authResults'] }) {
  return (
    <div className="space-y-4">
      <h2 className="text-lg font-medium text-text-primary">Authentication Verification</h2>
      {authResults.length === 0 ? (
        <p className="text-text-secondary text-sm">No SPF/DKIM/DMARC records persisted.</p>
      ) : (
        <div className="space-y-3">
          {authResults.map((result, idx) => (
            <div key={`${result.domain}-${idx}`} className="border border-border-default rounded-lg p-4 bg-bg-primary/40 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="font-mono text-sm text-text-primary">
                  {result.protocol || 'AUTH'} • {result.domain}
                </h3>
                <StatusBadge
                  label={(result.rawResult || result.overall).toUpperCase()}
                  type={result.overall === 'pass' ? 'completed' : result.overall === 'fail' ? 'failed' : 'pending'}
                />
              </div>
              <pre className="text-xs font-mono text-text-secondary overflow-x-auto whitespace-pre-wrap">
                {result.spf.details}
              </pre>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function IndicatorsTab({ indicators }: { indicators: InvestigationDetail['artifact']['indicators'] }) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (id: string, val: string) => {
    void navigator.clipboard.writeText(val);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-medium text-text-primary">Extracted Indicators ({indicators.length})</h2>
      {indicators.length === 0 ? (
        <p className="text-text-secondary text-sm">No indicators extracted.</p>
      ) : (
        <div className="overflow-x-auto rounded border border-border-default bg-bg-primary/40">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="text-text-muted uppercase bg-bg-tertiary/50">
                <th className="p-2.5">Type</th>
                <th className="p-2.5">Defanged Observable</th>
                <th className="p-2.5">Verdict</th>
                <th className="p-2.5">Confidence</th>
                <th className="p-2.5 text-right">Copy</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-default">
              {indicators.map((ind) => {
                const safeVal = ind.type === 'URL' ? defangUrl(ind.value) : ind.value;
                return (
                  <tr key={ind.id}>
                    <td className="p-2.5 text-accent-cyan">{ind.type}</td>
                    <td className="p-2.5 break-all text-text-primary">{safeVal}</td>
                    <td className="p-2.5 uppercase text-text-secondary">{ind.threatVerdict || 'unknown'}</td>
                    <td className="p-2.5">{Math.round(ind.confidence * 100)}%</td>
                    <td className="p-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => handleCopy(ind.id, safeVal)}
                        aria-label={`Copy ${ind.type} indicator`}
                        className="p-1 rounded hover:bg-bg-tertiary text-text-muted hover:text-text-primary"
                      >
                        {copiedId === ind.id ? <Check className="w-3.5 h-3.5 text-accent-green" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function TimelineTab({
  receivedHops,
  timeline,
  stages,
}: {
  receivedHops: InvestigationDetail['artifact']['receivedHops'];
  timeline: InvestigationDetail['timeline'];
  stages: InvestigationDetail['analysisStages'];
}) {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-medium text-text-primary mb-3">Pipeline Stages ({stages.length})</h2>
        {stages.length === 0 ? (
          <p className="text-xs text-text-muted">No recorded stage telemetry.</p>
        ) : (
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs font-mono">
            {stages.map((st, idx) => (
              <div key={`${st.stage}-${idx}`} className="p-3 rounded border border-border-default bg-bg-primary/50 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-bold text-text-primary uppercase">{st.stage}</span>
                  <span className="text-accent-cyan uppercase">{st.status}</span>
                </div>
                <div className="text-text-muted">{new Date(st.started_at).toLocaleString()}</div>
                {st.error && <div className="text-accent-red">{st.error}</div>}
              </div>
            ))}
          </div>
        )}
      </div>

      <div>
        <h2 className="text-lg font-medium text-text-primary mb-3">Forensic Timeline ({timeline.length})</h2>
        {timeline.length === 0 ? (
          <p className="text-xs text-text-muted">No timeline events recorded.</p>
        ) : (
          <div className="space-y-2 text-xs">
            {timeline.map((ev) => (
              <div key={ev.id} className="border-l-2 border-accent-cyan pl-3 py-1">
                <div className="font-mono text-text-muted">
                  {ev.timestamp ? new Date(ev.timestamp).toLocaleString() : 'Unknown time'} • {ev.event_type} ({ev.source})
                </div>
                <div className="font-semibold text-text-primary">{ev.title}</div>
                <div className="text-text-secondary">{ev.description}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div>
        <h2 className="text-lg font-medium text-text-primary mb-3">SMTP Relay Hops ({receivedHops.length})</h2>
        {receivedHops.length === 0 ? (
          <p className="text-text-secondary text-sm">No Received relay headers parsed.</p>
        ) : (
          <div className="space-y-3 font-mono text-xs">
            {receivedHops.map((hop) => (
              <div key={hop.id} className="p-3 rounded border border-border-default bg-bg-primary/50">
                <div className="font-semibold text-text-primary">
                  Hop #{hop.index}: {hop.from} → {hop.by}
                </div>
                <div className="text-text-muted mt-1">
                  IP: {hop.ipAddress || 'unknown'} • {hop.timestamp || 'no timestamp'}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function ReportTab({ investigation }: { investigation: InvestigationDetail }) {
  const { data: feedbackData, isLoading: fbLoading } = useInvestigationFeedback(investigation.id);
  const submitFeedbackMutation = useSubmitFeedback(investigation.id);

  const [label, setLabel] = useState<FeedbackCreateRequest['label']>('correct');
  const [reason, setReason] = useState('');
  const [exportErr, setExportErr] = useState<string | null>(null);
  const [feedbackSuccess, setFeedbackSuccess] = useState<string | null>(null);

  const handleDownloadReport = async (format: 'json' | 'html') => {
    setExportErr(null);
    try {
      const res = await api.investigations.report(investigation.id, format);
      const body = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
      downloadTextFile(
        `${investigation.externalId}_report.${format}`,
        body,
        format === 'json' ? 'application/json' : 'text/html',
      );
    } catch (err) {
      setExportErr(err instanceof Error ? err.message : 'Report download failed');
    }
  };

  const handleDownloadExport = async (format: 'stix' | 'cef' | 'jsonl') => {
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
    } catch (err) {
      setExportErr(err instanceof Error ? err.message : 'SIEM export failed');
    }
  };

  const handleFeedbackSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedbackSuccess(null);
    await submitFeedbackMutation.mutateAsync({
      label,
      reason: reason.trim() || null,
    });
    setReason('');
    setFeedbackSuccess('Analyst feedback recorded.');
  };

  const fbErr = submitFeedbackMutation.error instanceof ApiError ? submitFeedbackMutation.error : null;

  return (
    <div className="space-y-8">
      <section className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-border-default pb-4">
          <div>
            <h2 className="text-lg font-semibold text-text-primary">Investigation Report &amp; Exports</h2>
            <p className="text-xs text-text-secondary">
              Download structured evidence dossiers, print PDF report, or export SIEM/SOAR bundles with defanged IOCs.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 text-xs font-mono no-print">
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-accent-cyan text-bg-primary font-semibold"
            >
              <Printer className="w-3.5 h-3.5" /> Print / Save PDF
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadReport('json')}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-primary"
            >
              <Download className="w-3.5 h-3.5" /> JSON Report
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadReport('html')}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-primary"
            >
              <Download className="w-3.5 h-3.5" /> HTML Report
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadExport('stix')}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-primary"
            >
              <Download className="w-3.5 h-3.5" /> STIX 2.1
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadExport('cef')}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-primary"
            >
              <Download className="w-3.5 h-3.5" /> CEF
            </button>
            <button
              type="button"
              onClick={() => void handleDownloadExport('jsonl')}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-primary"
            >
              <Download className="w-3.5 h-3.5" /> JSONL
            </button>
          </div>
        </div>

        {exportErr && (
          <div role="alert" className="rounded-lg border border-accent-red/30 bg-accent-red/10 p-3 text-xs text-accent-red">
            {exportErr}
          </div>
        )}

        <div className="border border-border-default rounded-lg p-5 bg-bg-tertiary/60 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="font-semibold text-text-primary">Case {investigation.externalId}</h3>
              <p className="text-xs text-text-muted font-mono">
                Generated {new Date(investigation.createdAt).toLocaleString()} • Rule Engine {investigation.scoreVersion || '2026.10'}
              </p>
            </div>
            <StatusBadge label={investigation.verdict.toUpperCase()} type={investigation.verdict} />
          </div>
          <p className="text-sm text-text-secondary">{investigation.summary}</p>
        </div>
      </section>

      {/* Analyst Feedback Loop */}
      <section className="space-y-4 border-t border-border-default pt-6 no-print">
        <div className="flex items-center gap-2">
          <MessageSquarePlus className="w-5 h-5 text-accent-cyan" />
          <div>
            <h2 className="text-lg font-semibold text-text-primary">Analyst Verdict Feedback</h2>
            <p className="text-xs text-text-secondary">
              Record whether the verdict was accurate, a false positive, or a missed false negative. Tracks drift and future evaluation labels.
            </p>
          </div>
        </div>

        <form onSubmit={handleFeedbackSubmit} className="rounded-lg border border-border-default bg-bg-primary/60 p-4 space-y-4">
          <div className="text-xs">
            <label htmlFor="fb-label" className="block text-text-secondary font-medium mb-1">
              Assessment
            </label>
            <select
              id="fb-label"
              value={label}
              onChange={(e) => setLabel(e.target.value as FeedbackCreateRequest['label'])}
              className="w-full rounded border border-border-default bg-bg-secondary px-3 py-2 text-text-primary"
            >
              <option value="correct">Correct Verdict</option>
              <option value="false_positive">False Positive</option>
              <option value="false_negative">False Negative</option>
            </select>
          </div>

          <div className="text-xs">
            <label htmlFor="fb-reason" className="block text-text-secondary font-medium mb-1">
              Analyst Notes / Rationale
            </label>
            <textarea
              id="fb-reason"
              rows={2}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Explain why the rule or verdict should be confirmed or adjusted..."
              className="w-full rounded border border-border-default bg-bg-secondary px-3 py-2 text-text-primary"
            />
          </div>

          {submitFeedbackMutation.isError && fbErr && (
            <div role="alert" className="text-xs text-accent-red font-mono">
              {fbErr.message} ({fbErr.code}{fbErr.requestId ? ` · req=${fbErr.requestId}` : ''})
            </div>
          )}

          {feedbackSuccess && (
            <div role="status" className="text-xs text-accent-green font-mono">
              {feedbackSuccess}
            </div>
          )}

          <button
            type="submit"
            disabled={submitFeedbackMutation.isPending}
            className="px-4 py-2 rounded-lg bg-accent-cyan text-bg-primary font-semibold text-xs hover:bg-accent-cyan/90 disabled:opacity-50"
          >
            {submitFeedbackMutation.isPending ? 'Saving...' : 'Submit Feedback'}
          </button>
        </form>

        <div className="space-y-2">
          <h3 className="text-xs font-mono uppercase text-text-muted">Recorded Feedback History</h3>
          {fbLoading ? (
            <p className="text-xs text-text-muted">Loading feedback...</p>
          ) : !feedbackData || feedbackData.items.length === 0 ? (
            <p className="text-xs text-text-muted">No analyst feedback recorded for this case yet.</p>
          ) : (
            <div className="space-y-2">
              {feedbackData.items.map((item) => (
                <div key={item.id} className="p-3 rounded border border-border-default bg-bg-primary/40 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <span className="font-mono font-bold text-accent-cyan uppercase">{item.label}</span>
                    <span className="ml-2 text-text-muted font-mono">by {item.actor_name}</span>
                    {item.reason && <p className="text-text-secondary mt-1">{item.reason}</p>}
                  </div>
                  <div className="font-mono text-[11px] text-text-muted">
                    At score {item.risk_score_at_feedback} ({item.verdict_at_feedback}) • {new Date(item.created_at).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
