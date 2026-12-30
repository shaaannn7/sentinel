import React, { useState } from 'react';
import { Download, History, MessageSquarePlus, Printer, Sparkles } from 'lucide-react';
import { ApiError } from '../../../lib/api/client';
import type { FeedbackCreateRequest, InvestigationDetail } from '../../../lib/api/types';
import {
  useInvestigationAuditLogs,
  useInvestigationFeedback,
  useSubmitFeedback,
} from '../../../lib/hooks/useInvestigation';
import { Banner } from '../../ui/Banner';
import { Card } from '../../ui/Card';
import { Chip, type ChipTone } from '../../ui/Chip';
import { RelativeTime } from '../../ui/RelativeTime';
import { Skeleton } from '../../ui/Skeleton';
import { Tooltip } from '../../ui/Tooltip';
import { VerdictBadge } from '../../ui/VerdictBadge';

export interface ReportAndFeedbackPanelProps {
  investigation: InvestigationDetail;
  onDownloadReport: (format: 'json' | 'html') => Promise<void>;
  onDownloadExport: (format: 'stix' | 'cef' | 'jsonl') => Promise<void>;
  exportErr: string | null;
}

export function ReportAndFeedbackPanel({
  investigation,
  onDownloadReport,
  onDownloadExport,
  exportErr,
}: ReportAndFeedbackPanelProps) {
  const { data: feedbackData, isLoading: fbLoading } = useInvestigationFeedback(investigation.id);
  const submitFeedbackMutation = useSubmitFeedback(investigation.id);

  const [label, setLabel] = useState<FeedbackCreateRequest['label']>('correct');
  const [reason, setReason] = useState('');
  const [feedbackSuccess, setFeedbackSuccess] = useState<string | null>(null);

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
    <div className="space-y-6">
      <Card>
        <Card.Header className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-ink-primary">Investigation Report &amp; Exports</h2>
            <p className="text-xs text-ink-muted">
              Download sanitized dossiers or SIEM/SOAR bundles with defanged indicators.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 text-xs no-print">
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg font-semibold hover:bg-accent-fill-hover transition-colors"
            >
              <Printer className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Print / Save PDF</span>
            </button>
            <button
              type="button"
              onClick={() => void onDownloadReport('json')}
              className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>JSON Report</span>
            </button>
            <button
              type="button"
              onClick={() => void onDownloadReport('html')}
              className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>HTML Report</span>
            </button>
            <button
              type="button"
              onClick={() => void onDownloadExport('stix')}
              className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>STIX 2.1</span>
            </button>
            <button
              type="button"
              onClick={() => void onDownloadExport('cef')}
              className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>CEF</span>
            </button>
            <button
              type="button"
              onClick={() => void onDownloadExport('jsonl')}
              className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>JSONL</span>
            </button>
          </div>
        </Card.Header>
        <Card.Body className="space-y-3">
          {exportErr && <Banner tone="error">{exportErr}</Banner>}
          <div className="rounded-lg border border-line-subtle bg-surface-inset p-4 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5">
                <h3 className="text-sm font-semibold text-ink-primary">Case {investigation.externalId}</h3>
                <p className="text-xs font-mono text-ink-muted">
                  Rule Engine {investigation.scoreVersion || '2026.10'} ·{' '}
                  <RelativeTime iso={investigation.createdAt} />
                </p>
              </div>
              <VerdictBadge verdict={investigation.verdict} size="md" />
            </div>
            <p className="text-sm text-ink-secondary leading-relaxed">{investigation.summary}</p>
          </div>
        </Card.Body>
      </Card>

      {/* Analyst Verdict Feedback */}
      <Card className="no-print">
        <Card.Header>
          <div className="flex items-start gap-2.5">
            <MessageSquarePlus className="w-5 h-5 text-accent shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-ink-primary">Analyst Verdict Feedback</h2>
              <p className="text-xs text-ink-muted">
                Record whether this verdict was accurate, a false positive, or a missed false negative. Submitting again updates your assessment.
              </p>
            </div>
          </div>
        </Card.Header>
        <Card.Body className="space-y-6">
          <form onSubmit={handleFeedbackSubmit} className="space-y-4">
            <div className="text-xs">
              <label htmlFor="fb-label" className="block text-ink-secondary font-medium mb-1">
                Assessment
              </label>
              <select
                id="fb-label"
                value={label}
                onChange={(e) => setLabel(e.target.value as FeedbackCreateRequest['label'])}
                className="w-full min-h-[38px] rounded-md border border-line-control bg-surface-inset px-3 py-1.5 text-sm text-ink-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
              >
                <option value="correct">Correct Verdict</option>
                <option value="false_positive">False Positive</option>
                <option value="false_negative">False Negative</option>
              </select>
            </div>

            <div className="text-xs">
              <label htmlFor="fb-reason" className="block text-ink-secondary font-medium mb-1">
                Analyst Notes / Rationale
              </label>
              <textarea
                id="fb-reason"
                rows={2}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Explain why the rule or verdict should be confirmed or adjusted..."
                className="w-full rounded-md border border-line-control bg-surface-inset px-3 py-2 text-sm text-ink-primary placeholder:text-ink-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring"
              />
            </div>

            {submitFeedbackMutation.isError && fbErr && (
              <Banner tone="error">
                {fbErr.message} ({fbErr.code}
                {fbErr.requestId ? ` · req=${fbErr.requestId}` : ''})
              </Banner>
            )}

            {feedbackSuccess && <Banner tone="success">{feedbackSuccess}</Banner>}

            <button
              type="submit"
              disabled={submitFeedbackMutation.isPending}
              className="min-h-[38px] px-4 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg font-semibold text-xs hover:bg-accent-fill-hover disabled:opacity-50 transition-colors"
            >
              {submitFeedbackMutation.isPending
                ? 'Saving…'
                : (feedbackData?.items?.length || 0) > 0
                ? 'Submit Feedback (Update Assessment)'
                : 'Submit Feedback'}
            </button>
          </form>

          <div className="space-y-2.5 pt-4 border-t border-line-subtle">
            <h3 className="text-xs font-medium text-ink-secondary">Recorded Feedback History</h3>
            {fbLoading ? (
              <Skeleton className="h-12 w-full" />
            ) : !feedbackData || feedbackData.items.length === 0 ? (
              <p className="text-xs text-ink-muted">No analyst feedback recorded for this case yet.</p>
            ) : (
              <div className="space-y-2">
                {feedbackData.items.map((item) => {
                  const chipTone: ChipTone =
                    item.label === 'correct'
                      ? 'pass'
                      : item.label === 'false_positive'
                      ? 'warning'
                      : 'fail';
                  return (
                    <div
                      key={item.id}
                      className="p-3 rounded-lg border border-line-subtle bg-surface-inset text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Chip label={item.label.replace('_', ' ')} tone={chipTone} />
                          <span className="font-mono text-ink-secondary">by {item.actor_name}</span>
                        </div>
                        {item.reason && <p className="text-ink-primary text-sm">{item.reason}</p>}
                      </div>
                      <div className="font-mono text-xs text-ink-muted flex flex-wrap items-center gap-2">
                        <span>
                          At score {item.risk_score_at_feedback} ({item.verdict_at_feedback})
                        </span>
                        <RelativeTime iso={item.created_at} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Card.Body>
      </Card>
    </div>
  );
}

export function AiEnrichmentPanel({
  investigation,
  canRunAi,
  aiPending,
  onRunAi,
}: {
  investigation: InvestigationDetail;
  canRunAi: boolean;
  aiPending: boolean;
  onRunAi: () => void;
}) {
  const audits = investigation.aiAudits || [];

  const runBtn = (
    <button
      type="button"
      onClick={onRunAi}
      disabled={!canRunAi || aiPending}
      className="inline-flex items-center gap-1.5 min-h-[36px] px-3.5 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-xs font-semibold hover:bg-accent-fill-hover disabled:opacity-50"
    >
      <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
      <span>{aiPending ? 'Running enrichment…' : 'Run Opt-in AI Enrichment'}</span>
    </button>
  );

  return (
    <div className="space-y-4">
      <Banner tone="info" title="AI Enrichment — Advisory Context Only">
        Optional LLM summaries never alter the deterministic risk score or verdict. Any output produced by a mock provider is labeled below.
      </Banner>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-ink-primary">
            AI Enrichment Outputs ({audits.length})
          </h2>
          <p className="text-xs text-ink-muted">
            Evidence-only bounded agents (header, url, content, correlation, report).
          </p>
        </div>

        {canRunAi ? (
          runBtn
        ) : (
          <Tooltip content="Requires analyst or admin permission (ai:run)">
            <span className="inline-flex">{runBtn}</span>
          </Tooltip>
        )}
      </div>

      {audits.length === 0 ? (
        <Card>
          <Card.Body className="py-6 text-sm text-ink-secondary">
            Opt-in AI enrichment has not been executed for this investigation yet.
          </Card.Body>
        </Card>
      ) : (
        <div className="space-y-3">
          {audits.map((audit) => {
            const outputStr = JSON.stringify(audit.output || {}, null, 2);
            const isMock =
              audit.model.toLowerCase().includes('mock') ||
              outputStr.toLowerCase().includes('mock');
            const tone: ChipTone =
              audit.validation_status === 'validated'
                ? 'pass'
                : audit.validation_status === 'blocked_by_policy' || audit.validation_status === 'fallback'
                ? 'fail'
                : 'warning';

            return (
              <Card key={audit.id}>
                <Card.Header className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-ink-primary uppercase">
                      {audit.agent} agent
                    </span>
                    <Chip label="Advisory enrichment" tone="info" />
                    <Chip label={audit.validation_status} tone={tone} />
                    {isMock && <Chip label="Mock provider" tone="warning" />}
                  </div>
                  <div className="text-xs font-mono text-ink-muted flex flex-wrap items-center gap-3">
                    <span>Model: {audit.model}</span>
                    <span>Prompt: {audit.prompt_version}</span>
                    <span>Attempts: {audit.attempt_count}</span>
                    <RelativeTime iso={audit.created_at} />
                  </div>
                </Card.Header>
                <Card.Body className="space-y-2">
                  {audit.error && (
                    <Banner tone="warning">{audit.error}</Banner>
                  )}
                  {audit.output ? (
                    <pre className="whitespace-pre-wrap break-words font-mono text-xs text-ink-secondary bg-surface-inset p-3.5 rounded-lg border border-line-subtle overflow-x-auto">
                      {outputStr}
                    </pre>
                  ) : (
                    <p className="text-xs text-ink-muted">No structured output returned.</p>
                  )}
                </Card.Body>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function CaseAuditPanel({
  investigationId,
  externalId,
  canReadAudit,
}: {
  investigationId: string;
  externalId: string;
  canReadAudit: boolean;
}) {
  const { data, isLoading, error } = useInvestigationAuditLogs(investigationId, externalId, canReadAudit);

  if (!canReadAudit) {
    return (
      <Card>
        <Card.Body className="p-6 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-ink-primary">
            <History className="w-4 h-4 text-ink-muted" aria-hidden="true" />
            <span>Case Audit Trail</span>
          </div>
          <p className="text-sm text-ink-secondary">
            Viewing append-only security audit logs requires admin permission (<code className="font-mono">audit:read</code>).
          </p>
        </Card.Body>
      </Card>
    );
  }

  return (
    <Card>
      <Card.Header>
        <h2 className="text-base font-semibold text-ink-primary">Case Audit Log</h2>
        <p className="text-xs text-ink-muted">
          Filtered from the latest 100 tenant audit entries matching this investigation ({externalId}).
        </p>
      </Card.Header>
      <Card.Body>
        {isLoading ? (
          <Skeleton className="h-24 w-full" />
        ) : error ? (
          <Banner tone="error">
            {error instanceof Error ? error.message : 'Unable to fetch audit log'}
          </Banner>
        ) : !data || data.items.length === 0 ? (
          <p className="text-sm text-ink-secondary">No recent tenant audit events matched {externalId}.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                <tr>
                  <th scope="col" className="px-3 py-2.5">Action</th>
                  <th scope="col" className="px-3 py-2.5">Actor</th>
                  <th scope="col" className="px-3 py-2.5">Details</th>
                  <th scope="col" className="px-3 py-2.5 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {data.items.map((entry) => (
                  <tr key={entry.id}>
                    <td className="px-3 py-2.5 font-mono text-accent whitespace-nowrap">{entry.action}</td>
                    <td className="px-3 py-2.5 font-mono text-ink-secondary whitespace-nowrap">
                      {entry.actor_id} ({entry.actor_role})
                    </td>
                    <td className="px-3 py-2.5 font-mono text-ink-muted break-all">
                      {JSON.stringify(entry.details)}
                    </td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap">
                      <RelativeTime iso={entry.created_at} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card.Body>
    </Card>
  );
}
