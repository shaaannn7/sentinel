import React, { useMemo, useState } from 'react';
import Link from 'next/link';
import {
  AlertCircle,
  ArrowLeft,
  Clock,
  Download,
  FileText,
  Link2,
  Loader2,
  Paperclip,
  Printer,
  RefreshCw,
  Shield,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { InvestigationDetail } from '../../../lib/api/types';
import { Banner } from '../../ui/Banner';
import { Card } from '../../ui/Card';
import { Chip, type ChipTone } from '../../ui/Chip';
import { CopyButton } from '../../ui/CopyButton';
import { Dialog } from '../../ui/Dialog';
import { Menu } from '../../ui/Menu';
import { RelativeTime } from '../../ui/RelativeTime';
import { ScoreBar } from '../../ui/ScoreBar';
import { useToast } from '../../ui/Toast';
import { Tooltip } from '../../ui/Tooltip';
import { VerdictBadge } from '../../ui/VerdictBadge';

export interface CaseHeaderProps {
  investigation: InvestigationDetail;
  canAnalyze: boolean;
  canEnrich: boolean;
  canRunAi: boolean;
  canDelete: boolean;
  requeuePending: boolean;
  enrichPending: boolean;
  aiPending: boolean;
  deletePending: boolean;
  liveStage: string | null;
  streamConnected: boolean;
  onReanalyze: () => void;
  onEnrich: () => void;
  onRunAi: () => void;
  onDelete: () => Promise<void>;
  onExportReport: (fmt: 'json' | 'html') => void;
  onExportBundle: (fmt: 'stix' | 'cef' | 'jsonl') => void;
  onRefetch: () => void;
}

function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return 'Unknown';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const mins = Math.floor(ms / 60_000);
  const secs = Math.round((ms % 60_000) / 1000);
  return `${mins}m ${secs}s`;
}

function parseUtcDate(raw: string | null | undefined): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  const normalized = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(trimmed)
    ? `${trimmed.replace(' ', 'T')}Z`
    : trimmed;
  const ms = Date.parse(normalized);
  return Number.isNaN(ms) ? null : ms;
}

function summarizeAuth(investigation: InvestigationDetail): Array<{ proto: string; result: string; tone: ChipTone }> {
  const results = investigation.artifact?.authResults || [];
  const protocols = ['SPF', 'DKIM', 'DMARC'];
  return protocols.map((proto) => {
    const match = results.find((r) => (r.protocol || '').toUpperCase() === proto);
    const val = (match?.rawResult || match?.overall || 'none').toLowerCase();
    const tone: ChipTone =
      val === 'pass' ? 'pass' : val === 'fail' || val === 'permerror' ? 'fail' : val === 'none' ? 'neutral' : 'warning';
    return { proto, result: val, tone };
  });
}

function DisabledActionButton({
  icon,
  label,
  disabled,
  reason,
  onClick,
  tone = 'default',
}: {
  icon: React.ReactNode;
  label: string;
  disabled: boolean;
  reason?: string;
  onClick: () => void;
  tone?: 'default' | 'danger';
}) {
  const cls =
    tone === 'danger'
      ? 'inline-flex items-center gap-1.5 min-h-[32px] px-2.5 py-1 rounded-md border border-line-default bg-surface-raised text-xs font-medium text-verdict-malicious-fg hover:bg-verdict-malicious-bg hover:border-verdict-malicious-border disabled:opacity-50 transition-colors'
      : 'inline-flex items-center gap-1.5 min-h-[32px] px-2.5 py-1 rounded-md border border-line-default bg-surface-raised text-xs font-medium text-ink-primary hover:bg-surface-elevated disabled:opacity-50 transition-colors';

  const btn = (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      title={disabled ? reason : undefined}
      className={cls}
    >
      {icon}
      <span>{label}</span>
    </button>
  );

  if (disabled && reason) {
    return (
      <Tooltip content={reason}>
        <span className="inline-flex">{btn}</span>
      </Tooltip>
    );
  }
  return btn;
}

export function CaseHeader({
  investigation,
  canAnalyze,
  canEnrich,
  canRunAi,
  canDelete,
  requeuePending,
  enrichPending,
  aiPending,
  deletePending,
  liveStage,
  streamConnected,
  onReanalyze,
  onEnrich,
  onRunAi,
  onDelete,
  onExportReport,
  onExportBundle,
  onRefetch,
}: CaseHeaderProps) {
  const { pushToast } = useToast();
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);

  const isActiveJob =
    investigation.status === 'queued' ||
    investigation.status === 'pending' ||
    investigation.status === 'processing';

  const durationText = useMemo(() => {
    const startMs = parseUtcDate(investigation.startedAt);
    const endMs = parseUtcDate(investigation.completedAt);
    if (startMs !== null && endMs !== null) {
      return formatDurationMs(endMs - startMs);
    }
    if (investigation.analysisStages.length > 0) {
      const starts = investigation.analysisStages
        .map((s) => parseUtcDate(s.started_at))
        .filter((v): v is number => v !== null);
      const ends = investigation.analysisStages
        .map((s) => parseUtcDate(s.completed_at))
        .filter((v): v is number => v !== null);
      if (starts.length > 0 && ends.length > 0) {
        return formatDurationMs(Math.max(...ends) - Math.min(...starts));
      }
    }
    return isActiveJob ? 'In progress' : 'Completed';
  }, [investigation, isActiveJob]);

  const confidencePct =
    investigation.confidence <= 1
      ? Math.round(investigation.confidence * 100)
      : Math.round(investigation.confidence);

  const authSummary = summarizeAuth(investigation);
  const flaggedAttachments = investigation.artifact.attachments.filter((a) => a.isSuspicious).length;
  const totalAttachments = investigation.artifact.attachments.length;
  const hopsCount = investigation.artifact.receivedHops.length;
  const indicatorCount = investigation.artifact.indicators.length;

  const handleCopyCaseLink = async () => {
    try {
      const shareUrl =
        typeof window !== 'undefined'
          ? `${window.location.origin}/investigations/${encodeURIComponent(investigation.id)}/overview`
          : `/investigations/${encodeURIComponent(investigation.id)}/overview`;
      await navigator.clipboard.writeText(shareUrl);
      pushToast({ title: 'Investigation link copied', tone: 'success' });
    } catch {
      pushToast({ title: 'Unable to copy link', tone: 'error' });
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
        <Link
          href="/investigations"
          className="inline-flex items-center gap-1.5 text-ink-secondary hover:text-ink-primary transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Back to queue</span>
        </Link>

        <div className="flex flex-wrap items-center gap-2 font-mono">
          <span>{investigation.externalId}</span>
          <CopyButton value={investigation.externalId} label="Copy case ID" />
        </div>
      </div>

      {/* Header Title + Action Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
        <div className="space-y-1.5 min-w-0">
          <h1 className="text-xl sm:text-2xl font-semibold text-ink-primary break-words">
            {investigation.subject || investigation.artifactFilename || `Investigation ${investigation.externalId}`}
          </h1>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-secondary">
            {investigation.artifactFilename && (
              <span className="inline-flex items-center gap-1 font-mono">
                <FileText className="w-3.5 h-3.5 text-ink-muted" aria-hidden="true" />
                {investigation.artifactFilename}
                {typeof investigation.artifactFileSize === 'number' &&
                  ` (${(investigation.artifactFileSize / 1024).toFixed(1)} KB)`}
              </span>
            )}
            <span>Source: Uploaded / ingested artifact</span>
            <span className="inline-flex items-center gap-1">
              <span>Received:</span>
              <RelativeTime iso={investigation.createdAt} />
            </span>
            <span className="inline-flex items-center gap-1 font-mono">
              <Clock className="w-3.5 h-3.5 text-ink-muted" aria-hidden="true" />
              Analysis: {durationText}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 no-print shrink-0">
          <Tooltip content="Copy link" side="bottom">
            <button
              type="button"
              onClick={() => void handleCopyCaseLink()}
              aria-label="Copy link"
              className="inline-flex items-center justify-center min-w-[32px] min-h-[32px] rounded-md border border-line-default bg-surface-raised text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
            >
              <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </Tooltip>

          <Menu>
            <Menu.Trigger className="text-xs min-h-[32px] px-2.5 py-1 border-line-default bg-surface-raised">
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export</span>
            </Menu.Trigger>
            <Menu.Content align="right">
              <Menu.Item onSelect={() => onExportReport('json')}>
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export JSON Report</span>
              </Menu.Item>
              <Menu.Item onSelect={() => onExportReport('html')}>
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export HTML Report</span>
              </Menu.Item>
              <Menu.Separator />
              <Menu.Item onSelect={() => onExportBundle('stix')}>
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export STIX 2.1 Bundle</span>
              </Menu.Item>
              <Menu.Item onSelect={() => onExportBundle('cef')}>
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export CEF Events</span>
              </Menu.Item>
              <Menu.Item onSelect={() => onExportBundle('jsonl')}>
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export JSONL</span>
              </Menu.Item>
              <Menu.Separator />
              <Menu.Item onSelect={() => window.print()}>
                <Printer className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Print / Save PDF</span>
              </Menu.Item>
            </Menu.Content>
          </Menu>

          <DisabledActionButton
            icon={
              <RefreshCw
                className={`w-3.5 h-3.5 ${requeuePending ? 'motion-safe:animate-spin' : ''}`}
                aria-hidden="true"
              />
            }
            label="Re-analyze"
            disabled={!canAnalyze || requeuePending}
            reason={!canAnalyze ? 'Requires analyst or admin permission (investigations:analyze)' : undefined}
            onClick={onReanalyze}
          />

          <DisabledActionButton
            icon={<Shield className="w-3.5 h-3.5 text-accent" aria-hidden="true" />}
            label="Enrich IOCs"
            disabled={!canEnrich || enrichPending}
            reason={!canEnrich ? 'Requires analyst or admin permission (enrich:run)' : undefined}
            onClick={onEnrich}
          />

          <DisabledActionButton
            icon={<Sparkles className="w-3.5 h-3.5 text-status-info-fg" aria-hidden="true" />}
            label="Run Opt-in AI"
            disabled={!canRunAi || aiPending}
            reason={!canRunAi ? 'Requires analyst or admin permission (ai:run)' : undefined}
            onClick={onRunAi}
          />

          {canDelete && (
            <>
              <span aria-hidden="true" className="hidden sm:block h-5 w-px bg-line-subtle mx-1" />
              <DisabledActionButton
                icon={<Trash2 className="w-3.5 h-3.5" aria-hidden="true" />}
                label="Delete"
                disabled={deletePending}
                onClick={() => setDeleteDialogOpen(true)}
                tone="danger"
              />
            </>
          )}
        </div>
      </div>

      {/* Verdict-First Strip + Quick Facts */}
      <Card>
        <Card.Body className="p-4 sm:p-5 space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-3">
              <VerdictBadge verdict={investigation.verdict} size="lg" />
              <div className="min-w-[200px] sm:min-w-[260px]">
                <div className="text-xs text-ink-muted mb-1">Deterministic risk score (thresholds: 35 / 55 / 70)</div>
                <ScoreBar
                  score={investigation.riskScore}
                  verdict={investigation.verdict}
                  showThresholds
                  label="Investigation risk score"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs">
              <div className="flex items-center gap-1.5">
                <span className="text-ink-muted">Confidence:</span>
                <span className="font-semibold text-ink-primary tabular-nums">
                  {confidencePct}% ({investigation.confidenceLevel})
                </span>
              </div>
              <Chip
                label={`Status: ${investigation.status}`}
                tone={
                  investigation.status === 'completed'
                    ? 'pass'
                    : investigation.status === 'failed'
                    ? 'fail'
                    : 'info'
                }
                variant="dot"
              />
            </div>
          </div>

          <div className="pt-3 border-t border-line-subtle flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-3" aria-label="Authentication quick summary">
              <span className="text-ink-muted font-medium">Authentication:</span>
              {authSummary.map((item) => (
                <Chip key={item.proto} label={`${item.proto}: ${item.result}`} tone={item.tone} variant="dot" />
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-4 text-ink-secondary">
              <span className="inline-flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5 text-ink-muted" aria-hidden="true" />
                <span>{hopsCount} relay hop{hopsCount === 1 ? '' : 's'}</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Paperclip className="w-3.5 h-3.5 text-ink-muted" aria-hidden="true" />
                <span>
                  {totalAttachments} attachment{totalAttachments === 1 ? '' : 's'}
                  {flaggedAttachments > 0 && (
                    <span className="ml-1 text-verdict-malicious-fg font-medium">
                      ({flaggedAttachments} flagged)
                    </span>
                  )}
                </span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <AlertCircle className="w-3.5 h-3.5 text-ink-muted" aria-hidden="true" />
                <span>{indicatorCount} indicator{indicatorCount === 1 ? '' : 's'}</span>
              </span>
            </div>
          </div>
        </Card.Body>
      </Card>

      {isActiveJob && (
        <Banner tone="info" title="Analysis in progress">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-2 text-xs">
              <Loader2 className="w-3.5 h-3.5 motion-safe:animate-spin" aria-hidden="true" />
              Stage: {liveStage || investigation.status} · {streamConnected ? 'SSE live stream active' : 'Polling status'}
            </span>
            <button type="button" onClick={onRefetch} className="text-xs font-medium underline">
              Refresh now
            </button>
          </div>
        </Banner>
      )}

      <Dialog
        open={deleteDialogOpen}
        onOpenChange={(next) => {
          if (!deletePending) setDeleteDialogOpen(next);
        }}
      >
        <Dialog.Content>
          <Dialog.Header>
            <Dialog.Title>Delete investigation {investigation.externalId}?</Dialog.Title>
            <Dialog.Description>
              This permanently removes the case, findings, indicators, and stored email artifact from your tenant.
            </Dialog.Description>
          </Dialog.Header>
          <Dialog.Footer>
            <button
              type="button"
              onClick={() => setDeleteDialogOpen(false)}
              disabled={deletePending}
              className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void onDelete()}
              disabled={deletePending}
              className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-verdict-malicious-border bg-verdict-malicious-bg text-verdict-malicious-fg text-xs font-semibold hover:opacity-90 disabled:opacity-50"
            >
              {deletePending ? 'Deleting…' : 'Confirm Delete'}
            </button>
          </Dialog.Footer>
        </Dialog.Content>
      </Dialog>
    </div>
  );
}
