import React, { useMemo, useState } from 'react';
import { AlertCircle, ChevronDown, ChevronUp, FileText, ShieldCheck } from 'lucide-react';
import type { InvestigationDetail } from '../../../lib/api/types';
import { BrainForensicCard } from '../../BrainForensicCard';
import { Banner } from '../../ui/Banner';
import { Card } from '../../ui/Card';
import { Chip, type ChipTone } from '../../ui/Chip';
import { CopyButton } from '../../ui/CopyButton';
import { ScoreBar } from '../../ui/ScoreBar';

export interface WhyPanelProps {
  investigation: InvestigationDetail;
}

function severityTone(sev: string): ChipTone {
  const s = sev.toLowerCase();
  if (s === 'critical' || s === 'high') return 'fail';
  if (s === 'medium') return 'warning';
  return 'neutral';
}

export function WhyPanel({ investigation }: WhyPanelProps) {
  const [expandedAll, setExpandedAll] = useState(false);

  const sortedFindings = useMemo(
    () =>
      [...(investigation.findings || [])].sort(
        (a, b) => (b.points || 0) - (a.points || 0) || a.id.localeCompare(b.id),
      ),
    [investigation.findings],
  );

  const topThree = sortedFindings.slice(0, 3);
  const displayedFindings = expandedAll ? sortedFindings : topThree;
  const maxPoints = Math.max(10, ...sortedFindings.map((f) => Math.max(0, f.points || 0)));

  const findingsSum = sortedFindings.reduce((acc, f) => acc + (f.points || 0), 0);
  const finalScore = Math.round(investigation.riskScore || 0);
  const sumMatches = findingsSum === finalScore;

  const breakdownEntries = Object.entries(investigation.scoreBreakdown || {}).sort(
    ([, a], [, b]) => Number(b) - Number(a),
  );
  const breakdownSum = breakdownEntries.reduce((acc, [, v]) => acc + Number(v || 0), 0);

  return (
    <div className="space-y-6">
      {investigation.analysisWarnings.length > 0 && (
        <Banner tone="warning" title="Analysis warnings">
          <ul className="list-disc pl-4 space-y-1 text-xs">
            {investigation.analysisWarnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </Banner>
      )}

      {/* Primary "Why" Findings Panel */}
      <Card>
        <Card.Header className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-ink-primary">
              Triggered Security Rules ({sortedFindings.length})
            </h2>
            <p className="text-xs text-ink-muted">
              {sortedFindings.length > 0
                ? sumMatches
                  ? `Top contributing rules ordered by point weight. Contributions sum cleanly to ${finalScore}/100.`
                  : `Partial rule breakdown: listed rules sum to +${findingsSum} pts vs capped/weighted final score ${finalScore}/100.`
                : 'No heuristic or structural threat rules triggered for this message.'}
            </p>
          </div>

          {sortedFindings.length > 3 && (
            <button
              type="button"
              onClick={() => setExpandedAll((prev) => !prev)}
              aria-expanded={expandedAll}
              className="inline-flex items-center gap-1.5 min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary hover:bg-surface-raised transition-colors"
            >
              {expandedAll ? (
                <>
                  <ChevronUp className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Show top 3 only</span>
                </>
              ) : (
                <>
                  <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Show all {sortedFindings.length}</span>
                </>
              )}
            </button>
          )}
        </Card.Header>

        <Card.Body className="space-y-3">
          {sortedFindings.length === 0 ? (
            <div className="flex items-center gap-2 text-sm text-ink-secondary py-2">
              <ShieldCheck className="w-4 h-4 text-verdict-benign-fg" aria-hidden="true" />
              <span>No deterministic risk findings were recorded.</span>
            </div>
          ) : (
            <div className="space-y-3">
              {displayedFindings.map((finding, idx) => {
                const pts = Math.max(0, finding.points || 0);
                const pct = Math.min(100, Math.round((pts / maxPoints) * 100));
                return (
                  <div
                    key={finding.id}
                    className="rounded-lg border border-line-subtle bg-surface-inset p-3.5 space-y-2"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-mono text-ink-muted tabular-nums">#{idx + 1}</span>
                          <span className="text-xs font-mono font-semibold text-accent">
                            {finding.rule_id || 'RULE'}
                          </span>
                          <Chip label={finding.severity} tone={severityTone(finding.severity)} />
                          <Chip label={finding.category} tone="neutral" />
                        </div>
                        <div className="text-sm font-medium text-ink-primary">{finding.title}</div>
                        <p className="text-xs text-ink-secondary leading-relaxed">{finding.description}</p>
                      </div>

                      <div className="text-right shrink-0">
                        <span className="text-sm font-mono font-semibold text-verdict-malicious-fg tabular-nums">
                          +{pts} pts
                        </span>
                      </div>
                    </div>

                    <div className="h-1.5 w-full rounded-full bg-surface-elevated overflow-hidden">
                      <div
                        className="h-full rounded-full bg-verdict-malicious-accent"
                        style={{ width: `${pct}%` }}
                        aria-hidden="true"
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {breakdownEntries.length > 0 && (
            <div className="pt-4 border-t border-line-subtle space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-medium text-ink-secondary">
                  Category score breakdown (rule engine {investigation.scoreVersion || 'current'})
                </span>
                <span className="font-mono text-ink-muted tabular-nums">
                  {Math.round(breakdownSum) === finalScore
                    ? `Category sum: ${Math.round(breakdownSum)}/${finalScore}`
                    : `Partial categories: ${Math.round(breakdownSum)} / total ${finalScore}`}
                </span>
              </div>
              <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
                {breakdownEntries.map(([category, pts]) => (
                  <div
                    key={category}
                    className="p-3 rounded-lg border border-line-subtle bg-surface-raised space-y-1.5"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-ink-secondary capitalize">{category}</span>
                      <span className="font-mono font-semibold text-ink-primary tabular-nums">
                        +{Math.round(Number(pts))}
                      </span>
                    </div>
                    <ScoreBar
                      score={Number(pts)}
                      max={100}
                      verdict={investigation.verdict}
                      showValue={false}
                      label={`${category} contribution`}
                    />
                  </div>
                ))}
              </div>
            </div>
          )}
        </Card.Body>
      </Card>

      {/* Executive Summary */}
      <Card>
        <Card.Header>
          <h2 className="text-base font-semibold text-ink-primary">Executive summary</h2>
        </Card.Header>
        <Card.Body>
          <p className="text-sm text-ink-secondary leading-relaxed">
            {investigation.summary || 'No summary generated for this investigation.'}
          </p>
        </Card.Body>
      </Card>

      {/* Attachments Metadata (Static only) */}
      <Card>
        <Card.Header>
          <h2 className="text-base font-semibold text-ink-primary">
            Attachments ({investigation.artifact.attachments.length})
          </h2>
          <p className="text-xs text-ink-muted">Static hashes and metadata only; attachments are never executed.</p>
        </Card.Header>
        <Card.Body>
          {investigation.artifact.attachments.length === 0 ? (
            <p className="text-sm text-ink-secondary">No attachments present in this message.</p>
          ) : (
            <div className="space-y-2.5">
              {investigation.artifact.attachments.map((att) => (
                <div
                  key={att.id}
                  className="flex flex-wrap items-center justify-between gap-3 p-3.5 rounded-lg border border-line-subtle bg-surface-inset"
                >
                  <div className="flex items-start gap-3 min-w-0 max-w-full flex-1">
                    <div className="w-9 h-9 rounded-md bg-surface-elevated border border-line-subtle flex items-center justify-center shrink-0">
                      {att.isSuspicious ? (
                        <AlertCircle className="w-4 h-4 text-verdict-malicious-fg" aria-hidden="true" />
                      ) : (
                        <FileText className="w-4 h-4 text-ink-muted" aria-hidden="true" />
                      )}
                    </div>
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="font-mono text-sm text-ink-primary break-all">{att.filename}</div>
                      <div className="text-xs font-mono text-ink-muted flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0">
                        <span className="shrink-0">{(att.size / 1024).toFixed(1)} KB</span>
                        <span className="break-all min-w-0">SHA-256: {att.sha256}</span>
                        <CopyButton value={att.sha256} label={`Copy SHA-256 for ${att.filename}`} />
                      </div>
                    </div>
                  </div>
                  <Chip
                    label={att.isSuspicious ? 'Suspicious type' : 'Not executed'}
                    tone={att.isSuspicious ? 'fail' : 'neutral'}
                  />
                </div>
              ))}
            </div>
          )}
        </Card.Body>
      </Card>

      {/* Advisory Brain ML explanation kept visually secondary beneath deterministic evidence */}
      <BrainForensicCard investigationId={investigation.id} />
    </div>
  );
}
