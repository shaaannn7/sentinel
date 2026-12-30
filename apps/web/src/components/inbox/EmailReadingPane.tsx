import React, { useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Code,
  Download,
  FileText,
  Lock,
  Paperclip,
  Radar,
  Route,
  ShieldAlert,
  User,
} from 'lucide-react';
import { useInvestigation } from '../../lib/hooks/useInvestigation';
import { InboxEmail } from '../../lib/inbox/types';
import { defangObservable, defangUrl, downloadTextFile } from '../../lib/utils/security';
import SafeEmailBody from '../SafeEmailBody';
import { Banner } from '../ui/Banner';
import { Chip, type ChipTone } from '../ui/Chip';
import { CopyButton } from '../ui/CopyButton';
import { DefangedValue } from '../ui/DefangedValue';
import { RelativeTime } from '../ui/RelativeTime';
import { cn } from '../ui/cn';
import ThreatBadge from './ThreatBadge';

interface EmailReadingPaneProps {
  email: InboxEmail;
  onBack?: () => void;
}

type TabType = 'preview' | 'signals' | 'iocs' | 'headers' | 'hops';

function authChipTone(val: string): ChipTone {
  const lower = val.toLowerCase();
  if (lower === 'pass') return 'pass';
  if (lower === 'fail' || lower === 'permerror') return 'fail';
  if (lower === 'none') return 'neutral';
  return 'warning';
}

export const EmailReadingPane: React.FC<EmailReadingPaneProps> = ({ email, onBack }) => {
  const [activeTab, setActiveTab] = useState<TabType>('preview');
  const { data: liveDetail } = useInvestigation(email.investigationId, false);

  const artifact = liveDetail?.artifact;
  const effectivePlainBody = artifact?.textBody || email.bodyText;
  const effectiveHtmlBody = artifact?.htmlBody || email.bodyHtml;
  const effectiveHeaders = artifact?.headers || [];
  const effectiveHops = artifact?.receivedHops || [];
  const effectiveIndicators = artifact?.indicators || [];
  const effectiveAttachments = artifact?.attachments?.length
    ? artifact.attachments
    : email.attachments;
  const effectiveSignals = liveDetail?.findings?.length
    ? liveDetail.findings.map((f, idx) => ({
        ruleId: f.rule_id || f.id || `RULE-${idx + 1}`,
        title: f.title,
        severity: f.severity.toUpperCase(),
        points: f.points,
        description: f.description,
      }))
    : email.signals;

  const spfRes =
    artifact?.authResults?.find((a) => a.protocol === 'SPF')?.rawResult || email.authSummary.spf;
  const dkimRes =
    artifact?.authResults?.find((a) => a.protocol === 'DKIM')?.rawResult || email.authSummary.dkim;
  const dmarcRes =
    artifact?.authResults?.find((a) => a.protocol === 'DMARC')?.rawResult || email.authSummary.dmarc;
  const toHeader = artifact?.to?.join(', ') || email.recipient;

  const isHighThreat =
    email.riskScore >= 50 || email.displayCategory === 'Phishing' || email.displayCategory === 'Malicious';
  const senderDomain = email.senderAddress.includes('@')
    ? email.senderAddress.split('@')[1]
    : email.senderAddress || 'unknown.domain';

  const handleExportSummary = () => {
    const lines = [
      `External-ID: ${email.externalId}`,
      `Subject: ${email.subject}`,
      `From: ${defangObservable(email.senderAddress, 'email')}`,
      `To: ${defangObservable(toHeader, 'text')}`,
      `Verdict: ${email.backendVerdict}`,
      `Risk-Score: ${email.riskScore}`,
      '',
      effectivePlainBody,
    ];
    downloadTextFile(`${email.externalId}_summary.txt`, lines.join('\n'), 'text/plain');
  };

  return (
    <div className="flex flex-col h-full bg-surface-raised overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-line-subtle bg-surface-elevated shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          {onBack && (
            <button
              type="button"
              onClick={onBack}
              className="lg:hidden min-w-[36px] min-h-[36px] inline-flex items-center justify-center rounded-md border border-line-control bg-surface-raised text-ink-secondary hover:text-ink-primary"
              aria-label="Back to message list"
            >
              <ArrowLeft className="w-4 h-4" aria-hidden="true" />
            </button>
          )}
          <ThreatBadge category={email.displayCategory} size="md" />
          <span className="text-xs font-mono font-semibold text-ink-primary truncate">{email.externalId}</span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleExportSummary}
            className="inline-flex items-center gap-1.5 min-h-[34px] px-2.5 py-1 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
            title="Download forensic summary text"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">Export summary</span>
          </button>

          {email.investigationId && (
            <Link
              href={`/investigations/${encodeURIComponent(email.investigationId)}/overview`}
              className="inline-flex items-center gap-1.5 min-h-[34px] px-3 py-1 rounded-md bg-accent-fill text-accent-fill-fg font-semibold text-xs hover:bg-accent-fill-hover transition-colors"
            >
              <span>Deep Forensics</span>
              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
            </Link>
          )}
        </div>
      </div>

      {isHighThreat && (
        <div className="bg-verdict-malicious-bg border-b border-verdict-malicious-border px-4 py-3 flex items-start gap-3 shrink-0">
          <ShieldAlert className="w-5 h-5 text-verdict-malicious-fg shrink-0 mt-0.5" aria-hidden="true" />
          <div className="flex-1 min-w-0 space-y-1">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-verdict-malicious-fg uppercase">
                High risk artifact · {email.displayCategory}
              </span>
              <span className="font-mono font-semibold text-verdict-malicious-fg tabular-nums">
                Score: {email.riskScore}/100
              </span>
            </div>
            {liveDetail?.summary && (
              <p className="text-xs text-ink-primary leading-relaxed">{liveDetail.summary}</p>
            )}
          </div>
        </div>
      )}

      <div className="p-4 border-b border-line-subtle bg-surface-raised space-y-3 shrink-0">
        <h2 className="text-base sm:text-lg font-semibold text-ink-primary leading-snug break-words">
          {email.subject}
        </h2>

        <div className="grid sm:grid-cols-2 gap-3 text-xs">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-ink-secondary">
              <User className="w-3.5 h-3.5 text-ink-muted shrink-0" aria-hidden="true" />
              <span className="font-medium text-ink-primary">{email.senderName}</span>
              <DefangedValue value={email.senderAddress} kind="email" allowReveal={false} />
            </div>
            <div className="text-xs text-ink-muted pl-5 font-mono truncate">
              To: {defangObservable(toHeader, 'text')}
            </div>
          </div>

          <div className="sm:text-right space-y-1.5">
            <div className="flex sm:justify-end items-center gap-1.5 text-ink-muted">
              <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <RelativeTime iso={email.date} />
            </div>
            <div className="flex sm:justify-end items-center gap-1.5 flex-wrap">
              <Chip label={`SPF: ${spfRes}`} tone={authChipTone(spfRes)} />
              <Chip label={`DKIM: ${dkimRes}`} tone={authChipTone(dkimRes)} />
              <Chip label={`DMARC: ${dmarcRes}`} tone={authChipTone(dmarcRes)} />
            </div>
          </div>
        </div>

        {effectiveAttachments.length > 0 && (
          <div className="p-2.5 rounded-md border border-line-subtle bg-surface-inset flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <Paperclip className="w-4 h-4 text-accent shrink-0" aria-hidden="true" />
              <span className="font-mono font-medium text-ink-primary truncate">
                {effectiveAttachments[0].filename}
              </span>
              <span className="text-ink-muted font-mono">
                ({Math.max(0.1, effectiveAttachments[0].size / 1024).toFixed(1)} KB)
              </span>
            </div>
            <Chip
              label={effectiveAttachments[0].isSuspicious ? 'Suspicious attachment' : 'Metadata only'}
              tone={effectiveAttachments[0].isSuspicious ? 'fail' : 'neutral'}
            />
          </div>
        )}
      </div>

      <div
        className="flex items-center gap-1 px-4 border-b border-line-subtle bg-surface-elevated text-xs font-medium shrink-0 overflow-x-auto"
        role="tablist"
        aria-label="Message inspection sections"
      >
        {[
          { id: 'preview', label: 'Message Body', icon: FileText },
          { id: 'signals', label: `Rule Signals (${effectiveSignals.length})`, icon: ShieldAlert },
          { id: 'iocs', label: `Indicators (${effectiveIndicators.length})`, icon: Radar },
          { id: 'headers', label: `Headers (${effectiveHeaders.length})`, icon: Code },
          { id: 'hops', label: `Relay Hops (${effectiveHops.length})`, icon: Route },
        ].map((tab) => {
          const Icon = tab.icon;
          const isCurrent = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={isCurrent}
              onClick={() => setActiveTab(tab.id as TabType)}
              className={cn(
                'py-2.5 px-3 border-b-2 transition-colors flex items-center gap-1.5 whitespace-nowrap text-xs',
                isCurrent
                  ? 'border-accent text-accent font-semibold bg-surface-raised'
                  : 'border-transparent text-ink-secondary hover:text-ink-primary hover:bg-surface-raised/60',
              )}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      <div className="flex-1 overflow-y-auto p-4 sm:p-5 space-y-4">
        {activeTab === 'preview' && (
          <div className="space-y-4 max-w-4xl">
            <SafeEmailBody htmlBody={effectiveHtmlBody} textBody={effectivePlainBody} />
            <Banner tone="info">
              <span className="flex items-center gap-2 text-xs text-ink-secondary">
                <Lock className="w-3.5 h-3.5 text-accent shrink-0" aria-hidden="true" />
                <span>Attachments are hashed and inspected statically but never executed in the browser.</span>
              </span>
            </Banner>
          </div>
        )}

        {activeTab === 'signals' && (
          <div className="space-y-3 max-w-4xl">
            {effectiveSignals.length === 0 ? (
              <div className="p-4 rounded-lg border border-line-subtle bg-surface-inset text-xs text-ink-secondary flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-verdict-benign-fg" aria-hidden="true" />
                <span>No deterministic risk findings recorded for this investigation.</span>
              </div>
            ) : (
              effectiveSignals.map((sig, idx) => (
                <div
                  key={`${sig.ruleId}-${idx}`}
                  className="p-3.5 rounded-lg border border-line-subtle bg-surface-inset space-y-1.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-ink-primary">{sig.title}</span>
                    <div className="flex items-center gap-2 font-mono">
                      <span className="text-accent">{sig.ruleId}</span>
                      <Chip label={`+${sig.points} pts · ${sig.severity}`} tone="warning" />
                    </div>
                  </div>
                  <p className="text-ink-secondary leading-relaxed">{sig.description}</p>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === 'iocs' && (
          <div className="space-y-2.5 max-w-4xl text-xs">
            <div className="p-3 rounded-lg border border-line-subtle bg-surface-inset flex items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className="text-ink-muted">Sender domain:</span>
                <span className="text-ink-primary font-semibold">
                  {defangObservable(senderDomain, 'domain')}
                </span>
              </div>
              <CopyButton value={defangObservable(senderDomain, 'domain')} label="Copy sender domain" />
            </div>

            {effectiveIndicators.length === 0 ? (
              <p className="text-ink-muted p-2">No parsed indicators extracted for this investigation.</p>
            ) : (
              effectiveIndicators.map((ind) => {
                const safeDisplay =
                  ind.type === 'URL' ? defangUrl(ind.value) : defangObservable(ind.value, 'auto');
                return (
                  <div
                    key={ind.id}
                    className="p-3 rounded-lg border border-line-subtle bg-surface-inset flex items-center justify-between gap-3 font-mono"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="text-accent font-medium shrink-0">{ind.type}:</span>
                      <span className="text-ink-primary truncate">{safeDisplay}</span>
                    </div>
                    <CopyButton value={safeDisplay} label={`Copy defanged ${ind.type}`} />
                  </div>
                );
              })
            )}
          </div>
        )}

        {activeTab === 'headers' && (
          <div className="space-y-3 max-w-4xl">
            <div className="text-xs font-medium text-ink-secondary">Parsed RFC 822 headers</div>
            {effectiveHeaders.length === 0 ? (
              <p className="text-xs text-ink-muted">No header records persisted for this investigation.</p>
            ) : (
              <div className="rounded-lg border border-line-subtle bg-surface-inset overflow-x-auto">
                <table className="w-full text-left text-xs font-mono border-collapse">
                  <tbody className="divide-y divide-line-subtle">
                    {effectiveHeaders.map((h, i) => (
                      <tr key={`${h.name}-${i}`}>
                        <td className="px-3 py-2 text-accent font-medium whitespace-nowrap align-top">{h.name}</td>
                        <td className="px-3 py-2 text-ink-secondary break-all">{h.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {activeTab === 'hops' && (
          <div className="space-y-3 max-w-4xl text-xs">
            <div className="text-xs font-medium text-ink-secondary">Parsed SMTP received relays</div>
            {effectiveHops.length === 0 ? (
              <p className="text-ink-muted">No Received relay hops parsed in this message.</p>
            ) : (
              effectiveHops.map((h) => (
                <div
                  key={h.id}
                  className="p-3.5 rounded-lg border border-line-subtle bg-surface-inset flex items-center gap-3 font-mono"
                >
                  <span className="w-7 h-7 rounded bg-accent/15 border border-accent/30 text-accent flex items-center justify-center font-semibold shrink-0">
                    #{h.index}
                  </span>
                  <div className="min-w-0">
                    <div className="text-ink-primary font-medium truncate">
                      {defangObservable(h.from, 'domain')} → {defangObservable(h.by, 'domain')}
                    </div>
                    <div className="text-ink-muted truncate">
                      IP: {h.ipAddress ? defangObservable(h.ipAddress, 'ip') : 'unknown'}
                      {h.timestamp ? ` · ${h.timestamp}` : ''}
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export default EmailReadingPane;
