import React, { useState } from 'react';
import Link from 'next/link';
import {
  ArrowLeft,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Clock,
  Code,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Globe,
  Lock,
  Paperclip,
  Radar,
  Route,
  ShieldAlert,
  User,
} from 'lucide-react';
import { InboxEmail } from '../../lib/inbox/types';
import { useInvestigation } from '../../lib/hooks/useInvestigation';
import { defangUrl, downloadTextFile } from '../../lib/utils/security';
import ThreatBadge from './ThreatBadge';
import SafeEmailBody from '../SafeEmailBody';

interface EmailReadingPaneProps {
  email: InboxEmail;
  onBack?: () => void;
  onToggleRead?: (email: InboxEmail) => void;
  onToggleStar?: (email: InboxEmail) => void;
}

type TabType = 'preview' | 'signals' | 'iocs' | 'headers' | 'hops';

export const EmailReadingPane: React.FC<EmailReadingPaneProps> = ({ email, onBack }) => {
  const [activeTab, setActiveTab] = useState<TabType>('preview');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const { data: liveDetail } = useInvestigation(email.investigationId, false);

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      // Clipboard API unavailable
    }
  };

  const effectivePlainBody = liveDetail?.artifact.textBody || email.bodyText;
  const effectiveHtmlBody = liveDetail?.artifact.htmlBody || email.bodyHtml;
  const effectiveHeaders = liveDetail?.artifact.headers || [];
  const effectiveHops = liveDetail?.artifact.receivedHops || [];
  const effectiveIndicators = liveDetail?.artifact.indicators || [];
  const effectiveAttachments =
    liveDetail?.artifact.attachments.length ? liveDetail.artifact.attachments : email.attachments;
  const effectiveSignals = liveDetail?.findings?.length
    ? liveDetail.findings.map((f, idx) => ({
        ruleId: f.rule_id || f.id || `RULE-${idx + 1}`,
        title: f.title,
        severity: f.severity.toUpperCase(),
        points: f.points,
        description: f.description,
      }))
    : email.signals;

  const spfRes = liveDetail?.artifact.authResults.find((a) => a.protocol === 'SPF')?.rawResult || email.authSummary.spf;
  const dkimRes = liveDetail?.artifact.authResults.find((a) => a.protocol === 'DKIM')?.rawResult || email.authSummary.dkim;
  const dmarcRes = liveDetail?.artifact.authResults.find((a) => a.protocol === 'DMARC')?.rawResult || email.authSummary.dmarc;
  const toHeader = liveDetail?.artifact.to.join(', ') || email.recipient;

  const isHighThreat =
    email.riskScore >= 50 || email.displayCategory === 'Phishing' || email.displayCategory === 'Malicious';
  const senderDomain = email.senderAddress.split('@')[1] || 'unknown.domain';

  const handleExportSummary = () => {
    const lines = [
      `External-ID: ${email.externalId}`,
      `Subject: ${email.subject}`,
      `From: ${email.senderAddress}`,
      `To: ${toHeader}`,
      `Verdict: ${email.backendVerdict}`,
      `Risk-Score: ${email.riskScore}`,
      '',
      effectivePlainBody,
    ];
    downloadTextFile(`${email.externalId}_summary.txt`, lines.join('\n'), 'text/plain');
  };

  return (
    <div className="flex flex-col h-full bg-bg-secondary overflow-hidden font-sans">
      <div className="flex items-center justify-between px-4 py-3 border-b border-border-default/80 bg-bg-primary/60 font-mono text-xs flex-shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          {onBack && (
            <button
              type="button"
              onClick={onBack}
              className="lg:hidden p-1.5 rounded border border-border-default hover:bg-bg-tertiary text-text-secondary hover:text-text-primary"
              aria-label="Back to message list"
            >
              <ArrowLeft className="w-4 h-4" />
            </button>
          )}
          <ThreatBadge category={email.displayCategory} size="md" />
          <span className="text-text-muted hidden sm:inline">•</span>
          <span className="text-[11px] font-semibold text-text-primary truncate">
            {email.externalId}
          </span>
        </div>

        <div className="flex items-center gap-2 flex-shrink-0">
          <button
            type="button"
            onClick={handleExportSummary}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-secondary hover:text-text-primary transition-colors text-xs"
            title="Download forensic summary text"
          >
            <Download className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Export Summary</span>
          </button>

          {email.investigationId && (
            <Link
              href={`/investigations/${encodeURIComponent(email.investigationId)}/overview`}
              className="flex items-center gap-1.5 px-3 py-1 rounded bg-accent-cyan/15 border border-accent-cyan/30 text-accent-cyan hover:bg-accent-cyan/25 transition-all text-xs font-semibold"
            >
              <span>Deep Forensics</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          )}
        </div>
      </div>

      {isHighThreat && (
        <div className="bg-rose-950/40 border-b border-rose-900/60 p-3.5 flex items-start gap-3 flex-shrink-0">
          <ShieldAlert className="w-5 h-5 text-rose-400 flex-shrink-0 mt-0.5" />
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono font-bold text-rose-300 uppercase tracking-wider">
                HIGH RISK ARTIFACT • {email.displayCategory}
              </span>
              <span className="text-xs font-mono font-bold text-rose-400 bg-rose-950/80 px-2 py-0.5 rounded border border-rose-900">
                SCORE: {email.riskScore}/100
              </span>
            </div>
            {liveDetail?.summary && (
              <p className="text-xs text-rose-200/90 mt-1 leading-relaxed">{liveDetail.summary}</p>
            )}
          </div>
        </div>
      )}

      <div className="p-4 border-b border-border-default/80 bg-bg-primary/40 space-y-3 flex-shrink-0">
        <h2 className="text-base md:text-lg font-bold text-text-primary tracking-tight leading-snug">
          {email.subject}
        </h2>

        <div className="grid sm:grid-cols-2 gap-3 text-xs">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-text-secondary">
              <User className="w-3.5 h-3.5 text-text-muted flex-shrink-0" />
              <span className="font-semibold text-text-primary">{email.senderName}</span>
              <button
                type="button"
                onClick={() => handleCopy('sender', email.senderAddress)}
                className="text-text-muted hover:text-accent-cyan font-mono text-[11px] truncate flex items-center gap-1"
                title="Copy sender address"
              >
                &lt;{email.senderAddress}&gt;
                {copiedKey === 'sender' ? <Check className="w-3 h-3 text-accent-green" /> : <Copy className="w-3 h-3" />}
              </button>
            </div>
            <div className="text-text-muted text-[11px] pl-5 font-mono truncate">
              To: {toHeader}
            </div>
          </div>

          <div className="sm:text-right space-y-1.5 font-mono text-[11px]">
            <div className="flex sm:justify-end items-center gap-1.5 text-text-muted">
              <Clock className="w-3.5 h-3.5 flex-shrink-0" />
              <span>{new Date(email.date).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}</span>
            </div>
            <div className="flex sm:justify-end items-center gap-1.5 flex-wrap">
              {[
                { label: 'SPF', val: spfRes },
                { label: 'DKIM', val: dkimRes },
                { label: 'DMARC', val: dmarcRes },
              ].map((badge) => (
                <span
                  key={badge.label}
                  className={`px-2 py-0.5 rounded text-[10px] border uppercase font-bold ${
                    badge.val === 'pass'
                      ? 'bg-emerald-950/40 text-emerald-300 border-emerald-800/60'
                      : badge.val === 'fail'
                      ? 'bg-rose-950/50 text-rose-300 border-rose-800/70'
                      : 'bg-bg-tertiary text-text-muted border-border-default'
                  }`}
                >
                  {badge.label}: {badge.val}
                </span>
              ))}
            </div>
          </div>
        </div>

        {effectiveAttachments.length > 0 && (
          <div className="p-2.5 rounded border border-border-default bg-bg-secondary flex items-center justify-between gap-3 font-mono text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <Paperclip className="w-4 h-4 text-accent-cyan flex-shrink-0" />
              <div className="truncate">
                <span className="text-text-primary font-semibold">{effectiveAttachments[0].filename}</span>
                <span className="text-text-muted ml-2">
                  ({Math.round(effectiveAttachments[0].size / 1024)} KB)
                </span>
              </div>
            </div>
            <span
              className={`text-[10px] font-bold px-2 py-0.5 rounded border uppercase flex-shrink-0 ${
                effectiveAttachments[0].isSuspicious
                  ? 'text-rose-300 bg-rose-950/80 border-rose-800'
                  : 'text-text-muted bg-bg-tertiary border-border-default'
              }`}
            >
              {effectiveAttachments[0].isSuspicious ? 'Suspicious Attachment' : 'Metadata Only'}
            </span>
          </div>
        )}
      </div>

      <div className="flex items-center gap-1 px-4 border-b border-border-default/80 bg-bg-primary/50 text-xs font-mono font-medium flex-shrink-0 overflow-x-auto no-scrollbar">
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
              onClick={() => setActiveTab(tab.id as TabType)}
              className={`py-2 px-3 border-b-2 transition-all flex items-center gap-1.5 whitespace-nowrap text-xs ${
                isCurrent
                  ? 'border-accent-cyan text-accent-cyan font-bold bg-accent-cyan/5'
                  : 'border-transparent text-text-muted hover:text-text-secondary hover:bg-bg-tertiary'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      <div className="flex-1 overflow-y-auto p-4 md:p-6 space-y-4">
        {activeTab === 'preview' && (
          <div className="space-y-4 max-w-4xl">
            <div className="bg-bg-primary/80 border border-border-default rounded p-5 shadow-inner">
              <SafeEmailBody htmlBody={effectiveHtmlBody} textBody={effectivePlainBody} />
            </div>
            <div className="p-3 rounded border border-border-default bg-bg-tertiary/70 text-xs text-text-muted flex items-start gap-2.5 font-mono">
              <Lock className="w-4 h-4 text-accent-cyan flex-shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                Attachments are hashed and inspected statically but never rendered or executed in the browser.
              </p>
            </div>
          </div>
        )}

        {activeTab === 'signals' && (
          <div className="space-y-3 max-w-4xl">
            {effectiveSignals.length === 0 ? (
              <div className="p-4 rounded border border-border-default bg-bg-primary text-xs text-text-secondary flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-accent-green" /> No deterministic risk findings recorded for this investigation.
              </div>
            ) : (
              effectiveSignals.map((sig, idx) => (
                <div
                  key={`${sig.ruleId}-${idx}`}
                  className="p-3.5 rounded border border-border-default bg-bg-primary space-y-1.5 text-xs"
                >
                  <div className="flex items-center justify-between font-mono">
                    <span className="font-bold text-text-primary">{sig.title}</span>
                    <div className="flex items-center gap-2">
                      <span className="text-[11px] text-accent-cyan">{sig.ruleId}</span>
                      <span className="px-2 py-0.5 rounded bg-bg-tertiary border border-border-default text-text-secondary">
                        +{sig.points} pts · {sig.severity}
                      </span>
                    </div>
                  </div>
                  <p className="text-text-secondary leading-relaxed">{sig.description}</p>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === 'iocs' && (
          <div className="space-y-2.5 max-w-4xl font-mono text-xs">
            <div className="p-3 rounded border border-border-default bg-bg-primary flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 text-purple-400" />
                <span className="text-text-muted">Sender Domain:</span>
                <span className="text-text-primary font-bold">{senderDomain}</span>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('domain', senderDomain)}
                className="p-1 rounded hover:bg-bg-tertiary text-text-muted hover:text-text-primary"
                title="Copy sender domain"
              >
                {copiedKey === 'domain' ? <Check className="w-3.5 h-3.5 text-accent-green" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>

            {effectiveIndicators.length === 0 ? (
              <p className="text-text-muted p-3">No parsed indicators extracted for this investigation.</p>
            ) : (
              effectiveIndicators.map((ind) => {
                const safeDisplay = ind.type === 'URL' ? defangUrl(ind.value) : ind.value;
                return (
                  <div
                    key={ind.id}
                    className="p-3 rounded border border-border-default bg-bg-primary flex items-center justify-between gap-3"
                  >
                    <div className="flex items-center gap-2 truncate">
                      <ExternalLink className="w-4 h-4 text-blue-400 flex-shrink-0" />
                      <span className="text-text-muted uppercase flex-shrink-0">{ind.type}:</span>
                      <span className="text-text-primary truncate">{safeDisplay}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopy(`ind-${ind.id}`, safeDisplay)}
                      className="p-1 rounded hover:bg-bg-tertiary text-text-muted hover:text-text-primary flex-shrink-0"
                      title="Copy defanged indicator"
                    >
                      {copiedKey === `ind-${ind.id}` ? <Check className="w-3.5 h-3.5 text-accent-green" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                );
              })
            )}
          </div>
        )}

        {activeTab === 'headers' && (
          <div className="space-y-3 max-w-4xl">
            <div className="text-xs font-mono text-text-muted">PARSED RFC 822 HEADERS</div>
            {effectiveHeaders.length === 0 ? (
              <p className="text-xs text-text-muted">No header records persisted for this investigation.</p>
            ) : (
              <div className="rounded border border-border-default bg-bg-primary overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <tbody className="divide-y divide-border-default/60">
                    {effectiveHeaders.map((h, i) => (
                      <tr key={`${h.name}-${i}`}>
                        <td className="p-2.5 text-accent-cyan font-semibold whitespace-nowrap align-top">{h.name}</td>
                        <td className="p-2.5 text-text-secondary break-all">{h.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {activeTab === 'hops' && (
          <div className="space-y-3 max-w-4xl font-mono text-xs">
            <div className="text-xs text-text-muted">PARSED SMTP RECEIVED RELAYS</div>
            {effectiveHops.length === 0 ? (
              <p className="text-text-muted">No Received relay hops parsed in this message.</p>
            ) : (
              effectiveHops.map((h) => (
                <div
                  key={h.id}
                  className="p-3.5 rounded border border-border-default bg-bg-primary flex items-center justify-between gap-4"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="w-6 h-6 rounded bg-accent-cyan/15 border border-accent-cyan/30 text-accent-cyan flex items-center justify-center font-bold text-[11px] shrink-0">
                      #{h.index}
                    </span>
                    <div className="min-w-0">
                      <div className="text-text-primary font-bold truncate">
                        {h.from} → {h.by}
                      </div>
                      <div className="text-text-muted text-[11px] truncate">
                        IP: {h.ipAddress || 'n/a'} {h.timestamp ? `• ${h.timestamp}` : ''}
                      </div>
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
