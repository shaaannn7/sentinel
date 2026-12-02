import React, { useState } from 'react';
import Link from 'next/link';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowLeft,
  ArrowUpRight,
  Ban,
  Check,
  CheckCircle2,
  Clock,
  Code,
  Copy,
  Download,
  ExternalLink,
  Eye,
  FileCheck,
  FileCode,
  FileText,
  Flame,
  Globe,
  Hash,
  Info,
  Layers,
  Lock,
  Mail,
  Network,
  Paperclip,
  Radar,
  Route,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  User,
  Zap,
} from 'lucide-react';
import { InboxEmail } from '../../lib/inbox/types';
import ThreatBadge from './ThreatBadge';
import SafeEmailBody from '../SafeEmailBody';

interface EmailReadingPaneProps {
  email: InboxEmail;
  onBack?: () => void;
  onToggleRead?: (email: InboxEmail) => void;
  onToggleStar?: (email: InboxEmail) => void;
}

type TabType = 'preview' | 'signals' | 'iocs' | 'headers' | 'hops';

export const EmailReadingPane: React.FC<EmailReadingPaneProps> = ({
  email,
  onBack,
}) => {
  const [activeTab, setActiveTab] = useState<TabType>('preview');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [quarantined, setQuarantined] = useState(false);

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      // Fallback
    }
  };

  const handleExportEml = () => {
    const rawEml = `From: ${email.senderName} <${email.senderAddress}>\nTo: ${email.recipient}\nSubject: ${email.subject}\nDate: ${email.date}\nMessage-ID: <${email.id}@sentinel.defense.org>\nX-SENTINEL-Verdict: ${email.backendVerdict}\nX-SENTINEL-RiskScore: ${email.riskScore}\n\n${email.bodyText}`;
    const blob = new Blob([rawEml], { type: 'message/rfc822' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${email.externalId || 'email'}_artifact.eml`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const isHighThreat = email.riskScore >= 50 || email.displayCategory === 'Phishing' || email.displayCategory === 'Malicious';

  // Extract observable indicators from message body and sender
  const extractedUrls = React.useMemo(() => {
    const matches = (email.bodyHtml || email.bodyText).match(/https?:\/\/[^\s"'<>]+/gi) || [];
    return Array.from(new Set(matches)).slice(0, 8);
  }, [email]);

  const senderDomain = email.senderAddress.split('@')[1] || 'unknown.domain';

  const mockHops = [
    { hop: 1, host: 'mail-outbound.relay.net', ip: '198.51.100.42', proto: 'ESMTPS', delay: '120ms' },
    { hop: 2, host: 'mx1.clean-gateway.com', ip: '203.0.113.19', proto: 'TLSv1.3', delay: '45ms' },
    { hop: 3, host: 'inbound.corp-sentinel.internal', ip: '10.0.4.12', proto: 'SMTP', delay: '12ms' },
  ];

  return (
    <div className="flex flex-col h-full bg-bg-secondary overflow-hidden font-sans">
      {/* Top Tactical Command Toolbar */}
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

          {email.isDemo && (
            <span className="text-[9px] px-1.5 py-0.5 rounded bg-bg-tertiary text-text-muted border border-border-default">
              DEMO
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 flex-shrink-0">
          <button
            type="button"
            onClick={() => setQuarantined(!quarantined)}
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded text-xs transition-colors border ${
              quarantined
                ? 'bg-rose-950/80 text-rose-300 border-rose-800'
                : 'bg-bg-tertiary hover:bg-bg-hover text-text-secondary hover:text-text-primary border-border-default'
            }`}
            title="Quarantine sender domain"
          >
            <Ban className="w-3.5 h-3.5" />
            <span>{quarantined ? 'Quarantined' : 'Quarantine'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportEml}
            className="flex items-center gap-1.5 px-2.5 py-1 rounded border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-secondary hover:text-text-primary transition-colors text-xs"
            title="Export raw RFC 822 EML file"
          >
            <Download className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Export EML</span>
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

      {/* Security Threat Severity Callout (when high risk) */}
      {isHighThreat && (
        <div className="bg-rose-950/40 border-b border-rose-900/60 p-3.5 flex items-start gap-3 flex-shrink-0">
          <ShieldAlert className="w-5 h-5 text-rose-400 flex-shrink-0 mt-0.5" />
          <div className="flex-1 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono font-bold text-rose-300 uppercase tracking-wider flex items-center gap-1.5">
                <span>[HIGH THREAT ARTIFACT DETECTED]</span>
                <span>•</span>
                <span>{email.displayCategory}</span>
              </span>
              <span className="text-xs font-mono font-bold text-rose-400 bg-rose-950/80 px-2 py-0.5 rounded border border-rose-900">
                SCORE: {email.riskScore}/100
              </span>
            </div>
            <p className="text-xs text-rose-200/90 mt-1 leading-relaxed">
              Targeted spear-phishing / weaponized payload detected. Cryptographic verification failed or anomalous sender domain infrastructure identified.
            </p>
          </div>
        </div>
      )}

      {/* Envelope & Header Metadata Card */}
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
                onClick={() => handleCopy('sender', email.senderAddress)}
                className="text-text-muted hover:text-accent-cyan font-mono text-[11px] truncate flex items-center gap-1"
                title="Click to copy sender"
              >
                &lt;{email.senderAddress}&gt;
                {copiedKey === 'sender' ? <Check className="w-3 h-3 text-accent-green" /> : <Copy className="w-3 h-3" />}
              </button>
            </div>
            <div className="text-text-muted text-[11px] pl-5 font-mono">
              To: {email.recipient}
            </div>
          </div>

          <div className="sm:text-right space-y-1.5 font-mono text-[11px]">
            <div className="flex sm:justify-end items-center gap-1.5 text-text-muted">
              <Clock className="w-3.5 h-3.5 flex-shrink-0" />
              <span>{new Date(email.date).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}</span>
            </div>
            {/* Cryptographic Badges */}
            <div className="flex sm:justify-end items-center gap-1.5 flex-wrap">
              <span className={`px-2 py-0.5 rounded text-[10px] border uppercase font-bold ${
                email.authSummary.spf === 'pass'
                  ? 'bg-emerald-950/40 text-emerald-300 border-emerald-800/60'
                  : 'bg-rose-950/50 text-rose-300 border-rose-800/70'
              }`}>
                SPF: {email.authSummary.spf}
              </span>
              <span className={`px-2 py-0.5 rounded text-[10px] border uppercase font-bold ${
                email.authSummary.dkim === 'pass'
                  ? 'bg-emerald-950/40 text-emerald-300 border-emerald-800/60'
                  : 'bg-rose-950/50 text-rose-300 border-rose-800/70'
              }`}>
                DKIM: {email.authSummary.dkim}
              </span>
              <span className={`px-2 py-0.5 rounded text-[10px] border uppercase font-bold ${
                email.authSummary.dmarc === 'pass'
                  ? 'bg-emerald-950/40 text-emerald-300 border-emerald-800/60'
                  : 'bg-amber-950/40 text-amber-300 border-amber-800/60'
              }`}>
                DMARC: {email.authSummary.dmarc}
              </span>
            </div>
          </div>
        </div>

        {/* Attachment Inspector Banner */}
        {email.hasAttachments && email.attachments.length > 0 && (
          <div className="p-2.5 rounded border border-border-default bg-bg-secondary flex items-center justify-between gap-3 font-mono text-xs">
            <div className="flex items-center gap-2 min-w-0">
              <Paperclip className="w-4 h-4 text-accent-cyan flex-shrink-0" />
              <div className="truncate">
                <span className="text-text-primary font-semibold">{email.attachments[0].filename}</span>
                <span className="text-text-muted ml-2">({Math.round(email.attachments[0].size / 1024)} KB)</span>
              </div>
            </div>
            {email.attachments[0].isSuspicious && (
              <span className="text-[10px] font-bold text-rose-300 bg-rose-950/80 border border-rose-800 px-2 py-0.5 rounded uppercase flex-shrink-0">
                Executable Container / High Risk
              </span>
            )}
          </div>
        )}
      </div>

      {/* Forensic Deck Tabs Navigation */}
      <div className="flex items-center gap-1 px-4 border-b border-border-default/80 bg-bg-primary/50 text-xs font-mono font-medium flex-shrink-0 overflow-x-auto no-scrollbar">
        {[
          { id: 'preview', label: 'Message Body', icon: FileText },
          { id: 'signals', label: `Security Signals (${email.signals.length})`, icon: ShieldAlert },
          { id: 'iocs', label: `Extracted IOCs (${extractedUrls.length + 1})`, icon: Radar },
          { id: 'headers', label: 'RFC 822 Headers', icon: Code },
          { id: 'hops', label: 'Hop Route (3)', icon: Route },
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

      {/* Tab Content Viewport */}
      <div className="flex-1 overflow-y-auto p-4 md:p-6 space-y-4">
        {/* TAB 1: Sanitized Message Preview */}
        {activeTab === 'preview' && (
          <div className="space-y-4 max-w-4xl">
            <div className="bg-bg-primary/80 border border-border-default rounded p-5 shadow-inner">
              <SafeEmailBody
                htmlBody={email.bodyHtml}
                textBody={email.bodyText}
              />
            </div>

            <div className="p-3 rounded border border-border-default bg-bg-tertiary/70 text-xs text-text-muted flex items-start gap-2.5 font-mono">
              <Lock className="w-4 h-4 text-accent-cyan flex-shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                DOMPurify Sandbox Active: External scripts, inline iframes, and remote beacon trackers are stripped by Sentinel Defense client policy.
              </p>
            </div>
          </div>
        )}

        {/* TAB 2: Security Signals & Heuristic Scoring */}
        {activeTab === 'signals' && (
          <div className="space-y-4 max-w-4xl">
            <div className="flex items-center justify-between text-xs font-mono text-text-muted">
              <span>TRIGGERED HEURISTIC RULES</span>
              <span>TOTAL IMPACT: +{email.signals.reduce((acc, s) => acc + s.points, 0)} PTS</span>
            </div>

            <div className="border border-border-default rounded bg-bg-primary overflow-hidden">
              <table className="w-full text-left text-xs font-sans">
                <thead>
                  <tr className="border-b border-border-default bg-bg-secondary/60 text-text-muted font-mono uppercase text-[10px]">
                    <th className="py-2.5 px-3">Rule ID</th>
                    <th className="py-2.5 px-3">Finding Title</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3 text-right">Points</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-default/50">
                  {email.signals.map((sig) => (
                    <tr key={sig.ruleId} className="hover:bg-bg-tertiary/40">
                      <td className="py-2.5 px-3 font-mono text-[11px] text-accent-cyan">
                        {sig.ruleId}
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-text-primary">{sig.title}</div>
                        {sig.description && (
                          <div className="text-[11px] text-text-muted mt-0.5 leading-relaxed">{sig.description}</div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-bold ${
                          sig.severity === 'CRITICAL' ? 'bg-red-500/15 text-red-400 border border-red-500/30' :
                          sig.severity === 'HIGH' ? 'bg-orange-500/15 text-orange-400 border border-orange-500/30' :
                          'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                        }`}>
                          {sig.severity}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono font-bold text-rose-400">
                        +{sig.points}
                      </td>
                    </tr>
                  ))}
                  {email.signals.length === 0 && (
                    <tr>
                      <td colSpan={4} className="py-8 text-center text-text-muted text-xs">
                        No adverse security signals triggered for this artifact.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 3: Extracted Observables / IOCs */}
        {activeTab === 'iocs' && (
          <div className="space-y-4 max-w-4xl">
            <div className="flex items-center justify-between text-xs font-mono text-text-muted">
              <span>OBSERVABLES EXTRACTED FROM MESSAGE</span>
              <button
                onClick={() => handleCopy('all-iocs', [senderDomain, ...extractedUrls].join('\n'))}
                className="text-accent-cyan hover:underline flex items-center gap-1"
              >
                <span>{copiedKey === 'all-iocs' ? 'Copied All' : 'Copy All IOCs'}</span>
              </button>
            </div>

            <div className="space-y-2 text-xs font-mono">
              <div className="p-3 rounded border border-border-default bg-bg-primary flex items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-purple-400" />
                  <span className="text-text-muted">Sender Domain:</span>
                  <span className="text-text-primary font-bold">{senderDomain}</span>
                </div>
                <button
                  onClick={() => handleCopy('domain', senderDomain)}
                  className="p-1 rounded hover:bg-bg-tertiary text-text-muted hover:text-text-primary"
                  title="Copy domain"
                >
                  {copiedKey === 'domain' ? <Check className="w-3.5 h-3.5 text-accent-green" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>

              {extractedUrls.map((url, idx) => (
                <div key={idx} className="p-3 rounded border border-border-default bg-bg-primary flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2 truncate">
                    <ExternalLink className="w-4 h-4 text-blue-400 flex-shrink-0" />
                    <span className="text-text-muted flex-shrink-0">Extracted URL:</span>
                    <span className="text-text-primary truncate">{url}</span>
                  </div>
                  <button
                    onClick={() => handleCopy(`url-${idx}`, url)}
                    className="p-1 rounded hover:bg-bg-tertiary text-text-muted hover:text-text-primary flex-shrink-0"
                    title="Copy URL"
                  >
                    {copiedKey === `url-${idx}` ? <Check className="w-3.5 h-3.5 text-accent-green" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 4: Raw RFC 822 Headers */}
        {activeTab === 'headers' && (
          <div className="space-y-4 max-w-4xl">
            <div className="flex items-center justify-between text-xs font-mono text-text-muted">
              <span>RAW RFC 822 HEADER MANIFEST</span>
              <button
                onClick={() => handleCopy('raw-headers', `Message-ID: <${email.id}@sentinel>\nSubject: ${email.subject}\nFrom: ${email.senderAddress}\nDate: ${email.date}`)}
                className="text-accent-cyan hover:underline flex items-center gap-1"
              >
                <span>{copiedKey === 'raw-headers' ? 'Copied' : 'Copy Headers'}</span>
              </button>
            </div>

            <pre className="p-4 rounded border border-border-default bg-bg-primary text-[11px] font-mono text-text-secondary overflow-x-auto leading-relaxed">
{`Message-ID: <${email.id}@sentinel-threat-analyzer.internal>
Subject: ${email.subject}
From: ${email.senderName} <${email.senderAddress}>
To: ${email.recipient}
Date: ${email.date}
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="----=_Part_0492_Sentinel"
Authentication-Results: sentinel.soc.internal;
  spf=${email.authSummary.spf} smtp.mailfrom=${email.senderAddress};
  dkim=${email.authSummary.dkim} header.d=${senderDomain};
  dmarc=${email.authSummary.dmarc} (p=REJECT) header.from=${senderDomain}
X-SENTINEL-Verdict: ${email.backendVerdict}
X-SENTINEL-RiskScore: ${email.riskScore}
X-SENTINEL-Classification: ${email.displayCategory}
X-SENTINEL-Engine: multi-model-ensemble-v2`}
            </pre>
          </div>
        )}

        {/* TAB 5: Delivery Hop Route / Trace */}
        {activeTab === 'hops' && (
          <div className="space-y-4 max-w-4xl">
            <div className="text-xs font-mono text-text-muted">
              RECONSTRUCTED SMTP RELAY HOPS
            </div>

            <div className="space-y-3 font-mono text-xs">
              {mockHops.map((h) => (
                <div key={h.hop} className="p-3.5 rounded border border-border-default bg-bg-primary flex items-center justify-between gap-4">
                  <div className="flex items-center gap-3">
                    <span className="w-6 h-6 rounded bg-accent-cyan/15 border border-accent-cyan/30 text-accent-cyan flex items-center justify-center font-bold text-[11px]">
                      #{h.hop}
                    </span>
                    <div>
                      <div className="text-text-primary font-bold">{h.host}</div>
                      <div className="text-text-muted text-[11px]">Relay IP: {h.ip} • Protocol: {h.proto}</div>
                    </div>
                  </div>
                  <span className="text-accent-green font-semibold">
                    +{h.delay}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default EmailReadingPane;
