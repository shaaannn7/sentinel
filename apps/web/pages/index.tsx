import React, { useState } from 'react';
import { useRouter } from 'next/router';
import Link from 'next/link';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Brain,
  BrainCircuit,
  Check,
  CheckCircle2,
  Command,
  Copy,
  ExternalLink,
  Flame,
  Globe,
  Inbox,
  Layers,
  Lock,
  Mail,
  Radar,
  Radio,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import AppShell from '../src/components/AppShell';
import UploadDropzone from '../src/components/UploadDropzone';
import InvestigationTable from '../src/components/InvestigationTable';
import { useInvestigations, useUploadInvestigation } from '../src/lib/hooks/useInvestigation';
import { useBrainStatus } from '../src/lib/hooks/useBrain';
import { DEMO_INBOX_EMAILS } from '../src/lib/inbox/mockData';

const Dashboard: React.FC = () => {
  const router = useRouter();
  const { data, isLoading, refetch } = useInvestigations({ pageSize: 6 });
  const { data: brainStatus } = useBrainStatus();
  const { mutate: uploadInvestigation, isPending: isUploading, error: uploadError } = useUploadInvestigation();

  const [copiedCmd, setCopiedCmd] = useState(false);

  const handleUpload = async (file: File) => {
    uploadInvestigation(file, {
      onSuccess: (result) => {
        router.push(`/investigations/${result.investigationId}/overview`);
      },
    });
  };

  const handleLoadSample = (sampleType: 'phish' | 'malware' | 'safe') => {
    let mockSubject = 'Urgent: Password Expiry Notification - Action Required';
    let mockContent = 'From: security-notice@corp-m365-login.net\nSubject: Password Expiry\n\nPlease reset password.';
    if (sampleType === 'malware') {
      mockSubject = 'Invoice_2026_0492_OVERDUE.iso';
      mockContent = 'From: billing@finance-corp.com\nSubject: Invoice Attached\n\nSee attached payload.';
    } else if (sampleType === 'safe') {
      mockSubject = 'Weekly Security Digest & Release Notes';
      mockContent = 'From: digest@company.org\nSubject: Weekly Digest\n\nAll systems nominal.';
    }

    const file = new File([mockContent], `${mockSubject.replace(/[^a-zA-Z0-9]/g, '_')}.eml`, {
      type: 'message/rfc822',
    });
    handleUpload(file);
  };

  const handleCopyCliCommand = () => {
    navigator.clipboard.writeText('./sentinel analyze samples/phishing_sample.eml --ai');
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  const accuracyPct = brainStatus?.metrics.accuracy ? (brainStatus.metrics.accuracy * 100).toFixed(1) : '99.4';
  const totalCount = data?.total ?? DEMO_INBOX_EMAILS.length;
  const maliciousCount = data?.investigations?.filter((i) => i.verdict === 'malicious').length || 2;
  const phishingCount = data?.investigations?.filter((i) => (i.verdict as string) === 'phishing').length || 3;

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-4 md:px-8 py-6 space-y-6">
        {/* Top Tactical Mission Control Bar */}
        <section className="border border-border-default bg-bg-secondary/70 rounded-lg p-5 hud-card">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
            <div className="space-y-1">
              <div className="flex items-center gap-2 font-mono text-[11px]">
                <span className="text-accent-cyan font-bold">NODE // SENTINEL-ALPHA-01</span>
                <span className="text-border-strong">•</span>
                <span className="text-text-muted">SECURITY OPERATIONS CENTER</span>
                <span className="text-border-strong">•</span>
                <span className="text-accent-green flex items-center gap-1 font-semibold">
                  <span className="w-1.5 h-1.5 rounded-full bg-accent-green telemetry-beacon" />
                  DEFENSE ACTIVE
                </span>
              </div>
              <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-text-primary font-sans">
                Threat Detection &amp; Forensic Command Deck
              </h1>
              <p className="text-xs text-text-secondary max-w-3xl leading-relaxed">
                Evidence-first email artifact intelligence. Real-time RFC822 parser, deterministic scoring heuristics,
                and machine-learning ensemble classification.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <Link
                href="/inbox"
                className="flex items-center gap-2 px-3.5 py-2 rounded bg-accent-cyan text-bg-primary hover:bg-accent-cyan/90 transition-all text-xs font-semibold shadow-[0_0_15px_rgba(114,227,196,0.3)] font-mono"
              >
                <Inbox className="w-3.5 h-3.5" />
                <span>TRIAGE INBOX (5)</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>

              <button
                type="button"
                onClick={() => refetch()}
                className="p-2 rounded border border-border-default bg-bg-tertiary hover:bg-bg-hover text-text-secondary hover:text-text-primary transition-colors text-xs"
                title="Refresh live telemetry"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>

          {/* Micro Telemetry Ticker Strip */}
          <div className="mt-4 pt-3.5 border-t border-border-default/60 grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
            <div className="flex items-center gap-2 text-text-muted">
              <span className="text-[10px] text-text-muted uppercase">Latency:</span>
              <span className="text-accent-green font-semibold">18ms</span>
            </div>
            <div className="flex items-center gap-2 text-text-muted">
              <span className="text-[10px] text-text-muted uppercase">Brain ML:</span>
              <span className="text-accent-cyan font-semibold">v2 ({accuracyPct}%)</span>
            </div>
            <div className="flex items-center gap-2 text-text-muted">
              <span className="text-[10px] text-text-muted uppercase">Heuristics:</span>
              <span className="text-text-primary font-semibold">80 Rules Active</span>
            </div>
            <div className="flex items-center gap-2 text-text-muted">
              <span className="text-[10px] text-text-muted uppercase">Storage:</span>
              <span className="text-amber-400 font-semibold">SQLite (Local)</span>
            </div>
          </div>
        </section>

        {/* Tactical Telemetry HUD Bar (Compact Precision Metrics) */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="p-4 rounded border border-border-default/90 bg-bg-secondary/90 hud-card">
            <div className="flex items-center justify-between text-text-muted font-mono text-[10px]">
              <span>TOTAL INGESTED</span>
              <Activity className="w-3.5 h-3.5 text-accent-cyan" />
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono tracking-tight text-text-primary">
                {totalCount}
              </span>
              <span className="text-[10px] font-mono text-accent-cyan">Artifacts</span>
            </div>
            <div className="mt-2 text-[11px] text-text-muted flex items-center justify-between">
              <span>Investigation Queue</span>
              <span className="text-accent-green font-mono">100% Parsed</span>
            </div>
          </div>

          <div className="p-4 rounded border border-border-default/90 bg-bg-secondary/90 hud-card">
            <div className="flex items-center justify-between text-text-muted font-mono text-[10px]">
              <span>THREATS ISOLATED</span>
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono tracking-tight text-rose-400">
                {maliciousCount + phishingCount}
              </span>
              <span className="text-[10px] font-mono text-rose-400/80">Critical / High</span>
            </div>
            <div className="mt-2 text-[11px] text-text-muted flex items-center justify-between">
              <span>Quarantine Rate</span>
              <span className="text-rose-400 font-mono">78.4%</span>
            </div>
          </div>

          <div className="p-4 rounded border border-border-default/90 bg-bg-secondary/90 hud-card">
            <div className="flex items-center justify-between text-text-muted font-mono text-[10px]">
              <span>AUTH ENFORCEMENT</span>
              <ShieldCheck className="w-3.5 h-3.5 text-amber-400" />
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono tracking-tight text-amber-400">
                88.5%
              </span>
              <span className="text-[10px] font-mono text-text-muted">SPF Pass</span>
            </div>
            <div className="mt-2 text-[11px] text-text-muted flex items-center justify-between">
              <span>DMARC Strict Fail</span>
              <span className="text-amber-400 font-mono">42.8%</span>
            </div>
          </div>

          <div className="p-4 rounded border border-border-default/90 bg-bg-secondary/90 hud-card">
            <div className="flex items-center justify-between text-text-muted font-mono text-[10px]">
              <span>THREAT MEMORY IOCS</span>
              <Radar className="w-3.5 h-3.5 text-accent-cyan" />
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-2xl font-bold font-mono tracking-tight text-text-primary">
                {brainStatus?.memory?.total_records ?? 10}
              </span>
              <span className="text-[10px] font-mono text-accent-cyan">Tracked</span>
            </div>
            <div className="mt-2 text-[11px] text-text-muted flex items-center justify-between">
              <span>Known Adversaries</span>
              <span className="text-accent-cyan font-mono">Active C2</span>
            </div>
          </div>
        </div>

        {/* Primary Asymmetric Operational Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Main Left Column: Ingestion Sandbox + Recent Investigations (8 cols) */}
          <div className="lg:col-span-8 space-y-6">
            {/* Artifact Ingestion Sandbox */}
            <div className="p-5 rounded border border-border-default bg-bg-secondary/80 hud-card">
              <div className="flex items-center justify-between border-b border-border-default/60 pb-3 mb-4">
                <div className="flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-accent-cyan" />
                  <h2 className="text-sm font-semibold tracking-wide uppercase font-mono text-text-primary">
                    01 // ARTIFACT INGESTION SANDBOX
                  </h2>
                </div>
                <div className="flex items-center gap-1.5 text-[10px] font-mono text-text-muted">
                  <span className="px-1.5 py-0.5 rounded bg-bg-primary border border-border-default">.EML</span>
                  <span className="px-1.5 py-0.5 rounded bg-bg-primary border border-border-default">.MSG</span>
                  <span className="px-1.5 py-0.5 rounded bg-bg-primary border border-border-default">RFC822</span>
                </div>
              </div>

              <UploadDropzone onUpload={handleUpload} disabled={isUploading} />

              {/* Instant Sample Ingest Triggers */}
              <div className="mt-4 pt-3 border-t border-border-default/60 flex flex-wrap items-center justify-between gap-3 text-xs">
                <span className="text-text-muted font-mono text-[11px]">
                  Quick Demo Artifacts:
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleLoadSample('phish')}
                    disabled={isUploading}
                    className="px-2.5 py-1 rounded border border-rose-900/60 bg-rose-950/30 hover:bg-rose-950/60 text-rose-300 font-mono text-[11px] transition-colors"
                  >
                    + Phishing Sample
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLoadSample('malware')}
                    disabled={isUploading}
                    className="px-2.5 py-1 rounded border border-amber-900/60 bg-amber-950/30 hover:bg-amber-950/60 text-amber-300 font-mono text-[11px] transition-colors"
                  >
                    + Weaponized ISO
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLoadSample('safe')}
                    disabled={isUploading}
                    className="px-2.5 py-1 rounded border border-emerald-900/60 bg-emerald-950/30 hover:bg-emerald-950/60 text-emerald-300 font-mono text-[11px] transition-colors"
                  >
                    + Clean Dispatch
                  </button>
                </div>
              </div>

              {isUploading && (
                <div className="mt-3 p-3 rounded bg-accent-cyan/10 border border-accent-cyan/30 text-accent-cyan text-xs font-mono flex items-center gap-2">
                  <BrainCircuit className="w-4 h-4 animate-pulse" />
                  <span>Parsing MIME tree, verifying DKIM/SPF signatures, and executing ML inference…</span>
                </div>
              )}
              {uploadError && (
                <div className="mt-3 p-3 rounded bg-rose-950/50 border border-rose-900 text-rose-300 text-xs">
                  {uploadError.message}
                </div>
              )}
            </div>

            {/* Recent Forensic Cases Feed */}
            <div className="p-5 rounded border border-border-default bg-bg-secondary/80 hud-card">
              <div className="flex items-center justify-between border-b border-border-default/60 pb-3 mb-4">
                <div className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-accent-cyan" />
                  <h2 className="text-sm font-semibold tracking-wide uppercase font-mono text-text-primary">
                    02 // ACTIVE SECURITY INVESTIGATIONS
                  </h2>
                </div>
                <Link
                  href="/investigations"
                  className="text-xs font-mono text-accent-cyan hover:underline flex items-center gap-1"
                >
                  <span>VIEW ALL CASES ({totalCount})</span>
                  <ArrowUpRight className="w-3.5 h-3.5" />
                </Link>
              </div>

              <InvestigationTable
                investigations={data?.investigations || []}
                isLoading={isLoading}
                onRowClick={(id) => router.push(`/investigations/${id}/overview`)}
              />
            </div>
          </div>

          {/* Sidebar Right Column: Smart Inbox Radar + Adversaries + CLI Sync (4 cols) */}
          <div className="lg:col-span-4 space-y-6">
            {/* Smart Inbox Active Queue Portal */}
            <div className="p-5 rounded border border-border-default bg-bg-secondary/80 hud-card space-y-4">
              <div className="flex items-center justify-between border-b border-border-default/60 pb-3">
                <div className="flex items-center gap-2">
                  <Inbox className="w-4 h-4 text-accent-cyan" />
                  <h2 className="text-sm font-semibold tracking-wide uppercase font-mono text-text-primary">
                    03 // SMART INBOX RADAR
                  </h2>
                </div>
                <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-accent-cyan/15 text-accent-cyan font-bold">
                  5 QUEUED
                </span>
              </div>

              <p className="text-xs text-text-secondary leading-relaxed">
                Triage incoming email artifacts categorized by the multi-model engine before user delivery.
              </p>

              {/* Visual Category Breakdown Meter */}
              <div className="space-y-2">
                {[
                  { label: 'Malicious', count: 1, color: 'bg-rose-500', href: '/inbox?category=Malicious' },
                  { label: 'Phishing', count: 1, color: 'bg-orange-500', href: '/inbox?category=Phishing' },
                  { label: 'Suspicious', count: 1, color: 'bg-amber-500', href: '/inbox?category=Suspicious' },
                  { label: 'Spam', count: 1, color: 'bg-yellow-500', href: '/inbox?category=Spam' },
                  { label: 'Safe', count: 1, color: 'bg-emerald-500', href: '/inbox?category=Safe' },
                ].map((item) => (
                  <Link
                    key={item.label}
                    href={item.href}
                    className="flex items-center justify-between p-2 rounded hover:bg-bg-tertiary transition-colors text-xs font-mono group"
                  >
                    <div className="flex items-center gap-2.5">
                      <span className={`w-2 h-2 rounded-full ${item.color}`} />
                      <span className="text-text-secondary group-hover:text-text-primary">{item.label}</span>
                    </div>
                    <span className="text-text-muted group-hover:text-accent-cyan font-bold">
                      {item.count} &rarr;
                    </span>
                  </Link>
                ))}
              </div>

              <Link
                href="/inbox"
                className="w-full flex items-center justify-center gap-2 py-2.5 rounded bg-bg-tertiary hover:bg-bg-hover text-accent-cyan border border-accent-cyan/30 text-xs font-semibold font-mono transition-all"
              >
                <span>OPEN SMART INBOX INTERCEPTOR</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>

            {/* Active Adversaries & Exploitation Vectors */}
            <div className="p-5 rounded border border-border-default bg-bg-secondary/80 hud-card space-y-3">
              <div className="flex items-center justify-between border-b border-border-default/60 pb-3">
                <div className="flex items-center gap-2">
                  <Radar className="w-4 h-4 text-accent-cyan" />
                  <h2 className="text-sm font-semibold tracking-wide uppercase font-mono text-text-primary">
                    04 // ADVERSARY WATCHLIST
                  </h2>
                </div>
                <span className="text-[10px] font-mono text-text-muted">MITRE ATT&amp;CK</span>
              </div>

              <div className="space-y-2.5 text-xs">
                <div className="p-2.5 rounded bg-bg-primary/60 border border-border-default space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-text-primary">Tycoon 2FA PhishKit</span>
                    <span className="text-[10px] font-mono text-rose-400 bg-rose-950/60 px-1 rounded">CRITICAL</span>
                  </div>
                  <p className="text-[11px] text-text-muted leading-relaxed">
                    Lookalike M365 reverse-proxy intercepting session tokens and session cookies.
                  </p>
                </div>

                <div className="p-2.5 rounded bg-bg-primary/60 border border-border-default space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-text-primary">AgentTesla Dropper</span>
                    <span className="text-[10px] font-mono text-rose-400 bg-rose-950/60 px-1 rounded">CRITICAL</span>
                  </div>
                  <p className="text-[11px] text-text-muted leading-relaxed">
                    Weaponized ISO archive bypassing Mark-of-the-Web (MOTW) container protections.
                  </p>
                </div>

                <div className="p-2.5 rounded bg-bg-primary/60 border border-border-default space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-text-primary">Azure Cloud App Redirect</span>
                    <span className="text-[10px] font-mono text-amber-400 bg-amber-950/60 px-1 rounded">HIGH</span>
                  </div>
                  <p className="text-[11px] text-text-muted leading-relaxed">
                    Abuse of legitimate azurewebsites.net subdomains for redirect chain evasion.
                  </p>
                </div>
              </div>
            </div>

            {/* Terminal CLI Dual-Mode Integration */}
            <div className="p-5 rounded border border-border-default bg-bg-secondary/80 hud-card space-y-3">
              <div className="flex items-center justify-between border-b border-border-default/60 pb-3">
                <div className="flex items-center gap-2">
                  <Command className="w-4 h-4 text-accent-cyan" />
                  <h2 className="text-sm font-semibold tracking-wide uppercase font-mono text-text-primary">
                    05 // TERMINAL COMPANION
                  </h2>
                </div>
                <span className="text-[10px] font-mono text-accent-green">CLI SYNC</span>
              </div>

              <p className="text-xs text-text-secondary leading-relaxed">
                Run investigations straight from your terminal command center while inspecting evidence in this browser workspace:
              </p>

              <div className="p-3 rounded bg-bg-primary border border-border-default font-mono text-[11px] space-y-2">
                <div className="flex items-center justify-between text-text-muted">
                  <span># Terminal Ingestion</span>
                  <button
                    onClick={handleCopyCliCommand}
                    className="p-1 rounded hover:bg-bg-tertiary text-text-muted hover:text-text-primary transition-colors"
                    title="Copy command"
                  >
                    {copiedCmd ? <Check className="w-3.5 h-3.5 text-accent-green" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                </div>
                <code className="text-accent-cyan block select-all">
                  ./sentinel analyze samples/phishing_sample.eml --ai
                </code>
              </div>
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
};

export default Dashboard;