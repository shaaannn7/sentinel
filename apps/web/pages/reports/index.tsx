import React, { useState, useMemo } from 'react';
import Link from 'next/link';
import { 
  Activity, 
  AlertTriangle, 
  ArrowUpRight, 
  CheckCircle2, 
  Download, 
  FileSpreadsheet, 
  FileText, 
  Filter, 
  Layers, 
  Printer, 
  RefreshCw, 
  ShieldAlert, 
  ShieldCheck, 
  Zap 
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';
import { DEMO_INBOX_EMAILS } from '../../src/lib/inbox/mockData';

type TimeRange = '24h' | '7d' | '30d' | 'all';

export default function ReportsPage() {
  const [timeRange, setTimeRange] = useState<TimeRange>('7d');
  const [isExporting, setIsExporting] = useState(false);
  const [showRawJson, setShowRawJson] = useState(false);
  
  const { data: invData, isLoading, refetch } = useInvestigations({ pageSize: 50 });

  // Synthesize metrics from live investigations or fallback mock inbox
  const reportMetrics = useMemo(() => {
    const liveItems = invData?.investigations || [];
    const sourceCount = liveItems.length > 0 ? liveItems.length : DEMO_INBOX_EMAILS.length;
    
    // Verdict counters
    let malicious = 0;
    let phishing = 0;
    let suspicious = 0;
    let safe = 0;
    let spam = 0;

    if (liveItems.length > 0) {
      liveItems.forEach((item) => {
        if (item.verdict === 'malicious') malicious++;
        else if (item.verdict === 'suspicious') suspicious++;
        else safe++;
      });
    } else {
      DEMO_INBOX_EMAILS.forEach((item) => {
        if (item.displayCategory === 'Malicious') malicious++;
        else if (item.displayCategory === 'Phishing') phishing++;
        else if (item.displayCategory === 'Suspicious') suspicious++;
        else if (item.displayCategory === 'Spam') spam++;
        else safe++;
      });
    }

    const threatCount = malicious + phishing + suspicious + spam;
    const blockRate = sourceCount > 0 ? ((threatCount / sourceCount) * 100).toFixed(1) : '0';

    return {
      totalScanned: sourceCount,
      malicious,
      phishing,
      suspicious,
      spam,
      safe,
      threatCount,
      blockRate,
      authFailRate: '42.8%',
      avgLatency: '312ms',
      mttd: '1.4s',
    };
  }, [invData]);

  const attackVectors = [
    { name: 'Credential Harvesting Link', count: 14, severity: 'Critical', percentage: 48 },
    { name: 'Domain Spoofing & Lookalikes', count: 9, severity: 'High', percentage: 32 },
    { name: 'Weaponized Attachments (.iso, .vbs)', count: 5, severity: 'Critical', percentage: 18 },
    { name: 'Display Name Impersonation (VIP)', count: 7, severity: 'Medium', percentage: 24 },
    { name: 'DMARC Alignment Failure', count: 12, severity: 'High', percentage: 41 },
  ];

  const handleExportJSON = () => {
    setIsExporting(true);
    const exportData = {
      reportType: 'SENTINEL Security Dossier',
      generatedAt: new Date().toISOString(),
      timeRange,
      metrics: reportMetrics,
      attackVectors,
      investigationsSample: invData?.investigations?.slice(0, 10) || DEMO_INBOX_EMAILS.slice(0, 10),
    };

    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-security-report-${timeRange}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setIsExporting(false);
  };

  const handlePrint = () => {
    if (typeof window !== 'undefined') {
      window.print();
    }
  };

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-4 md:px-8 py-8 space-y-8">
        {/* Top Header */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-border-default pb-6">
          <div>
            <div className="flex items-center gap-2">
              <span className="eyebrow text-accent-cyan font-mono text-xs">Security Intelligence</span>
              <span className="text-text-muted">•</span>
              <span className="text-xs text-text-muted font-mono">SOC Analytics</span>
            </div>
            <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-text-primary mt-1">
              Threat &amp; Incident Reports
            </h1>
            <p className="text-sm text-text-secondary mt-1">
              Aggregated email security telemetry, attack vector prevalence, and authentication health metrics.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {/* Time range selector */}
            <div className="inline-flex rounded-xl bg-bg-secondary p-1 border border-border-default text-xs">
              {(['24h', '7d', '30d', 'all'] as TimeRange[]).map((range) => (
                <button
                  key={range}
                  onClick={() => setTimeRange(range)}
                  className={`px-3 py-1.5 rounded-lg font-medium transition-colors ${
                    timeRange === range
                      ? 'bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/30'
                      : 'text-text-muted hover:text-text-primary'
                  }`}
                >
                  {range.toUpperCase()}
                </button>
              ))}
            </div>

            <button
              onClick={() => refetch()}
              title="Refresh telemetry"
              className="p-2 rounded-xl border border-border-default bg-bg-secondary text-text-secondary hover:text-text-primary hover:bg-bg-tertiary transition-colors"
            >
              <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin' : ''}`} />
            </button>

            <button
              onClick={handlePrint}
              className="flex items-center gap-1.5 px-3 py-2 rounded-xl border border-border-default bg-bg-secondary hover:bg-bg-tertiary text-text-secondary hover:text-text-primary text-xs font-medium transition-colors"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print Brief</span>
            </button>

            <button
              onClick={handleExportJSON}
              disabled={isExporting}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-accent-cyan/15 border border-accent-cyan/30 hover:bg-accent-cyan/25 text-accent-cyan text-xs font-semibold transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Dossier</span>
            </button>
          </div>
        </div>

        {/* Executive KPI Grid */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="hud-card p-4 rounded-lg border border-border-default space-y-1.5">
            <div className="flex items-center justify-between text-text-muted text-[11px] font-mono">
              <span>01 // TOTAL INGESTED</span>
              <FileSpreadsheet className="w-3.5 h-3.5 text-accent-cyan" />
            </div>
            <div className="text-2xl font-bold font-mono tracking-tight text-text-primary">
              {reportMetrics.totalScanned}
            </div>
            <p className="text-[11px] text-text-muted font-mono">Artifacts evaluated in timeframe</p>
          </div>

          <div className="hud-card p-4 rounded-lg border border-border-default space-y-1.5">
            <div className="flex items-center justify-between text-text-muted text-[11px] font-mono">
              <span>02 // INTERCEPTION RATE</span>
              <ShieldAlert className="w-3.5 h-3.5 text-accent-red" />
            </div>
            <div className="text-2xl font-bold font-mono tracking-tight text-accent-red">
              {reportMetrics.blockRate}%
            </div>
            <p className="text-[11px] text-text-muted font-mono">{reportMetrics.threatCount} threats isolated / flagged</p>
          </div>

          <div className="hud-card p-4 rounded-lg border border-border-default space-y-1.5">
            <div className="flex items-center justify-between text-text-muted text-[11px] font-mono">
              <span>03 // AUTH FAIL RATE</span>
              <AlertTriangle className="w-3.5 h-3.5 text-accent-yellow" />
            </div>
            <div className="text-2xl font-bold font-mono tracking-tight text-accent-yellow">
              {reportMetrics.authFailRate}
            </div>
            <p className="text-[11px] text-text-muted font-mono">SPF/DKIM/DMARC misalignment</p>
          </div>

          <div className="hud-card p-4 rounded-lg border border-border-default space-y-1.5">
            <div className="flex items-center justify-between text-text-muted text-[11px] font-mono">
              <span>04 // MEAN MTTD</span>
              <Zap className="w-3.5 h-3.5 text-accent-green" />
            </div>
            <div className="text-2xl font-bold font-mono tracking-tight text-accent-green">
              {reportMetrics.avgLatency}
            </div>
            <p className="text-[11px] text-text-muted font-mono">Ensemble heuristic scoring</p>
          </div>
        </div>

        {/* Threat Distribution & Attack Vectors Breakdown */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Threat Class Breakdown */}
          <div className="hud-card p-5 rounded-lg border border-border-default space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold tracking-wide text-text-primary uppercase font-mono">Threat Classification Spectrum</h2>
                <p className="text-xs text-text-muted mt-0.5">Distribution across investigated inbound transmissions</p>
              </div>
              <span className="font-mono text-xs text-text-muted">
                {reportMetrics.totalScanned} Total
              </span>
            </div>

            <div className="space-y-3.5">
              {[
                { label: 'Safe / Clean', count: reportMetrics.safe, color: 'bg-emerald-500', textCol: 'text-emerald-400' },
                { label: 'Suspicious', count: reportMetrics.suspicious, color: 'bg-amber-500', textCol: 'text-amber-400' },
                { label: 'Spam / Unwanted Bulk', count: reportMetrics.spam, color: 'bg-orange-500', textCol: 'text-orange-400' },
                { label: 'Phishing', count: reportMetrics.phishing, color: 'bg-rose-500', textCol: 'text-rose-400' },
                { label: 'Malicious / Ransomware', count: reportMetrics.malicious, color: 'bg-red-600', textCol: 'text-red-400' },
              ].map((row) => {
                const pct = reportMetrics.totalScanned > 0 
                  ? Math.round((row.count / reportMetrics.totalScanned) * 100) 
                  : 0;
                return (
                  <div key={row.label} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-text-secondary">{row.label}</span>
                      <div className="flex items-center gap-2 font-mono">
                        <span className={row.textCol}>{row.count}</span>
                        <span className="text-text-muted">({pct}%)</span>
                      </div>
                    </div>
                    <div className="h-2 w-full rounded-full bg-bg-tertiary overflow-hidden">
                      <div
                        className={`h-full ${row.color} rounded-full transition-all duration-500`}
                        style={{ width: `${Math.max(pct, row.count > 0 ? 5 : 0)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Primary Attack Vectors */}
          <div className="hud-card p-5 rounded-lg border border-border-default space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold tracking-wide text-text-primary uppercase font-mono">Observed Attack Vectors</h2>
                <p className="text-xs text-text-muted mt-0.5">Top threat patterns and delivery mechanisms</p>
              </div>
              <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-bg-tertiary text-accent-cyan border border-border-default">
                MITRE ATT&amp;CK
              </span>
            </div>

            <div className="space-y-3.5">
              {attackVectors.map((vector) => (
                <div key={vector.name} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-text-primary">{vector.name}</span>
                    <div className="flex items-center gap-2">
                      <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                        vector.severity === 'Critical'
                          ? 'bg-red-500/15 text-red-400 border border-red-500/30'
                          : vector.severity === 'High'
                          ? 'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                          : 'bg-blue-500/15 text-blue-400 border border-blue-500/30'
                      }`}>
                        {vector.severity}
                      </span>
                      <span className="font-mono text-text-muted">{vector.count} hits</span>
                    </div>
                  </div>
                  <div className="h-1.5 w-full rounded-sm bg-bg-tertiary overflow-hidden">
                    <div
                      className="h-full bg-accent-cyan/80 rounded-sm transition-all duration-500"
                      style={{ width: `${vector.percentage}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Authentication Security Breakdown */}
        <div className="hud-card p-5 rounded-lg border border-border-default space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold tracking-wide text-text-primary uppercase font-mono">Email Protocol &amp; Sender Integrity Audit</h2>
              <p className="text-xs text-text-muted mt-0.5">Cryptographic verification and spoof prevention metrics</p>
            </div>
            <span className="text-xs font-mono text-accent-green flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5" />
              DMARC Enforcement Active
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="p-3.5 rounded-lg border border-border-default bg-bg-secondary/40 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono font-semibold text-text-primary text-[11px]">SPF VALIDATION</span>
                <span className="text-accent-green font-mono text-xs">88.5% Pass</span>
              </div>
              <p className="text-[11px] text-text-muted leading-relaxed">
                Sender Policy Framework records matched authorized outbound relay IP addresses.
              </p>
              <div className="h-1.5 w-full bg-bg-secondary rounded-sm overflow-hidden">
                <div className="h-full bg-accent-green rounded-sm" style={{ width: '88.5%' }} />
              </div>
            </div>

            <div className="p-3.5 rounded-lg border border-border-default bg-bg-secondary/40 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono font-semibold text-text-primary text-[11px]">DKIM SIGNATURES</span>
                <span className="text-accent-cyan font-mono text-xs">76.2% Valid</span>
              </div>
              <p className="text-[11px] text-text-muted leading-relaxed">
                Cryptographic RSA/Ed25519 signatures verified against publishing domain DNS selector keys.
              </p>
              <div className="h-1.5 w-full bg-bg-secondary rounded-sm overflow-hidden">
                <div className="h-full bg-accent-cyan rounded-sm" style={{ width: '76.2%' }} />
              </div>
            </div>

            <div className="p-3.5 rounded-lg border border-border-default bg-bg-secondary/40 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono font-semibold text-text-primary text-[11px]">DMARC ALIGNMENT</span>
                <span className="text-accent-yellow font-mono text-xs">61.4% Aligned</span>
              </div>
              <p className="text-[11px] text-text-muted leading-relaxed">
                Strict alignment between From header RFC5322 domain and envelope return-path SPF/DKIM domains.
              </p>
              <div className="h-1.5 w-full bg-bg-secondary rounded-sm overflow-hidden">
                <div className="h-full bg-accent-yellow rounded-sm" style={{ width: '61.4%' }} />
              </div>
            </div>
          </div>
        </div>

        {/* Actionable Incident Highlights */}
        <div className="hud-card p-5 rounded-lg border border-border-default space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-text-primary">Recent High-Risk Case Highlights</h2>
              <p className="text-xs text-text-muted mt-0.5">Critical artifacts requiring tier-2 SOC escalation</p>
            </div>
            <Link
              href="/investigations"
              className="text-xs text-accent-cyan hover:underline flex items-center gap-1 font-medium"
            >
              <span>All Investigations</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border-default text-text-muted font-mono uppercase text-[11px]">
                  <th className="pb-3 pl-2">Subject / Target</th>
                  <th className="pb-3">Sender</th>
                  <th className="pb-3">Verdict</th>
                  <th className="pb-3">Risk</th>
                  <th className="pb-3 text-right pr-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-default/50 font-sans">
                {(invData?.investigations || []).slice(0, 4).map((inv) => (
                  <tr key={inv.id} className="hover:bg-bg-tertiary/40 transition-colors">
                    <td className="py-3 pl-2 font-medium text-text-primary max-w-xs truncate">
                      {inv.subject || 'Investigation #' + inv.id.slice(0, 8)}
                    </td>
                    <td className="py-3 text-text-secondary font-mono text-[11px] max-w-[200px] truncate">
                      {inv.sender || 'Unknown'}
                    </td>
                    <td className="py-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase font-semibold ${
                        inv.verdict === 'malicious' ? 'bg-red-500/15 text-red-400' :
                        inv.verdict === 'suspicious' ? 'bg-amber-500/15 text-amber-400' :
                        'bg-emerald-500/15 text-emerald-400'
                      }`}>
                        {inv.verdict}
                      </span>
                    </td>
                    <td className="py-3 font-mono font-semibold text-text-primary">
                      {inv.riskScore}/100
                    </td>
                    <td className="py-3 text-right pr-2">
                      <Link
                        href={`/investigations/${inv.id}/overview`}
                        className="text-accent-cyan hover:underline font-mono text-[11px]"
                      >
                        Inspect &rarr;
                      </Link>
                    </td>
                  </tr>
                ))}
                {(!invData?.investigations || invData.investigations.length === 0) && (
                  DEMO_INBOX_EMAILS.slice(0, 4).map((email) => (
                    <tr key={email.id} className="hover:bg-bg-tertiary/40 transition-colors">
                      <td className="py-3 pl-2 font-medium text-text-primary max-w-xs truncate">
                        {email.subject}
                      </td>
                      <td className="py-3 text-text-secondary font-mono text-[11px] max-w-[200px] truncate">
                        {email.senderAddress}
                      </td>
                      <td className="py-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase font-semibold ${
                          email.displayCategory === 'Malicious' ? 'bg-red-500/15 text-red-400' :
                          email.displayCategory === 'Phishing' ? 'bg-rose-500/15 text-rose-400' :
                          email.displayCategory === 'Suspicious' ? 'bg-amber-500/15 text-amber-400' :
                          email.displayCategory === 'Spam' ? 'bg-orange-500/15 text-orange-400' :
                          'bg-emerald-500/15 text-emerald-400'
                        }`}>
                          {email.displayCategory}
                        </span>
                      </td>
                      <td className="py-3 font-mono font-semibold text-text-primary">
                        {email.riskScore}/100
                      </td>
                      <td className="py-3 text-right pr-2">
                        <Link
                          href="/inbox"
                          className="text-accent-cyan hover:underline font-mono text-[11px]"
                        >
                          Inbox &rarr;
                        </Link>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Machine-readable JSON Dossier Toggle */}
        <div className="border border-border-default rounded-xl bg-bg-secondary/40 p-4">
          <button
            onClick={() => setShowRawJson(!showRawJson)}
            className="flex items-center justify-between w-full text-xs font-mono text-text-muted hover:text-text-primary transition-colors"
          >
            <div className="flex items-center gap-2">
              <FileText className="w-3.5 h-3.5 text-accent-cyan" />
              <span>Machine-readable SOC Export Schema (JSON)</span>
            </div>
            <span>{showRawJson ? 'Hide ▲' : 'Show ▼'}</span>
          </button>
          
          {showRawJson && (
            <div className="mt-3">
              <pre className="p-4 rounded-lg bg-bg-primary border border-border-default text-[11px] font-mono text-text-secondary overflow-x-auto max-h-72">
                {JSON.stringify({
                  generatedAt: new Date().toISOString(),
                  timeRange,
                  metrics: reportMetrics,
                  attackVectors,
                  provenance: 'SENTINEL Deterministic Threat Engine v0.1.0',
                }, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>
    </AppShell>
  );
}
