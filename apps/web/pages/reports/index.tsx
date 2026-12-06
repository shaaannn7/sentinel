import React, { useMemo, useState } from 'react';
import Link from 'next/link';
import { Activity, Download, FileText, Printer, RefreshCw } from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import EmptyState from '../../src/components/EmptyState';
import ErrorState from '../../src/components/ErrorState';
import StatusBadge from '../../src/components/StatusBadge';
import { ApiError } from '../../src/lib/api/client';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';
import { downloadTextFile } from '../../src/lib/utils/security';

export default function ReportsPage() {
  const [verdictFilter, setVerdictFilter] = useState('');
  const { data, isLoading, error, refetch } = useInvestigations({ pageSize: 100 });

  const items = useMemo(() => data?.investigations || [], [data]);
  const filtered = useMemo(
    () => (verdictFilter ? items.filter((i) => i.verdict === verdictFilter) : items),
    [items, verdictFilter],
  );

  const metrics = useMemo(() => {
    const total = items.length;
    const malicious = items.filter((i) => i.verdict === 'malicious').length;
    const phishing = items.filter((i) => i.verdict === 'phishing').length;
    const suspicious = items.filter((i) => i.verdict === 'suspicious').length;
    const benign = items.filter((i) => i.verdict === 'benign').length;
    const avgScore = total > 0 ? (items.reduce((acc, i) => acc + i.riskScore, 0) / total).toFixed(1) : '—';
    return { total, malicious, phishing, suspicious, benign, avgScore };
  }, [items]);

  const handleExportSummaryJSON = () => {
    const payload = {
      generated_at: new Date().toISOString(),
      total_in_view: metrics.total,
      summary_counts: metrics,
      investigations: filtered,
    };
    downloadTextFile(
      `sentinel-dossier-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(payload, null, 2),
      'application/json',
    );
  };

  const apiErr = error instanceof ApiError ? error : null;

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-4 md:px-8 py-8 space-y-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-border-default pb-6">
          <div>
            <span className="text-accent-cyan font-mono text-xs uppercase">Audit &amp; Reporting</span>
            <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-text-primary mt-1">
              Security Reports &amp; Exports
            </h1>
            <p className="text-sm text-text-secondary mt-1">
              Tenant telemetry computed directly from persisted investigations, with per-case JSON, HTML, STIX, CEF, and PDF print exports.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 text-xs font-mono no-print">
            <button
              type="button"
              onClick={() => void refetch()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border-default bg-bg-secondary text-text-secondary hover:text-text-primary"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} /> Refresh
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-border-default bg-bg-secondary text-text-secondary hover:text-text-primary"
            >
              <Printer className="w-3.5 h-3.5" /> Print / Save PDF
            </button>
            <button
              type="button"
              onClick={handleExportSummaryJSON}
              disabled={filtered.length === 0}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-accent-cyan text-bg-primary font-semibold disabled:opacity-40"
            >
              <Download className="w-3.5 h-3.5" /> Export Tenant JSON
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-5 gap-4 font-mono">
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary">
            <span className="text-[11px] text-text-muted">TOTAL SCANNED</span>
            <div className="text-2xl font-bold text-text-primary mt-1">{metrics.total}</div>
          </div>
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary">
            <span className="text-[11px] text-text-muted">MALICIOUS / PHISH</span>
            <div className="text-2xl font-bold text-accent-red mt-1">{metrics.malicious + metrics.phishing}</div>
          </div>
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary">
            <span className="text-[11px] text-text-muted">SUSPICIOUS</span>
            <div className="text-2xl font-bold text-accent-amber mt-1">{metrics.suspicious}</div>
          </div>
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary">
            <span className="text-[11px] text-text-muted">BENIGN</span>
            <div className="text-2xl font-bold text-accent-green mt-1">{metrics.benign}</div>
          </div>
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary">
            <span className="text-[11px] text-text-muted">MEAN RISK SCORE</span>
            <div className="text-2xl font-bold text-accent-cyan mt-1">{metrics.avgScore}</div>
          </div>
        </div>

        <div className="flex items-center justify-between no-print">
          <div className="flex items-center gap-2 text-xs font-mono text-text-muted">
            <Activity className="w-4 h-4 text-accent-cyan" />
            <span>Case Reports</span>
          </div>
          <select
            aria-label="Filter reports by verdict"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value)}
            className="rounded border border-border-default bg-bg-secondary px-3 py-1.5 text-xs text-text-primary"
          >
            <option value="">All Verdicts</option>
            <option value="malicious">Malicious</option>
            <option value="phishing">Phishing</option>
            <option value="suspicious">Suspicious</option>
            <option value="benign">Benign</option>
          </select>
        </div>

        {error ? (
          <div className="rounded-lg border border-border-default bg-bg-secondary">
            <ErrorState
              title="Unable to load reports"
              message={error.message}
              code={apiErr?.code}
              requestId={apiErr?.requestId}
              onRetry={() => void refetch()}
            />
          </div>
        ) : filtered.length === 0 && !isLoading ? (
          <div className="rounded-lg border border-border-default bg-bg-secondary">
            <EmptyState
              title="No persisted investigations to report"
              description="Analyze an email artifact to generate downloadable JSON, HTML, STIX, and CEF reports."
            />
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-border-default bg-bg-secondary">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-bg-tertiary/70 text-text-muted uppercase">
                <tr>
                  <th className="p-3">Case</th>
                  <th className="p-3">Subject</th>
                  <th className="p-3">Verdict</th>
                  <th className="p-3">Score</th>
                  <th className="p-3">Timestamp</th>
                  <th className="p-3 text-right no-print">Full Dossier</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-default">
                {filtered.map((item) => (
                  <tr key={item.id}>
                    <td className="p-3 text-accent-cyan">{item.externalId}</td>
                    <td className="p-3 font-sans text-text-primary truncate max-w-md">{item.subject || '(No Subject)'}</td>
                    <td className="p-3">
                      <StatusBadge label={item.verdict} type={item.verdict} size="sm" />
                    </td>
                    <td className="p-3">{Math.round(item.riskScore)}/100</td>
                    <td className="p-3 text-text-muted">{new Date(item.createdAt).toLocaleString()}</td>
                    <td className="p-3 text-right no-print">
                      <Link
                        href={`/investigations/${encodeURIComponent(item.id)}/report`}
                        className="inline-flex items-center gap-1 text-accent-cyan hover:underline"
                      >
                        <FileText className="w-3.5 h-3.5" /> Open Exports
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </AppShell>
  );
}
