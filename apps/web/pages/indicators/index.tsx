import React, { useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/router';
import { useQueries } from '@tanstack/react-query';
import { Check, Copy, Download, ExternalLink, Globe, Hash, Layers, Network, Search } from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import EmptyState from '../../src/components/EmptyState';
import ErrorState from '../../src/components/ErrorState';
import { api, ApiError } from '../../src/lib/api/client';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';
import { defangUrl, downloadTextFile } from '../../src/lib/utils/security';

type IocType = 'all' | 'url' | 'domain' | 'ip' | 'hash';
type VerdictFilter = 'all' | 'malicious' | 'suspicious' | 'benign' | 'unknown';

interface IndicatorItem {
  id: string;
  type: 'url' | 'domain' | 'ip' | 'hash';
  value: string;
  verdict: 'malicious' | 'suspicious' | 'benign' | 'unknown';
  confidence: number;
  tags: string[];
  investigationId: string;
  investigationSubject: string;
  firstSeen: string;
}

function mapIndicatorType(raw: string): IndicatorItem['type'] {
  const lower = (raw || '').toLowerCase();
  if (lower.includes('url')) return 'url';
  if (lower.includes('domain') || lower.includes('host')) return 'domain';
  if (lower.includes('ip')) return 'ip';
  return 'hash';
}

export default function IndicatorsPage() {
  const router = useRouter();
  const initialQuery = typeof router.query.q === 'string' ? router.query.q : '';
  const [searchQuery, setSearchQuery] = useState(initialQuery);
  const [typeFilter, setTypeFilter] = useState<IocType>('all');
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const { data: invData, isLoading: listLoading, error: listError, refetch } = useInvestigations({ pageSize: 20 });

  const detailQueries = useQueries({
    queries: (invData?.investigations || []).map((inv) => ({
      queryKey: ['investigation', inv.id],
      queryFn: () => api.investigations.get(inv.id),
      staleTime: 30_000,
    })),
  });

  const liveIndicators = useMemo<IndicatorItem[]>(() => {
    const rows: IndicatorItem[] = [];
    detailQueries.forEach((q) => {
      const inv = q.data;
      if (!inv) return;
      (inv.artifact?.indicators || []).forEach((ind) => {
        const mappedType = mapIndicatorType(ind.type);
        const safeValue = mappedType === 'url' ? defangUrl(ind.value) : ind.value;
        const tv = (ind.threatVerdict || 'unknown').toLowerCase();
        const verdict: IndicatorItem['verdict'] =
          tv === 'malicious' || tv === 'suspicious' || tv === 'benign' ? tv : 'unknown';
        rows.push({
          id: ind.id,
          type: mappedType,
          value: safeValue,
          verdict,
          confidence: Math.round((ind.confidence || 0) * 100),
          tags: ind.tags || [],
          investigationId: inv.id,
          investigationSubject: inv.subject || inv.externalId,
          firstSeen: inv.createdAt,
        });
      });
    });
    return rows;
  }, [detailQueries]);

  const effectiveSearch = searchQuery || initialQuery;

  const filteredIndicators = useMemo(() => {
    return liveIndicators.filter((ioc) => {
      if (typeFilter !== 'all' && ioc.type !== typeFilter) return false;
      if (verdictFilter !== 'all' && ioc.verdict !== verdictFilter) return false;
      if (effectiveSearch.trim()) {
        const query = effectiveSearch.toLowerCase().trim();
        return (
          ioc.value.toLowerCase().includes(query) ||
          ioc.tags.some((t) => t.toLowerCase().includes(query)) ||
          ioc.investigationSubject.toLowerCase().includes(query)
        );
      }
      return true;
    });
  }, [liveIndicators, typeFilter, verdictFilter, effectiveSearch]);

  const stats = useMemo(() => {
    return {
      total: liveIndicators.length,
      malicious: liveIndicators.filter((i) => i.verdict === 'malicious').length,
      urls: liveIndicators.filter((i) => i.type === 'url').length,
      hashes: liveIndicators.filter((i) => i.type === 'hash').length,
    };
  }, [liveIndicators]);

  const handleCopy = (id: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const handleExportCSV = () => {
    const header = 'Type,DefangedObservable,Verdict,Confidence,Investigation,FirstSeen\n';
    const rows = filteredIndicators.map(
      (i) =>
        `"${i.type}","${i.value.replace(/"/g, '""')}","${i.verdict}",${i.confidence},"${i.investigationSubject.replace(/"/g, '""')}","${i.firstSeen}"`,
    );
    downloadTextFile(
      `sentinel-indicators-${new Date().toISOString().slice(0, 10)}.csv`,
      header + rows.join('\n'),
      'text/csv',
    );
  };

  const renderTypeIcon = (type: IndicatorItem['type']) => {
    switch (type) {
      case 'url':
        return <Globe className="w-3.5 h-3.5 text-blue-400" />;
      case 'domain':
        return <Layers className="w-3.5 h-3.5 text-purple-400" />;
      case 'ip':
        return <Network className="w-3.5 h-3.5 text-amber-400" />;
      case 'hash':
        return <Hash className="w-3.5 h-3.5 text-rose-400" />;
    }
  };

  const apiErr = listError instanceof ApiError ? listError : null;
  const anyDetailLoading = detailQueries.some((q) => q.isLoading);

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-4 md:px-8 py-8 space-y-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-border-default pb-6">
          <div>
            <span className="text-accent-cyan font-mono text-xs uppercase">Threat Intelligence</span>
            <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-text-primary mt-1">
              Indicators of Compromise (IOCs)
            </h1>
            <p className="text-sm text-text-secondary mt-1">
              Live defanged observables extracted from investigated emails in your active tenant.
            </p>
          </div>
          <button
            type="button"
            onClick={handleExportCSV}
            disabled={filteredIndicators.length === 0}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-accent-cyan/15 border border-accent-cyan/30 hover:bg-accent-cyan/25 text-accent-cyan text-xs font-semibold disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Defanged CSV</span>
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary space-y-1">
            <span className="text-text-muted text-[11px] font-mono">TOTAL OBSERVED</span>
            <div className="text-2xl font-bold font-mono text-text-primary">{stats.total}</div>
          </div>
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary space-y-1">
            <span className="text-text-muted text-[11px] font-mono">MALICIOUS IOCS</span>
            <div className="text-2xl font-bold font-mono text-accent-red">{stats.malicious}</div>
          </div>
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary space-y-1">
            <span className="text-text-muted text-[11px] font-mono">URLs EXTRACTED</span>
            <div className="text-2xl font-bold font-mono text-accent-cyan">{stats.urls}</div>
          </div>
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary space-y-1">
            <span className="text-text-muted text-[11px] font-mono">HASH / ARTIFACT IOCs</span>
            <div className="text-2xl font-bold font-mono text-text-primary">{stats.hashes}</div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <Search className="w-4 h-4 text-text-muted absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter live IOCs by value, tag, or subject..."
              className="w-full pl-9 pr-4 py-1.5 rounded-md bg-bg-secondary border border-border-default text-text-primary text-xs focus:outline-none focus:ring-1 focus:ring-accent-cyan font-mono"
            />
          </div>

          <select
            aria-label="Filter IOC type"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as IocType)}
            className="rounded-md bg-bg-secondary border border-border-default px-3 py-1.5 text-xs text-text-primary"
          >
            <option value="all">All Types</option>
            <option value="url">URLs</option>
            <option value="domain">Domains</option>
            <option value="ip">IPs</option>
            <option value="hash">Hashes / Other</option>
          </select>

          <select
            aria-label="Filter IOC verdict"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value as VerdictFilter)}
            className="rounded-md bg-bg-secondary border border-border-default px-3 py-1.5 text-xs text-text-primary"
          >
            <option value="all">All Verdicts</option>
            <option value="malicious">Malicious</option>
            <option value="suspicious">Suspicious</option>
            <option value="benign">Benign</option>
            <option value="unknown">Unknown</option>
          </select>
        </div>

        {listError ? (
          <div className="rounded-lg border border-border-default bg-bg-secondary">
            <ErrorState
              title="Unable to query indicators"
              message={listError.message}
              code={apiErr?.code}
              requestId={apiErr?.requestId}
              onRetry={() => void refetch()}
            />
          </div>
        ) : listLoading || anyDetailLoading ? (
          <div className="p-8 text-center text-xs font-mono text-text-muted">Loading extracted observables...</div>
        ) : filteredIndicators.length === 0 ? (
          <div className="rounded-lg border border-border-default bg-bg-secondary">
            <EmptyState
              title="No matching live indicators"
              description="Upload and analyze an email with URLs, domains, IPs, or attachments to populate tenant IOCs."
            />
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-border-default bg-bg-secondary">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-bg-tertiary/70 text-text-muted uppercase">
                <tr>
                  <th className="p-3">Type</th>
                  <th className="p-3">Defanged Observable</th>
                  <th className="p-3">Verdict</th>
                  <th className="p-3">Investigation</th>
                  <th className="p-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-default">
                {filteredIndicators.map((ioc) => (
                  <tr key={`${ioc.investigationId}-${ioc.id}`} className="hover:bg-bg-tertiary/40">
                    <td className="p-3 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5 uppercase text-text-primary">
                        {renderTypeIcon(ioc.type)} {ioc.type}
                      </span>
                    </td>
                    <td className="p-3 break-all text-text-primary">{ioc.value}</td>
                    <td className="p-3 uppercase">{ioc.verdict}</td>
                    <td className="p-3">
                      <Link
                        href={`/investigations/${encodeURIComponent(ioc.investigationId)}/indicators`}
                        className="text-accent-cyan hover:underline inline-flex items-center gap-1"
                      >
                        <span className="truncate max-w-[200px]">{ioc.investigationSubject}</span>
                        <ExternalLink className="w-3 h-3 shrink-0" />
                      </Link>
                    </td>
                    <td className="p-3 text-right">
                      <button
                        type="button"
                        onClick={() => handleCopy(ioc.id, ioc.value)}
                        aria-label={`Copy ${ioc.value}`}
                        className="p-1 rounded hover:bg-bg-tertiary text-text-muted hover:text-text-primary"
                      >
                        {copiedId === ioc.id ? <Check className="w-3.5 h-3.5 text-accent-green" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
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
