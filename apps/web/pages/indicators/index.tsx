import React, { useState, useMemo } from 'react';
import Link from 'next/link';
import { 
  Check, 
  Copy, 
  Download, 
  ExternalLink, 
  Filter, 
  Globe, 
  Hash, 
  Layers, 
  Network, 
  Radar, 
  Search, 
  ShieldAlert, 
  ShieldCheck, 
  Tag 
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';

type IocType = 'all' | 'url' | 'domain' | 'ip' | 'hash';
type VerdictFilter = 'all' | 'malicious' | 'suspicious' | 'benign';

interface IndicatorItem {
  id: string;
  type: 'url' | 'domain' | 'ip' | 'hash';
  value: string;
  verdict: 'malicious' | 'suspicious' | 'benign';
  confidence: number;
  tags: string[];
  investigationId: string;
  investigationSubject: string;
  firstSeen: string;
  source: string;
}

const defaultIndicators: IndicatorItem[] = [
  {
    id: 'ioc-1',
    type: 'url',
    value: 'https://security-verify.corp-m365-login.net/auth/portal/v2?session=928a',
    verdict: 'malicious',
    confidence: 98,
    tags: ['Credential Harvester', 'Lookalike M365', 'PhishKit:Tycoon'],
    investigationId: 'inv-1',
    investigationSubject: 'Urgent: Password Expiry Notification - Action Required',
    firstSeen: '10 mins ago',
    source: 'Email Body Extraction',
  },
  {
    id: 'ioc-2',
    type: 'domain',
    value: 'corp-m365-login.net',
    verdict: 'malicious',
    confidence: 96,
    tags: ['Typosquatted Domain', 'Newly Registered Domain (NRD)'],
    investigationId: 'inv-1',
    investigationSubject: 'Urgent: Password Expiry Notification - Action Required',
    firstSeen: '10 mins ago',
    source: 'DNS / WHOIS Heuristics',
  },
  {
    id: 'ioc-3',
    type: 'ip',
    value: '198.51.100.42',
    verdict: 'malicious',
    confidence: 94,
    tags: ['Bulletproof Hoster', 'Fast-flux C2', 'AS4832'],
    investigationId: 'inv-1',
    investigationSubject: 'Urgent: Password Expiry Notification - Action Required',
    firstSeen: '10 mins ago',
    source: 'Relay Hop Header Analysis',
  },
  {
    id: 'ioc-4',
    type: 'hash',
    value: '8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4',
    verdict: 'malicious',
    confidence: 99,
    tags: ['AgentTesla Dropper', 'Weaponized ISO Payload', 'Trojan.Win32.Tesla'],
    investigationId: 'inv-4',
    investigationSubject: 'Invoice_2026_0492_OVERDUE.iso',
    firstSeen: '1 hour ago',
    source: 'MIME Attachment Parsing',
  },
  {
    id: 'ioc-5',
    type: 'url',
    value: 'http://billing-quickupdate.azurewebsites.net/re-auth',
    verdict: 'suspicious',
    confidence: 76,
    tags: ['Legitimate Cloud Abuse', 'Unverified Redirect'],
    investigationId: 'inv-2',
    investigationSubject: 'Shared Document: Q2 Strategic Roadmap.pdf',
    firstSeen: '3 hours ago',
    source: 'HTML Anchor Link Scan',
  },
  {
    id: 'ioc-6',
    type: 'domain',
    value: 'billing-quickupdate.azurewebsites.net',
    verdict: 'suspicious',
    confidence: 72,
    tags: ['Subdomain Takeover Risk', 'AppService Free Tier'],
    investigationId: 'inv-2',
    investigationSubject: 'Shared Document: Q2 Strategic Roadmap.pdf',
    firstSeen: '3 hours ago',
    source: 'DNS Inspection',
  },
  {
    id: 'ioc-7',
    type: 'ip',
    value: '203.0.113.19',
    verdict: 'suspicious',
    confidence: 68,
    tags: ['Proxy / VPN Egress', 'Spamhaus Zen Listed'],
    investigationId: 'inv-2',
    investigationSubject: 'Shared Document: Q2 Strategic Roadmap.pdf',
    firstSeen: '3 hours ago',
    source: 'Received Header SPF Test',
  },
  {
    id: 'ioc-8',
    type: 'hash',
    value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    verdict: 'benign',
    confidence: 10,
    tags: ['Empty Payload', 'Null Hash'],
    investigationId: 'inv-5',
    investigationSubject: 'Weekly Security Digest & Release Notes',
    firstSeen: '5 hours ago',
    source: 'Attachment SHA-256',
  },
  {
    id: 'ioc-9',
    type: 'domain',
    value: 'updates.security-advisory.com',
    verdict: 'benign',
    confidence: 5,
    tags: ['Known Good TLS Cert', 'High Alexa Rank', 'DMARC Enforced'],
    investigationId: 'inv-5',
    investigationSubject: 'Weekly Security Digest & Release Notes',
    firstSeen: '5 hours ago',
    source: 'DKIM d= parameter',
  },
];

export default function IndicatorsPage() {
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<IocType>('all');
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const { data: invData } = useInvestigations({ pageSize: 20 });

  const filteredIndicators = useMemo(() => {
    return defaultIndicators.filter((ioc) => {
      // Type filter
      if (typeFilter !== 'all' && ioc.type !== typeFilter) return false;
      // Verdict filter
      if (verdictFilter !== 'all' && ioc.verdict !== verdictFilter) return false;
      // Search query
      if (searchQuery.trim()) {
        const query = searchQuery.toLowerCase().trim();
        const matchesValue = ioc.value.toLowerCase().includes(query);
        const matchesTags = ioc.tags.some((t) => t.toLowerCase().includes(query));
        const matchesSubject = ioc.investigationSubject.toLowerCase().includes(query);
        return matchesValue || matchesTags || matchesSubject;
      }
      return true;
    });
  }, [typeFilter, verdictFilter, searchQuery]);

  const stats = useMemo(() => {
    const total = defaultIndicators.length;
    const malicious = defaultIndicators.filter((i) => i.verdict === 'malicious').length;
    const urls = defaultIndicators.filter((i) => i.type === 'url').length;
    const hashes = defaultIndicators.filter((i) => i.type === 'hash').length;
    return { total, malicious, urls, hashes };
  }, []);

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleExportCSV = () => {
    const headers = ['Type,Observable,Verdict,Confidence,Tags,Investigation,FirstSeen\n'];
    const rows = filteredIndicators.map(
      (i) => `"${i.type}","${i.value}","${i.verdict}",${i.confidence},"${i.tags.join('; ')}","${i.investigationSubject}","${i.firstSeen}"`
    );
    const blob = new Blob([...headers, rows.join('\n')], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-indicators-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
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

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-4 md:px-8 py-8 space-y-7">
        {/* Header */}
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-border-default pb-6">
          <div>
            <div className="flex items-center gap-2">
              <span className="eyebrow text-accent-cyan font-mono text-xs">Threat Intelligence</span>
              <span className="text-text-muted">•</span>
              <span className="text-xs text-text-muted font-mono">IOC Repository</span>
            </div>
            <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-text-primary mt-1">
              Indicators of Compromise (IOCs)
            </h1>
            <p className="text-sm text-text-secondary mt-1">
              Observable forensics extracted from investigated emails: malicious URLs, lookalike domains, C2 IP nodes, and payloads.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={handleExportCSV}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-accent-cyan/15 border border-accent-cyan/30 hover:bg-accent-cyan/25 text-accent-cyan text-xs font-semibold transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV (STIX)</span>
            </button>
          </div>
        </div>

        {/* Top Summary Metrics */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="hud-card p-4 rounded-lg border border-border-default space-y-1">
            <span className="text-text-muted text-[11px] font-mono">01 // TOTAL OBSERVED</span>
            <div className="text-2xl font-bold font-mono text-text-primary">{stats.total}</div>
            <p className="text-[11px] text-text-muted font-mono">Correlated across case logs</p>
          </div>
          <div className="hud-card p-4 rounded-lg border border-border-default space-y-1">
            <span className="text-text-muted text-[11px] font-mono">02 // MALICIOUS IOCS</span>
            <div className="text-2xl font-bold font-mono text-red-400">{stats.malicious}</div>
            <p className="text-[11px] text-text-muted font-mono">Active malicious telemetry</p>
          </div>
          <div className="hud-card p-4 rounded-lg border border-border-default space-y-1">
            <span className="text-text-muted text-[11px] font-mono">03 // HARVESTER URLS</span>
            <div className="text-2xl font-bold font-mono text-blue-400">{stats.urls}</div>
            <p className="text-[11px] text-text-muted font-mono">Credential drop targets</p>
          </div>
          <div className="hud-card p-4 rounded-lg border border-border-default space-y-1">
            <span className="text-text-muted text-[11px] font-mono">04 // PAYLOAD HASHES</span>
            <div className="text-2xl font-bold font-mono text-purple-400">{stats.hashes}</div>
            <p className="text-[11px] text-text-muted font-mono">SHA-256 binary fingerprints</p>
          </div>
        </div>

        {/* Filter & Search Bar */}
        <div className="hud-card p-3.5 rounded-lg border border-border-default space-y-3">
          <div className="flex flex-col md:flex-row gap-3">
            {/* Search Input */}
            <div className="relative flex-1">
              <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-text-muted" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search IOC by value, malware family tag, or target subject..."
                className="w-full pl-10 pr-4 py-1.5 rounded-md bg-bg-secondary border border-border-default text-text-primary text-xs focus:outline-none focus:ring-1 focus:ring-accent-cyan placeholder:text-text-muted font-mono"
              />
              {searchQuery && (
                <button
                  onClick={() => setSearchQuery('')}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-xs text-text-muted hover:text-text-primary font-mono"
                >
                  Clear
                </button>
              )}
            </div>

            {/* Type Filters */}
            <div className="flex flex-wrap items-center gap-1.5">
              {(['all', 'url', 'domain', 'ip', 'hash'] as IocType[]).map((type) => (
                <button
                  key={type}
                  onClick={() => setTypeFilter(type)}
                  className={`px-2.5 py-1 rounded text-xs font-mono font-medium transition-colors ${
                    typeFilter === type
                      ? 'bg-accent-cyan/15 text-accent-cyan border border-accent-cyan/30'
                      : 'bg-bg-secondary text-text-muted hover:text-text-primary border border-border-default'
                  }`}
                >
                  {type === 'all' ? 'ALL' : type.toUpperCase()}
                </button>
              ))}
            </div>

            {/* Verdict Filters */}
            <div className="flex items-center gap-1.5">
              {(['all', 'malicious', 'suspicious', 'benign'] as VerdictFilter[]).map((v) => (
                <button
                  key={v}
                  onClick={() => setVerdictFilter(v)}
                  className={`px-2.5 py-1 rounded text-xs font-mono uppercase transition-colors ${
                    verdictFilter === v
                      ? 'bg-bg-tertiary text-text-primary border border-text-secondary'
                      : 'text-text-muted hover:text-text-primary'
                  }`}
                >
                  {v}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Indicators Roster Table */}
        <div className="hud-card rounded-lg border border-border-default overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border-default bg-bg-secondary/60 text-text-muted font-mono uppercase text-[11px]">
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">Observable Value</th>
                  <th className="py-3 px-4">Verdict</th>
                  <th className="py-3 px-4">Confidence</th>
                  <th className="py-3 px-4">Contextual Tags</th>
                  <th className="py-3 px-4">Associated Case</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-default/50 font-sans">
                {filteredIndicators.map((ioc) => (
                  <tr key={ioc.id} className="hover:bg-bg-tertiary/40 transition-colors">
                    {/* Type */}
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1.5 font-mono text-[11px]">
                        {renderTypeIcon(ioc.type)}
                        <span className="uppercase text-text-secondary font-medium">{ioc.type}</span>
                      </div>
                    </td>

                    {/* Value */}
                    <td className="py-3 px-4 font-mono text-[11px] text-text-primary max-w-xs md:max-w-md truncate">
                      <span title={ioc.value} className="select-all">
                        {ioc.value}
                      </span>
                    </td>

                    {/* Verdict */}
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase font-semibold ${
                        ioc.verdict === 'malicious'
                          ? 'bg-red-500/15 text-red-400 border border-red-500/30'
                          : ioc.verdict === 'suspicious'
                          ? 'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                          : 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                      }`}>
                        {ioc.verdict}
                      </span>
                    </td>

                    {/* Confidence */}
                    <td className="py-3 px-4 whitespace-nowrap font-mono text-xs">
                      <div className="flex items-center gap-2">
                        <span>{ioc.confidence}%</span>
                        <div className="w-12 h-1.5 rounded-full bg-bg-tertiary overflow-hidden hidden sm:block">
                          <div
                            className={`h-full ${
                              ioc.confidence > 80 ? 'bg-red-400' : ioc.confidence > 50 ? 'bg-amber-400' : 'bg-emerald-400'
                            }`}
                            style={{ width: `${ioc.confidence}%` }}
                          />
                        </div>
                      </div>
                    </td>

                    {/* Tags */}
                    <td className="py-3 px-4">
                      <div className="flex flex-wrap gap-1 max-w-xs">
                        {ioc.tags.map((tag) => (
                          <span
                            key={tag}
                            className="text-[10px] px-1.5 py-0.5 rounded bg-bg-tertiary text-text-muted border border-border-default/60 whitespace-nowrap"
                          >
                            {tag}
                          </span>
                        ))}
                      </div>
                    </td>

                    {/* Associated Case */}
                    <td className="py-3 px-4 text-text-secondary text-xs max-w-[200px] truncate">
                      <span title={ioc.investigationSubject}>
                        {ioc.investigationSubject}
                      </span>
                    </td>

                    {/* Action buttons */}
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          onClick={() => handleCopy(ioc.id, ioc.value)}
                          title="Copy IOC value"
                          className="p-1.5 rounded-lg border border-border-default hover:bg-bg-tertiary text-text-muted hover:text-text-primary transition-colors"
                        >
                          {copiedId === ioc.id ? (
                            <Check className="w-3.5 h-3.5 text-accent-green" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                        <Link
                          href={`/investigations/${ioc.investigationId}/overview`}
                          title="Open investigation overview"
                          className="p-1.5 rounded-lg border border-border-default hover:bg-bg-tertiary text-text-muted hover:text-accent-cyan transition-colors"
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                        </Link>
                      </div>
                    </td>
                  </tr>
                ))}

                {filteredIndicators.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-12 text-center text-text-muted text-xs">
                      No indicators match the selected type or query filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="px-4 py-3 border-t border-border-default bg-bg-secondary/40 flex items-center justify-between text-xs text-text-muted">
            <span>Showing {filteredIndicators.length} of {defaultIndicators.length} indicators</span>
            <span className="font-mono text-[11px]">Source: Sentinel ML Feature Extractor &amp; Artifact Graph</span>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
