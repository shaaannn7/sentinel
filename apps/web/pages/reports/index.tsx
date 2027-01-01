import React, { useMemo, useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { useRouter } from 'next/router';
import {
  Calendar,
  Download,
  ExternalLink,
  Eye,
  FileBarChart,
  FileUp,
  Printer,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import ErrorState from '../../src/components/ErrorState';
import { Banner } from '../../src/components/ui/Banner';
import { Card } from '../../src/components/ui/Card';
import { Chip, type ChipTone } from '../../src/components/ui/Chip';
import { Dialog } from '../../src/components/ui/Dialog';
import { Menu } from '../../src/components/ui/Menu';
import { Page } from '../../src/components/ui/Page';
import { RelativeTime } from '../../src/components/ui/RelativeTime';
import { ScoreBar } from '../../src/components/ui/ScoreBar';
import { SkeletonRows, SkeletonText } from '../../src/components/ui/Skeleton';
import { useToast } from '../../src/components/ui/Toast';
import { VerdictBadge } from '../../src/components/ui/VerdictBadge';
import { ApiError, api } from '../../src/lib/api/client';
import type { InvestigationSummary } from '../../src/lib/api/types';
import { useAuth } from '../../src/lib/auth/AuthContext';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';
import { defangObservable, downloadTextFile } from '../../src/lib/utils/security';

interface StructuredReportPreview {
  investigation_id?: string;
  external_id?: string;
  subject?: string;
  sender?: string;
  verdict?: string;
  risk_score?: number;
  confidence?: number;
  confidence_level?: string;
  summary?: string;
  created_at?: string;
  findings?: Array<{ rule_id?: string; title?: string; severity?: string; points?: number }>;
  indicators?: Array<{ type?: string; value?: string; threat_verdict?: string }>;
  recommendations?: string[];
  [key: string]: unknown;
}

function readQueryString(val: string | string[] | undefined): string {
  return typeof val === 'string' ? val : Array.isArray(val) && val[0] ? val[0] : '';
}

function toneForStatus(status: string): ChipTone {
  if (status === 'completed') return 'pass';
  if (status === 'failed') return 'fail';
  if (status === 'queued' || status === 'processing') return 'info';
  return 'warning';
}

export default function SecurityReportsPage() {
  const router = useRouter();
  const { hasPermission, tenantLabel } = useAuth();
  const { pushToast } = useToast();
  const canCreate = hasPermission('investigations:create');

  const urlQ = readQueryString(router.query.q);
  const urlVerdict = readQueryString(router.query.verdict).toLowerCase() || 'ALL';
  const urlStart = readQueryString(router.query.startDate);
  const urlEnd = readQueryString(router.query.endDate);
  const urlKey = `${urlQ}|${urlVerdict}|${urlStart}|${urlEnd}`;

  const [draft, setDraft] = useState<{
    baseUrlKey: string;
    q: string;
    verdict: string;
    startDate: string;
    endDate: string;
  } | null>(null);
  const activeDraft = draft && draft.baseUrlKey === urlKey ? draft : null;

  const searchQuery = activeDraft ? activeDraft.q : urlQ;
  const verdictFilter = activeDraft ? activeDraft.verdict : urlVerdict;
  const startDate = activeDraft ? activeDraft.startDate : urlStart;
  const endDate = activeDraft ? activeDraft.endDate : urlEnd;

  const [previewTarget, setPreviewTarget] = useState<InvestigationSummary | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewData, setPreviewData] = useState<StructuredReportPreview | null>(null);
  const [exportErr, setExportErr] = useState<string | null>(null);

  const applyFilterPatch = (
    patch: Partial<{ q: string; verdict: string; startDate: string; endDate: string }>,
  ) => {
    const nextQ = patch.q ?? searchQuery;
    const nextVerdict = patch.verdict ?? verdictFilter;
    const nextStart = patch.startDate ?? startDate;
    const nextEnd = patch.endDate ?? endDate;
    setDraft({
      baseUrlKey: urlKey,
      q: nextQ,
      verdict: nextVerdict,
      startDate: nextStart,
      endDate: nextEnd,
    });
    if (!router.isReady) return;
    const query: Record<string, string> = {};
    if (nextQ.trim()) query.q = nextQ.trim();
    if (nextVerdict !== 'ALL') query.verdict = nextVerdict;
    if (nextStart) query.startDate = nextStart;
    if (nextEnd) query.endDate = nextEnd;
    void router.replace({ pathname: '/reports', query }, undefined, { shallow: true });
  };

  const apiStartDate = startDate ? `${startDate}T00:00:00Z` : undefined;
  const apiEndDate = endDate ? `${endDate}T23:59:59.999Z` : undefined;

  const { data, isLoading, error, refetch, isRefetching } = useInvestigations({
    pageSize: 100,
    verdict: verdictFilter !== 'ALL' ? verdictFilter : undefined,
    startDate: apiStartDate,
    endDate: apiEndDate,
    sortBy: 'created_at',
    sortOrder: 'desc',
  });

  const allCases = useMemo(() => data?.investigations || [], [data?.investigations]);

  const filteredReports = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return allCases;
    return allCases.filter(
      (inv) =>
        inv.externalId.toLowerCase().includes(q) ||
        inv.subject.toLowerCase().includes(q) ||
        inv.sender.toLowerCase().includes(q) ||
        (inv.summary || '').toLowerCase().includes(q),
    );
  }, [allCases, searchQuery]);

  const threatCount = useMemo(
    () =>
      filteredReports.filter((i) => i.verdict === 'malicious' || i.verdict === 'phishing').length,
    [filteredReports],
  );

  const avgScore = useMemo(() => {
    if (filteredReports.length === 0) return null;
    const sum = filteredReports.reduce((acc, inv) => acc + inv.riskScore, 0);
    return Math.round(sum / filteredReports.length);
  }, [filteredReports]);

  const hasFilters = Boolean(
    searchQuery.trim() || verdictFilter !== 'ALL' || startDate || endDate,
  );

  const clearAllFilters = () => {
    applyFilterPatch({ q: '', verdict: 'ALL', startDate: '', endDate: '' });
  };

  const handleOpenPreview = async (inv: InvestigationSummary) => {
    setPreviewTarget(inv);
    setPreviewLoading(true);
    setPreviewError(null);
    setPreviewData(null);
    try {
      const raw = await api.investigations.report(inv.id, 'json');
      if (typeof raw === 'string') {
        try {
          setPreviewData(JSON.parse(raw) as StructuredReportPreview);
        } catch {
          setPreviewData({ summary: raw });
        }
      } else if (raw && typeof raw === 'object') {
        setPreviewData(raw as StructuredReportPreview);
      } else {
        setPreviewData({});
      }
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : 'Unable to load case report preview');
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleDownloadCaseReport = async (inv: InvestigationSummary, format: 'json' | 'html') => {
    setExportErr(null);
    try {
      const res = await api.investigations.report(inv.id, format);
      const body = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
      downloadTextFile(
        `${inv.externalId}_report.${format}`,
        body,
        format === 'json' ? 'application/json' : 'text/html',
      );
      pushToast({
        tone: 'success',
        title: `Exported ${inv.externalId} (${format.toUpperCase()})`,
      });
    } catch (err) {
      setExportErr(err instanceof Error ? err.message : 'Failed to export report');
    }
  };

  const handleDownloadCaseBundle = async (
    inv: InvestigationSummary,
    format: 'stix' | 'cef' | 'jsonl',
  ) => {
    setExportErr(null);
    try {
      const res = await api.investigations.exportBundle(inv.id, format);
      const body = typeof res === 'string' ? res : JSON.stringify(res, null, 2);
      const ext = format === 'stix' ? 'stix.json' : format;
      downloadTextFile(
        `${inv.externalId}_bundle.${ext}`,
        body,
        format === 'stix' ? 'application/json' : 'text/plain',
      );
      pushToast({
        tone: 'success',
        title: `Exported ${inv.externalId} (${format.toUpperCase()} bundle)`,
      });
    } catch (err) {
      setExportErr(err instanceof Error ? err.message : 'Failed to export SIEM bundle');
    }
  };

  const handleExportDossierJson = () => {
    if (filteredReports.length === 0) return;
    const payload = {
      generatedAt: new Date().toISOString(),
      workspace: tenantLabel,
      filters: {
        verdict: verdictFilter,
        startDate: startDate || null,
        endDate: endDate || null,
        search: searchQuery.trim() || null,
      },
      summary: {
        totalReports: filteredReports.length,
        maliciousOrPhishing: threatCount,
        averageRiskScore: avgScore,
      },
      reports: filteredReports.map((inv) => ({
        id: inv.id,
        externalId: inv.externalId,
        subject: inv.subject,
        senderDefanged: defangObservable(inv.sender, 'email'),
        verdict: inv.verdict,
        riskScore: inv.riskScore,
        confidence: inv.confidence,
        status: inv.status,
        summary: inv.summary,
        createdAt: inv.createdAt,
      })),
    };
    downloadTextFile(
      `sentinel-reports-dossier-${new Date().toISOString().slice(0, 10)}.json`,
      JSON.stringify(payload, null, 2),
      'application/json',
    );
    pushToast({
      tone: 'success',
      title: `Exported summary dossier (${filteredReports.length} report(s))`,
    });
  };

  const apiErr = error instanceof ApiError ? error : null;
  const dateWindowLabel =
    startDate || endDate ? `${startDate || 'Start'} → ${endDate || 'Today'}` : 'All dates';

  return (
    <AppShell routeLabel="Security Reports">
      <Head>
        <title>Security Reports — SENTINEL</title>
      </Head>

      <Page.Frame>
        <Page.Header
          title="Security Reports"
          description="Browse generated investigation reports with inline JSON preview, date range filtering, and SIEM/executive exports."
          actions={
            <div className="flex flex-wrap items-center gap-2 no-print">
              <button
                type="button"
                onClick={() => void refetch()}
                disabled={isLoading || isRefetching}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${isRefetching ? 'motion-safe:animate-spin text-accent' : ''}`}
                  aria-hidden="true"
                />
                <span>Refresh</span>
              </button>
              <button
                type="button"
                onClick={() => window.print()}
                disabled={filteredReports.length === 0}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors disabled:opacity-50"
              >
                <Printer className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Print / PDF</span>
              </button>
              <button
                type="button"
                onClick={handleExportDossierJson}
                disabled={filteredReports.length === 0}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-xs font-semibold hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Export summary JSON</span>
              </button>
            </div>
          }
        />

        {exportErr && (
          <Banner tone="error" title="Report export failed">
            {exportErr}
          </Banner>
        )}

        {/* Executive Summary Strip */}
        <section aria-label="Report summary metrics" className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <Card>
            <Card.Body className="px-4 py-3 space-y-1">
              <p className="text-xs font-medium text-ink-muted">Matching reports</p>
              <p className="text-xl font-semibold text-ink-primary tabular-nums">
                {filteredReports.length}
              </p>
            </Card.Body>
          </Card>
          <Card>
            <Card.Body className="px-4 py-3 space-y-1">
              <p className="text-xs font-medium text-ink-muted">Malicious or phishing</p>
              <p className="text-xl font-semibold text-verdict-malicious-fg tabular-nums">
                {threatCount}
              </p>
            </Card.Body>
          </Card>
          <Card>
            <Card.Body className="px-4 py-3 space-y-1">
              <p className="text-xs font-medium text-ink-muted">Average risk score</p>
              <p className="text-xl font-semibold text-ink-primary tabular-nums">
                {avgScore !== null ? `${avgScore} / 100` : 'No cases yet'}
              </p>
            </Card.Body>
          </Card>
          <Card>
            <Card.Body className="px-4 py-3 space-y-1">
              <p className="text-xs font-medium text-ink-muted">Date window</p>
              <p className="text-sm font-semibold text-ink-primary truncate" title={dateWindowLabel}>
                {dateWindowLabel}
              </p>
            </Card.Body>
          </Card>
        </section>

        {/* Date, Verdict & Search Toolbar */}
        <Card className="no-print">
          <Card.Body className="p-3 sm:p-4 flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[200px] space-y-1">
              <label htmlFor="report-search" className="block text-xs font-medium text-ink-muted">
                Search cases
              </label>
              <div className="relative">
                <Search
                  className="w-4 h-4 text-ink-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden="true"
                />
                <input
                  id="report-search"
                  type="search"
                  value={searchQuery}
                  onChange={(e) => applyFilterPatch({ q: e.target.value })}
                  placeholder="Case ID, subject, sender, or summary..."
                  className="w-full min-h-[38px] pl-9 pr-8 py-1.5 rounded-md border border-line-control bg-surface-inset text-sm text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => applyFilterPatch({ q: '' })}
                    aria-label="Clear report search"
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-ink-muted hover:text-ink-primary p-1 rounded"
                  >
                    <X className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="report-verdict" className="block text-xs font-medium text-ink-muted">
                Verdict
              </label>
              <select
                id="report-verdict"
                value={verdictFilter}
                onChange={(e) => applyFilterPatch({ verdict: e.target.value })}
                className="min-h-[38px] px-2.5 py-1.5 rounded-md border border-line-control bg-surface-inset text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
              >
                <option value="ALL">All Verdicts</option>
                <option value="malicious">Malicious</option>
                <option value="phishing">Phishing</option>
                <option value="suspicious">Suspicious</option>
                <option value="benign">Benign</option>
              </select>
            </div>

            <div className="space-y-1">
              <label
                htmlFor="report-start-date"
                className="inline-flex items-center gap-1 text-xs font-medium text-ink-muted"
              >
                <Calendar className="w-3.5 h-3.5" aria-hidden="true" />
                <span>From date</span>
              </label>
              <input
                id="report-start-date"
                type="date"
                value={startDate}
                onChange={(e) => applyFilterPatch({ startDate: e.target.value })}
                className="block min-h-[38px] px-2.5 py-1.5 rounded-md border border-line-control bg-surface-inset text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
              />
            </div>

            <div className="space-y-1">
              <label
                htmlFor="report-end-date"
                className="inline-flex items-center gap-1 text-xs font-medium text-ink-muted"
              >
                <Calendar className="w-3.5 h-3.5" aria-hidden="true" />
                <span>To date</span>
              </label>
              <input
                id="report-end-date"
                type="date"
                value={endDate}
                onChange={(e) => applyFilterPatch({ endDate: e.target.value })}
                className="block min-h-[38px] px-2.5 py-1.5 rounded-md border border-line-control bg-surface-inset text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
              />
            </div>

            {hasFilters && (
              <button
                type="button"
                onClick={clearAllFilters}
                className="min-h-[38px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
              >
                Clear filters
              </button>
            )}
          </Card.Body>
        </Card>

        <Page.Body>
          {error ? (
            <Card>
              <ErrorState
                title="Unable to load Security Reports"
                message={error.message}
                code={apiErr?.code}
                requestId={apiErr?.requestId}
                onRetry={() => void refetch()}
              />
            </Card>
          ) : isLoading ? (
            <Card>
              <Card.Body>
                <SkeletonRows rows={6} />
              </Card.Body>
            </Card>
          ) : allCases.length === 0 && !hasFilters ? (
            <Card>
              <Card.Body className="p-8 sm:p-10 text-center space-y-4">
                <div className="w-11 h-11 rounded-lg bg-accent/15 border border-accent/30 text-accent flex items-center justify-center mx-auto">
                  <FileBarChart className="w-5 h-5" aria-hidden="true" />
                </div>
                <div className="max-w-md mx-auto space-y-1.5">
                  <h2 className="text-lg font-semibold text-ink-primary">
                    No security reports generated yet
                  </h2>
                  <p className="text-sm text-ink-secondary">
                    Every completed email investigation automatically produces a structured report you can preview inline or export as JSON, HTML, STIX 2.1, CEF, or JSONL.
                  </p>
                </div>
                {canCreate && (
                  <div className="pt-1">
                    <Link
                      href="/investigations/new"
                      className="inline-flex items-center gap-2 min-h-[38px] px-4 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-sm font-semibold hover:bg-accent-fill-hover transition-colors"
                    >
                      <FileUp className="w-4 h-4" aria-hidden="true" />
                      <span>Upload email to generate first report</span>
                    </Link>
                  </div>
                )}
              </Card.Body>
            </Card>
          ) : filteredReports.length === 0 ? (
            <Card>
              <Card.Body className="p-8 text-center space-y-3">
                <p className="text-sm font-medium text-ink-primary">
                  No reports match this date range or verdict filter
                </p>
                <p className="text-xs text-ink-muted">
                  Adjust your date bounds, verdict selection, or search query to inspect generated reports.
                </p>
                <div>
                  <button
                    type="button"
                    onClick={clearAllFilters}
                    className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary hover:bg-surface-raised transition-colors"
                  >
                    Clear all filters
                  </button>
                </div>
              </Card.Body>
            </Card>
          ) : (
            <Card>
              {/* Desktop & Tablet Table */}
              <div className="hidden md:block overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                    <tr>
                      <th scope="col" className="px-4 py-3">Case / Subject</th>
                      <th scope="col" className="px-4 py-3">Classification</th>
                      <th scope="col" className="px-4 py-3">Risk Score</th>
                      <th scope="col" className="px-4 py-3">Status</th>
                      <th scope="col" className="px-4 py-3">Generated</th>
                      <th scope="col" className="px-4 py-3 text-right no-print">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line-subtle">
                    {filteredReports.map((inv) => (
                      <tr key={inv.id} className="hover:bg-surface-elevated/40 transition-colors">
                        <td className="px-4 py-3 max-w-[320px]">
                          <div className="space-y-0.5 min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-xs text-ink-muted">{inv.externalId}</span>
                            </div>
                            <Link
                              href={`/investigations/${inv.id}/report`}
                              className="block font-medium text-sm text-ink-primary hover:text-accent truncate"
                            >
                              {inv.subject}
                            </Link>
                            <p className="font-mono text-xs text-ink-muted truncate">
                              {defangObservable(inv.sender, 'email')}
                            </p>
                          </div>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <VerdictBadge verdict={inv.verdict} size="sm" />
                        </td>
                        <td className="px-4 py-3 min-w-[150px]">
                          <ScoreBar score={inv.riskScore} verdict={inv.verdict} />
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <Chip label={inv.status} tone={toneForStatus(inv.status)} />
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <RelativeTime iso={inv.createdAt} className="text-xs text-ink-muted" />
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap no-print">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              onClick={() => void handleOpenPreview(inv)}
                              className="inline-flex items-center gap-1 min-h-[32px] px-2.5 py-1 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-primary hover:bg-surface-elevated transition-colors"
                            >
                              <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Preview</span>
                            </button>

                            <Menu>
                              <Menu.Trigger className="text-xs min-h-[32px] px-2.5">
                                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>Export</span>
                              </Menu.Trigger>
                              <Menu.Content align="right">
                                <Menu.Item onSelect={() => void handleDownloadCaseReport(inv, 'json')}>
                                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                                  <span>JSON Report</span>
                                </Menu.Item>
                                <Menu.Item onSelect={() => void handleDownloadCaseReport(inv, 'html')}>
                                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                                  <span>HTML Report</span>
                                </Menu.Item>
                                <Menu.Separator />
                                <Menu.Item onSelect={() => void handleDownloadCaseBundle(inv, 'stix')}>
                                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                                  <span>STIX 2.1 Bundle</span>
                                </Menu.Item>
                                <Menu.Item onSelect={() => void handleDownloadCaseBundle(inv, 'cef')}>
                                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                                  <span>CEF Events</span>
                                </Menu.Item>
                                <Menu.Item onSelect={() => void handleDownloadCaseBundle(inv, 'jsonl')}>
                                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                                  <span>JSONL Events</span>
                                </Menu.Item>
                              </Menu.Content>
                            </Menu>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Mobile Stacked List */}
              <div className="md:hidden divide-y divide-line-subtle">
                {filteredReports.map((inv) => (
                  <div key={inv.id} className="p-4 space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <VerdictBadge verdict={inv.verdict} size="sm" />
                      <RelativeTime iso={inv.createdAt} className="text-xs text-ink-muted" />
                    </div>
                    <div className="space-y-1">
                      <p className="font-mono text-xs text-ink-muted">{inv.externalId}</p>
                      <Link
                        href={`/investigations/${inv.id}/report`}
                        className="block text-sm font-semibold text-ink-primary hover:text-accent"
                      >
                        {inv.subject}
                      </Link>
                      <p className="font-mono text-xs text-ink-muted truncate">
                        {defangObservable(inv.sender, 'email')}
                      </p>
                    </div>
                    <ScoreBar score={inv.riskScore} verdict={inv.verdict} />
                    <div className="flex flex-wrap items-center gap-2 no-print">
                      <button
                        type="button"
                        onClick={() => void handleOpenPreview(inv)}
                        className="inline-flex items-center gap-1 min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-primary"
                      >
                        <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Preview</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDownloadCaseReport(inv, 'json')}
                        className="inline-flex items-center gap-1 min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-primary"
                      >
                        <Download className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>JSON</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDownloadCaseBundle(inv, 'stix')}
                        className="inline-flex items-center gap-1 min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-primary"
                      >
                        <Download className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>STIX</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          )}
        </Page.Body>

        {/* Inline Report Preview Modal */}
        <Dialog
          open={Boolean(previewTarget)}
          onOpenChange={(open) => {
            if (!open) setPreviewTarget(null);
          }}
        >
          <Dialog.Content className="max-w-2xl">
            {previewTarget && (
              <>
                <Dialog.Header>
                  <Dialog.Title>
                    Report preview — {previewTarget.externalId}
                  </Dialog.Title>
                  <Dialog.Description>{previewTarget.subject}</Dialog.Description>
                </Dialog.Header>

                <div className="space-y-4 max-h-[60vh] overflow-y-auto pr-1 text-xs">
                  {previewLoading ? (
                    <SkeletonText lines={5} />
                  ) : previewError ? (
                    <Banner tone="error" title="Preview unavailable">
                      {previewError}
                    </Banner>
                  ) : (
                    <>
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line-subtle bg-surface-inset p-3">
                        <VerdictBadge
                          verdict={String(previewData?.verdict || previewTarget.verdict)}
                          size="sm"
                        />
                        <span className="font-mono font-semibold text-ink-primary tabular-nums">
                          Score:{' '}
                          {typeof previewData?.risk_score === 'number'
                            ? previewData.risk_score
                            : previewTarget.riskScore}
                          /100
                        </span>
                      </div>

                      <div className="space-y-1">
                        <h3 className="text-xs font-semibold text-ink-primary">Executive summary</h3>
                        <p className="text-sm text-ink-secondary leading-relaxed">
                          {previewData?.summary ||
                            previewTarget.summary ||
                            'No narrative summary recorded.'}
                        </p>
                      </div>

                      {Array.isArray(previewData?.findings) && previewData.findings.length > 0 && (
                        <div className="space-y-2">
                          <h3 className="text-xs font-semibold text-ink-primary">
                            Rule findings ({previewData.findings.length})
                          </h3>
                          <ul className="space-y-1.5">
                            {previewData.findings.slice(0, 6).map((finding, idx) => (
                              <li
                                key={`${finding.rule_id || idx}`}
                                className="rounded border border-line-subtle bg-surface-elevated/50 px-3 py-2 flex items-center justify-between gap-2"
                              >
                                <span className="text-ink-primary font-medium truncate">
                                  {finding.rule_id ? `${finding.rule_id}: ` : ''}
                                  {finding.title || 'Triggered detection rule'}
                                </span>
                                {typeof finding.points === 'number' && (
                                  <span className="font-mono text-ink-muted shrink-0">
                                    +{finding.points}
                                  </span>
                                )}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {Array.isArray(previewData?.indicators) &&
                        previewData.indicators.length > 0 && (
                          <div className="space-y-1.5">
                            <h3 className="text-xs font-semibold text-ink-primary">
                              Indicators in report (defanged)
                            </h3>
                            <ul className="space-y-1">
                              {previewData.indicators.slice(0, 6).map((ind, idx) => (
                                <li
                                  key={idx}
                                  className="font-mono text-xs text-ink-secondary break-all"
                                >
                                  [{ind.type || 'IOC'}]{' '}
                                  {defangObservable(ind.value || '', 'auto')}
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                    </>
                  )}
                </div>

                <Dialog.Footer>
                  <Link
                    href={`/investigations/${previewTarget.id}/report`}
                    className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary hover:bg-surface-raised transition-colors"
                  >
                    <span>Open full dossier</span>
                    <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                  </Link>
                  <button
                    type="button"
                    onClick={() => void handleDownloadCaseReport(previewTarget, 'html')}
                    className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary hover:bg-surface-raised transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>HTML</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDownloadCaseReport(previewTarget, 'json')}
                    className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-xs font-semibold hover:bg-accent-fill-hover transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Download JSON</span>
                  </button>
                </Dialog.Footer>
              </>
            )}
          </Dialog.Content>
        </Dialog>
      </Page.Frame>
    </AppShell>
  );
}
