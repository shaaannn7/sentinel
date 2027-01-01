import React, { useMemo, useState } from 'react';
import Head from 'next/head';
import dynamic from 'next/dynamic';
import {
  Activity,
  AlertTriangle,
  Brain,
  ChevronDown,
  Database,
  RefreshCw,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import ErrorState from '../../src/components/ErrorState';
import { ForbiddenShell } from '../../src/components/navigation/ForbiddenShell';
import { Banner } from '../../src/components/ui/Banner';
import { Card } from '../../src/components/ui/Card';
import { Chip, type ChipTone } from '../../src/components/ui/Chip';
import { CopyButton } from '../../src/components/ui/CopyButton';
import { Dialog } from '../../src/components/ui/Dialog';
import { KeyValueList } from '../../src/components/ui/KeyValueList';
import { Page } from '../../src/components/ui/Page';
import { RelativeTime } from '../../src/components/ui/RelativeTime';
import { Skeleton, SkeletonText } from '../../src/components/ui/Skeleton';
import { useToast } from '../../src/components/ui/Toast';
import { Tooltip } from '../../src/components/ui/Tooltip';
import type { EnsembleWeightRow, PerClassChartRow } from '../../src/components/brain/BrainCharts';
import { ApiError } from '../../src/lib/api/client';
import { useAuth } from '../../src/lib/auth/AuthContext';
import { useBrainDrift, useBrainRetrain, useBrainStatus } from '../../src/lib/hooks/useBrain';

const PerClassMetricsChart = dynamic(
  () => import('../../src/components/brain/BrainCharts').then((m) => m.PerClassMetricsChart),
  {
    ssr: false,
    loading: () => <Skeleton className="h-[260px] w-full rounded-lg" />,
  },
);

const EnsembleWeightsChart = dynamic(
  () => import('../../src/components/brain/BrainCharts').then((m) => m.EnsembleWeightsChart),
  {
    ssr: false,
    loading: () => <Skeleton className="h-[200px] w-full rounded-lg" />,
  },
);

const DRIFT_WINDOWS = [50, 100, 250, 500] as const;

function toPct(val?: number | null): number {
  if (typeof val !== 'number' || !Number.isFinite(val)) return 0;
  return val <= 1 ? Math.round(val * 1000) / 10 : Math.round(val * 10) / 10;
}

function formatUtcTimestamp(raw?: string | null): string {
  if (!raw) return 'Date not recorded';
  const trimmed = raw.trim();
  const normalized = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(trimmed)
    ? `${trimmed.replace(' ', 'T')}Z`
    : trimmed;
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return raw;
  return date.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function psiTone(psi?: number | null, driftDetected?: boolean): { label: string; tone: ChipTone } {
  if (driftDetected) return { label: 'Drift detected', tone: 'fail' };
  if (typeof psi !== 'number' || !Number.isFinite(psi)) return { label: 'Insufficient sample', tone: 'neutral' };
  if (psi >= 0.25) return { label: 'High shift (>= 0.25)', tone: 'fail' };
  if (psi >= 0.1) return { label: 'Moderate shift (>= 0.10)', tone: 'warning' };
  return { label: 'Nominal (< 0.10)', tone: 'pass' };
}

export default function BrainAndDriftPage() {
  const { principal, hasPermission } = useAuth();
  const { pushToast } = useToast();
  const canReadBrain = hasPermission('brain:read');
  const canRetrain = hasPermission('brain:retrain');

  const [windowSize, setWindowSize] = useState<number>(100);
  const [retrainOpen, setRetrainOpen] = useState(false);

  const statusQuery = useBrainStatus({ enabled: canReadBrain });
  const driftQuery = useBrainDrift(windowSize);
  const retrainMutation = useBrainRetrain();

  const status = statusQuery.data;
  const drift = driftQuery.data;
  const metrics = status?.metrics;

  const perClass = metrics?.per_class;
  const ensembleWeights = status?.ensemble_weights;
  const thresholds = status?.thresholds;

  const perClassRows = useMemo<PerClassChartRow[]>(() => {
    if (!perClass || typeof perClass !== 'object') return [];
    return Object.entries(perClass).map(([cls, scores]) => ({
      label: cls.charAt(0).toUpperCase() + cls.slice(1).toLowerCase(),
      precision: toPct(scores?.precision),
      recall: toPct(scores?.recall),
      f1: toPct(scores?.f1),
    }));
  }, [perClass]);

  const ensembleRows = useMemo<EnsembleWeightRow[]>(() => {
    if (!ensembleWeights) return [];
    return [
      { component: 'Deterministic Rules', weightPct: toPct(ensembleWeights.deterministic_rules) },
      { component: 'ML Classifier', weightPct: toPct(ensembleWeights.ml_classifier) },
      { component: 'Threat Memory', weightPct: toPct(ensembleWeights.threat_memory) },
    ];
  }, [ensembleWeights]);

  const thresholdItems = useMemo(() => {
    if (!thresholds || typeof thresholds !== 'object') return [];
    return Object.entries(thresholds)
      .map(([key, val]) => ({
        label: key.replace(/_/g, ' '),
        rawValue: Number(val),
        displayValue: String(val),
      }))
      .sort((a, b) => a.rawValue - b.rawValue);
  }, [thresholds]);

  const handleConfirmRetrain = async () => {
    try {
      await retrainMutation.mutateAsync();
      setRetrainOpen(false);
      pushToast({
        tone: 'success',
        title: 'Classifier retraining completed',
        description: 'Reloaded model artifacts, test-set metrics, and ensemble weights.',
      });
    } catch (err) {
      pushToast({
        tone: 'error',
        title: 'Retraining failed',
        description: err instanceof Error ? err.message : 'Unable to retrain brain classifier',
      });
    }
  };

  if (!canReadBrain) {
    return (
      <ForbiddenShell
        routeLabel="Brain & Drift"
        currentRole={principal?.role || 'guest'}
        requiredRoleLabel="Viewer, Analyst, Admin, or Owner"
        requiredPermission="brain:read"
      />
    );
  }

  const isLoading = statusQuery.isLoading;
  const isRefetching = statusQuery.isRefetching || driftQuery.isRefetching;
  const statusApiErr = statusQuery.error instanceof ApiError ? statusQuery.error : null;
  const driftStatusBadge = psiTone(drift?.psi, drift?.drift_detected);

  const retrainBtn = (
    <button
      type="button"
      onClick={() => setRetrainOpen(true)}
      disabled={!canRetrain || retrainMutation.isPending}
      className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-xs font-semibold hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
    >
      <Brain className="w-3.5 h-3.5" aria-hidden="true" />
      <span>{retrainMutation.isPending ? 'Retraining…' : 'Trigger Retrain'}</span>
    </button>
  );

  return (
    <AppShell routeLabel="Brain & Drift">
      <Head>
        <title>Brain & Drift — SENTINEL</title>
      </Head>

      <Page.Frame>
        <Page.Header
          title="ML Brain & Drift Monitoring"
          description="Artifact provenance, held-out evaluation benchmarks, ensemble fusion weights, and live score-distribution drift telemetry."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1.5">
                <label htmlFor="drift-window" className="text-xs text-ink-muted whitespace-nowrap">
                  Drift window:
                </label>
                <div className="relative">
                  <select
                    id="drift-window"
                    value={windowSize}
                    onChange={(e) => setWindowSize(Number(e.target.value))}
                    className="appearance-none min-h-[36px] pl-2.5 pr-8 py-1 rounded-md border border-line-control bg-surface-inset text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
                  >
                    {DRIFT_WINDOWS.map((w) => (
                      <option key={w} value={w}>
                        Last {w} cases
                      </option>
                    ))}
                  </select>
                  <ChevronDown
                    className="w-3.5 h-3.5 text-ink-muted absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                    aria-hidden="true"
                  />
                </div>
              </div>

              <button
                type="button"
                onClick={() => {
                  void statusQuery.refetch();
                  void driftQuery.refetch();
                }}
                disabled={isLoading || isRefetching}
                className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${isRefetching ? 'motion-safe:animate-spin text-accent' : ''}`}
                  aria-hidden="true"
                />
                <span>Refresh</span>
              </button>

              {canRetrain ? (
                retrainBtn
              ) : (
                <Tooltip content="Requires Admin or Owner permission (brain:retrain)">
                  <span className="inline-flex">{retrainBtn}</span>
                </Tooltip>
              )}
            </div>
          }
        />

        <Banner tone="warning" title="Experimental ML — held-out evaluation notice">
          Experimental synthetic-trained advisory model. Measured on a test set, not a guarantee of real-world accuracy. Deterministic email authentication and rule checks remain authoritative until validated on real mail against a TF-IDF baseline.
        </Banner>

        <Page.Body>
          {statusQuery.error ? (
            <Card>
              <ErrorState
                title="ML Brain telemetry unavailable"
                message={statusQuery.error.message}
                code={statusApiErr?.code}
                requestId={statusApiErr?.requestId}
                onRetry={() => void statusQuery.refetch()}
              />
            </Card>
          ) : isLoading || !status ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                {Array.from({ length: 4 }).map((_, i) => (
                  <Card key={i}>
                    <Card.Body className="p-4 space-y-2">
                      <Skeleton className="h-3.5 w-24" />
                      <Skeleton className="h-7 w-20" />
                    </Card.Body>
                  </Card>
                ))}
              </div>
              <Card>
                <Card.Body>
                  <SkeletonText lines={5} />
                </Card.Body>
              </Card>
            </div>
          ) : (
            <>
              {/* Top Metric Strip */}
              <section aria-label="Brain evaluation and drift summary" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <Card>
                  <Card.Body className="flex flex-col justify-between h-full px-4 py-3.5 gap-1.5">
                    <p className="text-xs font-medium text-ink-muted">
                      Test-set accuracy
                    </p>
                    <p className="text-xl font-semibold text-ink-primary tabular-nums leading-tight">
                      {typeof metrics?.accuracy === 'number'
                        ? `${toPct(metrics.accuracy)}%`
                        : 'Unavailable'}
                    </p>
                    <p className="text-xs text-ink-muted">
                      {typeof metrics?.n_test === 'number'
                        ? `Evaluated on ${metrics.n_test.toLocaleString()} holdout sample(s)`
                        : 'Holdout count unavailable'}
                    </p>
                  </Card.Body>
                </Card>

                <Card>
                  <Card.Body className="flex flex-col justify-between h-full px-4 py-3.5 gap-1.5">
                    <p className="text-xs font-medium text-ink-muted">Test-set macro F1</p>
                    <p className="text-xl font-semibold text-ink-primary tabular-nums leading-tight">
                      {typeof metrics?.macro_f1 === 'number'
                        ? `${toPct(metrics.macro_f1)}%`
                        : 'Unavailable'}
                    </p>
                    <p className="text-xs text-ink-muted">
                      {metrics?.trained_at
                        ? `Trained ${formatUtcTimestamp(metrics.trained_at)}`
                        : 'Training timestamp unavailable'}
                    </p>
                  </Card.Body>
                </Card>

                <Card>
                  <Card.Body className="flex flex-col justify-between h-full px-4 py-3.5 gap-1.5">
                    <div className="flex items-center justify-between gap-2 min-w-0">
                      <p className="text-xs font-medium text-ink-muted whitespace-nowrap">Drift PSI</p>
                      <Chip label={driftStatusBadge.label} tone={driftStatusBadge.tone} variant="dot" />
                    </div>
                    <p className="text-xl font-semibold text-ink-primary tabular-nums leading-tight">
                      {typeof drift?.psi === 'number'
                        ? drift.psi.toFixed(3)
                        : 'Insufficient sample'}
                    </p>
                    <p className="text-xs text-ink-muted">
                      {drift ? `${drift.sample_count} investigation(s) in last ${windowSize}` : 'Loading drift window…'}
                    </p>
                  </Card.Body>
                </Card>

                <Card>
                  <Card.Body className="flex flex-col justify-between h-full px-4 py-3.5 gap-1.5">
                    <p className="text-xs font-medium text-ink-muted">Analyst disagreement</p>
                    <p className="text-xl font-semibold text-ink-primary tabular-nums leading-tight">
                      {drift && (drift.feedback_total ?? 0) > 0 && typeof drift.feedback_disagreement_rate === 'number'
                        ? `${toPct(drift.feedback_disagreement_rate)}%`
                        : 'No feedback recorded'}
                    </p>
                    <p className="text-xs text-ink-muted">
                      {drift
                        ? `${drift.feedback_total ?? 0} labeled feedback record(s)`
                        : 'Waiting for feedback metrics'}
                    </p>
                  </Card.Body>
                </Card>
              </section>

              {driftQuery.error && (
                <Banner tone="warning" title="Drift endpoint unavailable">
                  {driftQuery.error.message}. Model metadata and held-out test metrics remain available below.
                </Banner>
              )}

              {/* Model Provenance & Dataset Card */}
              <Card>
                <Card.Header className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-accent" aria-hidden="true" />
                    <h2 className="text-base font-semibold text-ink-primary">
                      Model Provenance &amp; Training Corpus
                    </h2>
                  </div>
                  <Chip
                    label={status.model_loaded ? 'Artifact loaded' : 'Artifact degraded / rules-only fallback'}
                    tone={status.model_loaded ? 'pass' : 'fail'}
                    variant="dot"
                  />
                </Card.Header>
                <Card.Body className="p-4 sm:p-5">
                  <KeyValueList columns={2}>
                    <KeyValueList.Item label="Model version" mono>
                      {status.version || 'Unknown'}
                    </KeyValueList.Item>
                    <KeyValueList.Item label="Architecture" mono>
                      {status.architecture || 'Unknown'}
                    </KeyValueList.Item>
                    <KeyValueList.Item label="Feature schema" mono>
                      {status.feature_schema || 'Unavailable'}
                    </KeyValueList.Item>
                    <KeyValueList.Item label="Training / test split">
                      {metrics
                        ? `${metrics.n_train.toLocaleString()} train / ${metrics.n_test.toLocaleString()} holdout (${metrics.n_features} features)`
                        : 'Unavailable'}
                    </KeyValueList.Item>
                    <KeyValueList.Item label="Trained timestamp">
                      {metrics?.trained_at ? (
                        <span className="inline-flex flex-wrap items-center gap-2">
                          <RelativeTime iso={metrics.trained_at} />
                          <span className="text-xs text-ink-muted">
                            ({formatUtcTimestamp(metrics.trained_at)})
                          </span>
                        </span>
                      ) : (
                        'Not recorded'
                      )}
                    </KeyValueList.Item>
                    <KeyValueList.Item label="Artifact SHA-256">
                      {status.model_sha256 ? (
                        <span className="inline-flex items-center gap-2">
                          <code className="font-mono text-xs text-ink-primary break-all">
                            {status.model_sha256.slice(0, 20)}…
                          </code>
                          <CopyButton value={status.model_sha256} label="Copy SHA-256" />
                        </span>
                      ) : (
                        'Unavailable'
                      )}
                    </KeyValueList.Item>
                  </KeyValueList>
                </Card.Body>
              </Card>

              {/* Per-Class Chart + Accessible Data Table */}
              <Card>
                <Card.Header className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Activity className="w-4 h-4 text-accent" aria-hidden="true" />
                    <div>
                      <h2 className="text-base font-semibold text-ink-primary">
                        Per-Class Held-Out Classification Metrics
                      </h2>
                      <p className="text-xs text-ink-muted">
                        Precision, recall, and F1 measured on the holdout split dated{' '}
                        {formatUtcTimestamp(metrics?.trained_at)}
                      </p>
                    </div>
                  </div>
                </Card.Header>
                <Card.Body className="p-4 sm:p-5 space-y-5">
                  {perClassRows.length === 0 ? (
                    <p className="text-sm text-ink-secondary">
                      Per-class held-out metrics are not present for this model artifact.
                    </p>
                  ) : (
                    <>
                      <PerClassMetricsChart data={perClassRows} />

                      <div className="overflow-x-auto border border-line-subtle rounded-md">
                        <table
                          aria-label="Per-class model metrics data table"
                          className="w-full text-left text-xs border-collapse"
                        >
                          <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                            <tr>
                              <th scope="col" className="px-4 py-2.5">Class</th>
                              <th scope="col" className="px-4 py-2.5 text-right">Precision</th>
                              <th scope="col" className="px-4 py-2.5 text-right">Recall</th>
                              <th scope="col" className="px-4 py-2.5 text-right">F1 Score</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-line-subtle">
                            {perClassRows.map((row) => (
                              <tr key={row.label}>
                                <th scope="row" className="px-4 py-2.5 font-medium text-ink-primary">
                                  {row.label}
                                </th>
                                <td className="px-4 py-2.5 text-right font-mono tabular-nums text-ink-primary">
                                  {row.precision.toFixed(1)}%
                                </td>
                                <td className="px-4 py-2.5 text-right font-mono tabular-nums text-ink-primary">
                                  {row.recall.toFixed(1)}%
                                </td>
                                <td className="px-4 py-2.5 text-right font-mono tabular-nums text-ink-primary">
                                  {row.f1.toFixed(1)}%
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}
                </Card.Body>
              </Card>

              {/* Ensemble Fusion + Drift & Threat Memory */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <Card>
                  <Card.Header className="flex items-center gap-2">
                    <Sliders className="w-4 h-4 text-accent" aria-hidden="true" />
                    <h2 className="text-base font-semibold text-ink-primary">
                      Ensemble Weights &amp; Thresholds
                    </h2>
                  </Card.Header>
                  <Card.Body className="p-4 sm:p-5 space-y-4">
                    {ensembleRows.length > 0 && <EnsembleWeightsChart data={ensembleRows} />}

                    <div className="overflow-x-auto border border-line-subtle rounded-md">
                      <table
                        aria-label="Ensemble weights table"
                        className="w-full text-left text-xs border-collapse"
                      >
                        <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                          <tr>
                            <th scope="col" className="px-3 py-2">Fusion Component</th>
                            <th scope="col" className="px-3 py-2 text-right">Weight</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-line-subtle">
                          {ensembleRows.map((row) => (
                            <tr key={row.component}>
                              <th scope="row" className="px-3 py-2 font-medium text-ink-primary">
                                {row.component}
                              </th>
                              <td className="px-3 py-2 text-right font-mono tabular-nums text-ink-primary">
                                {row.weightPct.toFixed(1)}%
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    {thresholdItems.length > 0 && (
                      <div className="space-y-2 pt-3 border-t border-line-subtle">
                        <h3 className="text-xs font-medium text-ink-secondary">
                          Verdict score thresholds
                        </h3>
                        <div className="grid grid-cols-3 divide-x divide-line-subtle">
                          {thresholdItems.map((item) => {
                            const lower = item.label.toLowerCase();
                            const dotColor = lower.includes('malicious')
                              ? 'bg-verdict-malicious-accent'
                              : lower.includes('phishing')
                              ? 'bg-verdict-phishing-accent'
                              : 'bg-verdict-suspicious-accent';
                            return (
                              <div key={item.label} className="px-3 first:pl-0 last:pr-0 space-y-1">
                                <div className="flex items-center gap-1.5 text-xs text-ink-muted capitalize">
                                  <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotColor}`} aria-hidden="true" />
                                  <span>{item.label}</span>
                                </div>
                                <div className="text-base font-semibold text-ink-primary tabular-nums">
                                  {item.displayValue}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </Card.Body>
                </Card>

                <Card>
                  <Card.Header className="flex items-center gap-2">
                    <Database className="w-4 h-4 text-accent" aria-hidden="true" />
                    <h2 className="text-base font-semibold text-ink-primary">
                      Threat Memory &amp; Drift Alerts
                    </h2>
                  </Card.Header>
                  <Card.Body className="p-4 sm:p-5 space-y-4">
                    <KeyValueList columns={2}>
                      <KeyValueList.Item label="Total memory records">
                        {String(status.memory.total_records.toLocaleString())}
                      </KeyValueList.Item>
                      <KeyValueList.Item label="Confirmed threats / safe">
                        {`${status.memory.confirmed_threat} threat / ${status.memory.confirmed_safe} safe`}
                      </KeyValueList.Item>
                      <KeyValueList.Item label="Known threat senders">
                        {String(status.memory.threat_senders.toLocaleString())}
                      </KeyValueList.Item>
                      <KeyValueList.Item label="Known threat domains">
                        {String(status.memory.threat_domains.toLocaleString())}
                      </KeyValueList.Item>
                      <KeyValueList.Item label="URL pattern signatures">
                        {String(status.memory.threat_url_patterns.toLocaleString())}
                      </KeyValueList.Item>
                      <KeyValueList.Item label="Mean window risk score">
                        {drift && typeof drift.mean_risk_score === 'number'
                          ? `${drift.mean_risk_score.toFixed(1)} / 100`
                          : 'No cases in window'}
                      </KeyValueList.Item>
                    </KeyValueList>

                    <div className="space-y-2 pt-2 border-t border-line-subtle">
                      <h3 className="text-xs font-semibold text-ink-secondary">
                        Active drift alerts
                      </h3>
                      {drift?.alerts && drift.alerts.length > 0 ? (
                        <ul className="space-y-2">
                          {drift.alerts.map((alertMsg, idx) => (
                            <li
                              key={idx}
                              className="flex items-start gap-2 rounded-md border border-status-warning-border bg-status-warning-bg px-3 py-2 text-xs text-status-warning-fg"
                            >
                              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                              <span>{alertMsg}</span>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="text-xs text-status-success-fg bg-status-success-bg border border-status-success-border rounded-md px-3 py-2">
                          No drift threshold breaches detected across the selected observation window.
                        </p>
                      )}
                    </div>
                  </Card.Body>
                </Card>
              </div>
            </>
          )}
        </Page.Body>

        {/* Confirm Retrain Dialog */}
        <Dialog
          open={retrainOpen}
          onOpenChange={(open) => {
            if (!retrainMutation.isPending) setRetrainOpen(open);
          }}
        >
          <Dialog.Content>
            <Dialog.Header>
              <Dialog.Title>
                Trigger ML Brain retraining{status?.version ? ` (${status.version})` : ''}?
              </Dialog.Title>
              <Dialog.Description>
                Retraining fits an updated classifier artifact against the current labeled corpus and analyst feedback, updating held-out benchmarks on completion.
              </Dialog.Description>
            </Dialog.Header>
            <Dialog.Footer>
              <button
                type="button"
                onClick={() => setRetrainOpen(false)}
                disabled={retrainMutation.isPending}
                className="min-h-[36px] px-3.5 py-1.5 rounded-md border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmRetrain()}
                disabled={retrainMutation.isPending}
                className="min-h-[36px] px-3.5 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg text-xs font-semibold hover:bg-accent-fill-hover disabled:opacity-50"
              >
                {retrainMutation.isPending ? 'Retraining…' : 'Confirm Retrain'}
              </button>
            </Dialog.Footer>
          </Dialog.Content>
        </Dialog>
      </Page.Frame>
    </AppShell>
  );
}
