import React from 'react';
import {
  Activity,
  AlertTriangle,
  Brain,
  Cpu,
  Database,
  Layers,
  RefreshCw,
  ShieldAlert,
  Zap,
} from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import ErrorState from '../../src/components/ErrorState';
import { ApiError } from '../../src/lib/api/client';
import { useBrainDrift, useBrainRetrain, useBrainStatus } from '../../src/lib/hooks/useBrain';

export default function BrainPage() {
  const { data: status, isLoading, error, refetch } = useBrainStatus();
  const { data: drift } = useBrainDrift(100);
  const retrainMutation = useBrainRetrain();

  const apiErr = error instanceof ApiError ? error : null;
  const retrainErr = retrainMutation.error instanceof ApiError ? retrainMutation.error : null;

  const accuracyPct = status?.metrics?.accuracy != null ? `${(status.metrics.accuracy * 100).toFixed(1)}%` : '—';
  const macroF1 = status?.metrics?.macro_f1 != null ? status.metrics.macro_f1.toFixed(4) : '—';
  const nTrain = status?.metrics?.n_train != null ? status.metrics.n_train.toLocaleString() : '—';
  const nFeatures = status?.metrics?.n_features ?? '—';

  const wRule = status?.ensemble_weights?.deterministic_rules ?? 0.65;
  const wMl = status?.ensemble_weights?.ml_classifier ?? 0.25;
  const wMem = status?.ensemble_weights?.threat_memory ?? 0.1;

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-4 md:px-8 py-8 space-y-6">
        <div className="rounded-2xl bg-bg-secondary p-6 md:p-8 border border-border-default flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-2">
            <div className="flex items-center gap-2 font-mono text-xs text-accent-cyan">
              <Brain className="w-5 h-5" />
              <span>SENTINEL Brain {status?.version ? `v${status.version}` : ''}</span>
              {status?.model_loaded && (
                <span className="px-2 py-0.5 rounded bg-accent-green/10 text-accent-green border border-accent-green/20">
                  Signed skops Loaded
                </span>
              )}
            </div>
            <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-text-primary">
              ML Engine, Advisory Weights &amp; Drift Telemetry
            </h1>
            <p className="text-sm text-text-secondary max-w-2xl">
              Deterministic rules control authoritative investigation verdicts while Brain v2 provides calibrated advisory risk scoring and feature explainability.
            </p>
          </div>

          <button
            type="button"
            onClick={() => retrainMutation.mutate()}
            disabled={retrainMutation.isPending || isLoading}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-accent-cyan text-bg-primary font-semibold text-xs hover:bg-accent-cyan/90 disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${retrainMutation.isPending ? 'animate-spin' : ''}`} />
            <span>{retrainMutation.isPending ? 'Retraining...' : 'Trigger Retrain'}</span>
          </button>
        </div>

        {retrainErr && (
          <div role="alert" className="rounded-lg border border-accent-red/30 bg-accent-red/10 p-3 text-xs text-accent-red font-mono">
            {retrainErr.message} ({retrainErr.code}{retrainErr.requestId ? ` · req=${retrainErr.requestId}` : ''})
          </div>
        )}

        {error ? (
          <div className="rounded-xl border border-border-default bg-bg-secondary">
            <ErrorState
              title="Unable to load Brain metrics"
              message={error.message}
              code={apiErr?.code}
              requestId={apiErr?.requestId}
              onRetry={() => void refetch()}
            />
          </div>
        ) : (
          <>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4 font-mono">
              <div className="p-5 rounded-xl border border-border-default bg-bg-secondary space-y-2">
                <div className="flex items-center justify-between text-xs text-text-muted">
                  <span>INTERNAL HOLDOUT ACC</span>
                  <Zap className="w-4 h-4 text-accent-cyan" />
                </div>
                <div className="text-3xl font-bold text-text-primary">{accuracyPct}</div>
                <p className="text-[11px] text-text-muted">
                  n_test = {status?.metrics?.n_test ?? '—'}
                </p>
              </div>

              <div className="p-5 rounded-xl border border-border-default bg-bg-secondary space-y-2">
                <div className="flex items-center justify-between text-xs text-text-muted">
                  <span>MACRO F1</span>
                  <Activity className="w-4 h-4 text-accent-purple" />
                </div>
                <div className="text-3xl font-bold text-text-primary">{macroF1}</div>
                <p className="text-[11px] text-text-muted">4-class ML baseline</p>
              </div>

              <div className="p-5 rounded-xl border border-border-default bg-bg-secondary space-y-2">
                <div className="flex items-center justify-between text-xs text-text-muted">
                  <span>TRAINING SAMPLES</span>
                  <Database className="w-4 h-4 text-accent-green" />
                </div>
                <div className="text-3xl font-bold text-text-primary">{nTrain}</div>
                <p className="text-[11px] text-text-muted">Advisory ML training rows</p>
              </div>

              <div className="p-5 rounded-xl border border-border-default bg-bg-secondary space-y-2">
                <div className="flex items-center justify-between text-xs text-text-muted">
                  <span>FEATURE DIMENSIONS</span>
                  <Layers className="w-4 h-4 text-accent-amber" />
                </div>
                <div className="text-3xl font-bold text-text-primary">{nFeatures}</div>
                <p className="text-[11px] text-text-muted">Extracted lexical &amp; structural features</p>
              </div>
            </div>

            {/* Calibrated Fusion Weights */}
            <div className="grid lg:grid-cols-2 gap-6">
              <div className="p-6 rounded-xl border border-border-default bg-bg-secondary space-y-4">
                <div className="flex items-center justify-between border-b border-border-default pb-3">
                  <h2 className="text-base font-semibold text-text-primary">Calibrated Advisory Fusion Weights</h2>
                  <span className="text-xs font-mono text-accent-cyan">Phase 7 Calibrated</span>
                </div>
                <div className="space-y-3 text-xs font-mono">
                  <div className="p-3 rounded border border-border-default bg-bg-primary/50 flex items-center justify-between">
                    <span className="flex items-center gap-2 text-accent-amber">
                      <ShieldAlert className="w-4 h-4" /> Deterministic Rule Catalog (Authoritative)
                    </span>
                    <span className="font-bold text-text-primary">{Math.round(wRule * 100)}%</span>
                  </div>
                  <div className="p-3 rounded border border-border-default bg-bg-primary/50 flex items-center justify-between">
                    <span className="flex items-center gap-2 text-accent-cyan">
                      <Cpu className="w-4 h-4" /> ML Stacked Ensemble (Advisory)
                    </span>
                    <span className="font-bold text-text-primary">{Math.round(wMl * 100)}%</span>
                  </div>
                  <div className="p-3 rounded border border-border-default bg-bg-primary/50 flex items-center justify-between">
                    <span className="flex items-center gap-2 text-accent-purple">
                      <Database className="w-4 h-4" /> Threat Memory Store
                    </span>
                    <span className="font-bold text-text-primary">{Math.round(wMem * 100)}%</span>
                  </div>
                </div>
              </div>

              {/* Live Score & Feedback Drift */}
              <div className="p-6 rounded-xl border border-border-default bg-bg-secondary space-y-4">
                <div className="flex items-center justify-between border-b border-border-default pb-3">
                  <h2 className="text-base font-semibold text-text-primary">Score &amp; Analyst Feedback Drift</h2>
                  <span className="text-xs font-mono text-text-muted">Window: {drift?.window ?? 100}</span>
                </div>

                {!drift ? (
                  <p className="text-xs text-text-muted">Drift metrics loading...</p>
                ) : (
                  <div className="space-y-3 text-xs font-mono">
                    <div className="grid grid-cols-2 gap-3">
                      <div className="p-3 rounded border border-border-default bg-bg-primary/50">
                        <span className="text-text-muted block">RECENT SAMPLES</span>
                        <span className="text-lg font-bold text-text-primary">{drift.sample_count}</span>
                      </div>
                      <div className="p-3 rounded border border-border-default bg-bg-primary/50">
                        <span className="text-text-muted block">FEEDBACK DISAGREEMENT</span>
                        <span className="text-lg font-bold text-text-primary">
                          {drift.feedback_disagreement_rate != null
                            ? `${(drift.feedback_disagreement_rate * 100).toFixed(1)}%`
                            : '0.0%'}
                        </span>
                      </div>
                    </div>

                    {Array.isArray(drift.alerts) && drift.alerts.length > 0 && (
                      <div className="p-3 rounded border border-accent-amber/30 bg-accent-amber/10 text-accent-amber space-y-1">
                        <div className="flex items-center gap-1.5 font-bold">
                          <AlertTriangle className="w-3.5 h-3.5" /> DRIFT ALERTS
                        </div>
                        {drift.alerts.map((a, idx) => (
                          <div key={idx}>• {a}</div>
                        ))}
                      </div>
                    )}

                    <div className="text-text-muted">
                      Threat Memory Entries: <span className="text-text-primary font-bold">{status?.memory?.total_records ?? 0}</span> (
                      senders: {status?.memory?.threat_senders ?? 0}, domains: {status?.memory?.threat_domains ?? 0})
                    </div>
                  </div>
                )}
              </div>
            </div>
          </>
        )}
      </div>
    </AppShell>
  );
}
