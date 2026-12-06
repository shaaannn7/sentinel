import React, { useState } from 'react';
import { useRouter } from 'next/router';
import Link from 'next/link';
import {
  Activity,
  ArrowRight,
  Brain,
  Check,
  Copy,
  Inbox,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import AppShell from '../src/components/AppShell';
import UploadDropzone from '../src/components/UploadDropzone';
import InvestigationTable from '../src/components/InvestigationTable';
import ErrorState from '../src/components/ErrorState';
import EmptyState from '../src/components/EmptyState';
import { ApiError } from '../src/lib/api/client';
import { useAuth } from '../src/lib/auth/AuthContext';
import { useInvestigations, useUploadInvestigation } from '../src/lib/hooks/useInvestigation';
import { useBrainStatus } from '../src/lib/hooks/useBrain';

export default function DashboardPage() {
  const router = useRouter();
  const { isAuthenticated } = useAuth();
  const { data, isLoading, error, refetch } = useInvestigations({ pageSize: 8 });
  const { data: brainStatus } = useBrainStatus();
  const { mutate: uploadInvestigation, isPending: isUploading, error: uploadError } = useUploadInvestigation();

  const [copiedCmd, setCopiedCmd] = useState(false);

  const handleUpload = async (file: File) => {
    uploadInvestigation(file, {
      onSuccess: (result) => {
        void router.push(`/investigations/${encodeURIComponent(result.investigationId)}/overview`);
      },
    });
  };

  const handleCopyCliCommand = () => {
    void navigator.clipboard.writeText('./sentinel analyze samples/phishing_sample.eml');
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  const items = data?.investigations || [];
  const totalCount = data?.total ?? 0;
  const maliciousCount = items.filter((i) => i.verdict === 'malicious' || i.verdict === 'phishing').length;
  const accuracyPct = brainStatus?.metrics?.accuracy
    ? `${(brainStatus.metrics.accuracy * 100).toFixed(1)}%`
    : '—';

  const listErr = error instanceof ApiError ? error : null;
  const uploadErr = uploadError instanceof ApiError ? uploadError : null;

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-4 md:px-8 py-6 space-y-6">
        <section className="border border-border-default bg-bg-secondary/70 rounded-lg p-5">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
            <div className="space-y-1">
              <div className="flex items-center gap-2 font-mono text-[11px]">
                <span className="text-accent-cyan font-bold">SENTINEL // COMMAND DECK</span>
                <span className="text-text-muted">•</span>
                <span className="text-accent-green flex items-center gap-1 font-semibold">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  DETERMINISTIC-FIRST ENGINE
                </span>
              </div>
              <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-text-primary">
                Email Threat Investigation Console
              </h1>
              <p className="text-xs text-text-secondary max-w-3xl leading-relaxed">
                Tenant-isolated RFC822 parser, auditable rule catalog, and advisory Brain v2 classifier. External AI analysis remains opt-in per tenant policy.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <Link
                href="/inbox"
                className="flex items-center gap-2 px-3.5 py-2 rounded bg-accent-cyan text-bg-primary hover:bg-accent-cyan/90 transition-all text-xs font-semibold font-mono"
              >
                <Inbox className="w-3.5 h-3.5" />
                <span>TRIAGE INBOX ({totalCount})</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>

              <button
                type="button"
                onClick={() => void refetch()}
                className="flex items-center gap-2 px-3 py-2 rounded border border-border-default bg-bg-tertiary hover:bg-bg-hover text-xs font-mono text-text-secondary hover:text-text-primary"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
                <span>Refresh</span>
              </button>
            </div>
          </div>
        </section>

        {/* Live Telemetry Counters */}
        <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary space-y-1">
            <div className="flex items-center justify-between text-text-muted text-xs font-mono">
              <span>INVESTIGATIONS</span>
              <Activity className="w-4 h-4 text-accent-cyan" />
            </div>
            <div className="text-2xl font-bold font-mono text-text-primary">{isLoading ? '—' : totalCount}</div>
            <p className="text-[11px] text-text-muted font-mono">Persisted in active tenant</p>
          </div>

          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary space-y-1">
            <div className="flex items-center justify-between text-text-muted text-xs font-mono">
              <span>HIGH RISK IN VIEW</span>
              <ShieldAlert className="w-4 h-4 text-accent-red" />
            </div>
            <div className="text-2xl font-bold font-mono text-accent-red">{isLoading ? '—' : maliciousCount}</div>
            <p className="text-[11px] text-text-muted font-mono">Malicious or phishing verdict</p>
          </div>

          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary space-y-1">
            <div className="flex items-center justify-between text-text-muted text-xs font-mono">
              <span>BRAIN ML HOLDOUT</span>
              <Brain className="w-4 h-4 text-accent-purple" />
            </div>
            <div className="text-2xl font-bold font-mono text-accent-cyan">{accuracyPct}</div>
            <p className="text-[11px] text-text-muted font-mono">
              {brainStatus?.model_loaded ? `v${brainStatus.version} loaded` : 'Model status pending auth'}
            </p>
          </div>

          <div className="p-4 rounded-lg border border-border-default bg-bg-secondary space-y-1">
            <div className="flex items-center justify-between text-text-muted text-xs font-mono">
              <span>CLI ANALYSIS</span>
              <Terminal className="w-4 h-4 text-accent-green" />
            </div>
            <div className="flex items-center justify-between gap-2 pt-1">
              <code className="text-[11px] font-mono text-text-secondary truncate">./sentinel analyze</code>
              <button
                type="button"
                onClick={handleCopyCliCommand}
                aria-label="Copy CLI analyze command"
                className="p-1 rounded border border-border-default hover:text-accent-cyan"
              >
                {copiedCmd ? <Check className="w-3.5 h-3.5 text-accent-green" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>
            <p className="text-[11px] text-text-muted font-mono">Local offline scanner</p>
          </div>
        </section>

        {/* Artifact Intake */}
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-text-primary">Submit Email Artifact</h2>
            <Link href="/investigations/new" className="text-xs font-mono text-accent-cyan hover:underline">
              Open dedicated upload view →
            </Link>
          </div>
          <UploadDropzone onUpload={handleUpload} disabled={isUploading} />
          {uploadError && (
            <ErrorState
              title="Upload failed"
              message={uploadError.message}
              code={uploadErr?.code}
              requestId={uploadErr?.requestId}
            />
          )}
        </section>

        {/* Live Investigations Table */}
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-text-primary">Recent Investigations</h2>
            <Link href="/investigations" className="text-xs font-mono text-accent-cyan hover:underline">
              View &amp; filter queue →
            </Link>
          </div>

          {error ? (
            <div className="rounded-lg border border-border-default bg-bg-secondary">
              <ErrorState
                title={listErr?.status === 401 ? 'Authentication required' : 'Failed to load investigations'}
                message={
                  listErr?.status === 401 && !isAuthenticated
                    ? 'Sign in with your account, OIDC SSO, or tenant API key to inspect live tenant investigations.'
                    : error.message
                }
                code={listErr?.code}
                requestId={listErr?.requestId}
                onRetry={() => void refetch()}
              />
              {listErr?.status === 401 && (
                <div className="pb-6 text-center">
                  <Link
                    href="/login"
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-accent-cyan text-bg-primary font-semibold text-xs"
                  >
                    Go to Sign In
                  </Link>
                </div>
              )}
            </div>
          ) : !isLoading && items.length === 0 ? (
            <div className="rounded-lg border border-border-default bg-bg-secondary">
              <EmptyState
                title="No investigations recorded yet"
                description="Upload a .eml or .msg email above, or connect Microsoft 365 / Gmail / IMAP in the Admin Console."
                action={
                  <Link
                    href="/investigations/new"
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-accent-cyan/15 border border-accent-cyan/30 text-accent-cyan text-xs font-semibold"
                  >
                    Upload Email
                  </Link>
                }
              />
            </div>
          ) : (
            <InvestigationTable investigations={items} isLoading={isLoading} />
          )}
        </section>
      </div>
    </AppShell>
  );
}
