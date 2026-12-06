import AppShell from '../../src/components/AppShell';
import InvestigationTable from '../../src/components/InvestigationTable';
import { useInvestigations } from '../../src/lib/hooks/useInvestigation';
import { ApiError } from '../../src/lib/api/client';

export default function InvestigationsPage() {
  const { data, isLoading, error } = useInvestigations();

  const items = (data?.investigations || []).map((inv) => ({
    id: inv.id,
    externalId: inv.externalId,
    subject: inv.subject || '',
    sender: inv.sender || '',
    verdict: inv.verdict,
    riskScore: inv.riskScore,
    status: inv.status,
    createdAt: inv.createdAt,
  }));

  const apiError = error instanceof ApiError ? error : null;

  return (
    <AppShell>
      <div className="mx-auto max-w-7xl px-6 py-10">
        <h1 className="text-3xl font-semibold">Investigations</h1>
        <p className="mt-2 text-text-secondary">Evidence-backed email investigations.</p>
        {error && (
          <div className="mt-4 rounded-lg border border-accent-red/30 bg-accent-red/10 px-4 py-3 text-sm text-accent-red" role="alert">
            <p className="font-medium">{error.message}</p>
            {apiError?.requestId && (
              <p className="mt-1 font-mono text-xs text-text-muted">Request ID: {apiError.requestId}</p>
            )}
          </div>
        )}
        <InvestigationTable investigations={items} isLoading={isLoading} className="mt-8" />
      </div>
    </AppShell>
  );
}
