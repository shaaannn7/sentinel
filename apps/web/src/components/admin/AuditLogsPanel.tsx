import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, FileCheck, RefreshCw } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import { downloadTextFile } from '../../lib/utils/security';
import { Banner } from '../ui/Banner';
import { Card } from '../ui/Card';
import { RelativeTime } from '../ui/RelativeTime';
import { SkeletonRows } from '../ui/Skeleton';
import { useToast } from '../ui/Toast';

export function AuditLogsPanel() {
  const { pushToast } = useToast();
  const [actionFilter, setActionFilter] = useState('');
  const [actorFilter, setActorFilter] = useState('');

  const logsQuery = useQuery({
    queryKey: ['admin', 'audit-logs', actionFilter, actorFilter],
    queryFn: () =>
      api.audit.list({
        limit: 50,
        action: actionFilter.trim() || undefined,
        actor: actorFilter.trim() || undefined,
      }),
  });

  const handleExport = async (format: 'json' | 'csv') => {
    const raw = await api.audit.exportLogs(format);
    downloadTextFile(
      `sentinel-audit-logs-${new Date().toISOString().slice(0, 10)}.${format === 'json' ? 'jsonl' : 'csv'}`,
      raw,
      format === 'json' ? 'application/x-ndjson' : 'text/csv',
    );
    pushToast({
      tone: 'success',
      title: `Exported audit ledger (${format.toUpperCase()})`,
    });
  };

  const err = logsQuery.error instanceof ApiError ? logsQuery.error : null;
  const items = logsQuery.data?.items || [];

  return (
    <Card>
      <Card.Header className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <h3 className="text-base font-semibold text-ink-primary flex items-center gap-2">
            <FileCheck className="w-4 h-4 text-accent" aria-hidden="true" />
            <span>Immutable Security Audit Trail</span>
          </h3>
          <p className="text-xs text-ink-muted">
            Append-only governance ledger covering authentication, RBAC changes, API keys, ingestion, and retention purges.
          </p>
        </div>

        <div className="flex flex-wrap gap-2 text-xs">
          <button
            type="button"
            onClick={() => void logsQuery.refetch()}
            className="inline-flex items-center gap-1.5 min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${logsQuery.isFetching ? 'motion-safe:animate-spin text-accent' : ''}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport('csv')}
            className="inline-flex items-center gap-1.5 min-h-[34px] px-3 py-1 rounded-md border border-line-control bg-surface-raised text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>CSV</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport('json')}
            className="inline-flex items-center gap-1.5 min-h-[34px] px-3 py-1 rounded-md bg-accent-fill text-accent-fill-fg font-semibold hover:bg-accent-fill-hover transition-colors"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>JSONL</span>
          </button>
        </div>
      </Card.Header>

      <Card.Body className="p-4 sm:p-5 space-y-4">
        <div className="grid sm:grid-cols-2 gap-3 text-xs">
          <input
            type="text"
            aria-label="Filter by audit action prefix"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            placeholder="Filter by action prefix (e.g. auth., investigation.)"
            className="min-h-[38px] rounded-md border border-line-control bg-surface-inset px-3 py-1.5 font-mono text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
          />
          <input
            type="text"
            aria-label="Filter by audit actor ID"
            value={actorFilter}
            onChange={(e) => setActorFilter(e.target.value)}
            placeholder="Filter by actor ID"
            className="min-h-[38px] rounded-md border border-line-control bg-surface-inset px-3 py-1.5 font-mono text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
          />
        </div>

        {logsQuery.error ? (
          <Banner tone="error" title="Unable to load audit ledger">
            {logsQuery.error.message} {err?.code ? `(${err.code})` : ''}
          </Banner>
        ) : logsQuery.isLoading ? (
          <SkeletonRows rows={5} />
        ) : items.length === 0 ? (
          <p className="text-sm text-ink-secondary py-4 text-center">
            No audit events match your current filters.
          </p>
        ) : (
          <div className="overflow-x-auto rounded-md border border-line-subtle">
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                <tr>
                  <th scope="col" className="px-3 py-2.5">Timestamp</th>
                  <th scope="col" className="px-3 py-2.5">Action</th>
                  <th scope="col" className="px-3 py-2.5">Actor / Role</th>
                  <th scope="col" className="px-3 py-2.5">Resource</th>
                  <th scope="col" className="px-3 py-2.5">Request ID</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line-subtle">
                {items.map((entry) => (
                  <tr key={entry.id} className="hover:bg-surface-elevated/40 transition-colors">
                    <td className="px-3 py-2.5 whitespace-nowrap text-ink-muted">
                      <RelativeTime iso={entry.created_at} />
                    </td>
                    <td className="px-3 py-2.5 text-accent font-medium whitespace-nowrap">
                      {entry.action}
                    </td>
                    <td className="px-3 py-2.5 text-ink-primary">
                      {entry.actor_id} ({entry.actor_role})
                    </td>
                    <td className="px-3 py-2.5 text-ink-secondary">
                      {entry.resource_type}:{entry.resource_id}
                    </td>
                    <td className="px-3 py-2.5 text-ink-muted">
                      {entry.request_id || 'Unavailable'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card.Body>
    </Card>
  );
}
