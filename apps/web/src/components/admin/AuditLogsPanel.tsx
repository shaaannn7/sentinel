import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, FileCheck, RefreshCw } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import { downloadTextFile } from '../../lib/utils/security';

export function AuditLogsPanel() {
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
  };

  const err = logsQuery.error instanceof ApiError ? logsQuery.error : null;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-text-primary flex items-center gap-2">
            <FileCheck className="w-4 h-4 text-accent-cyan" /> Immutable Security Audit Trail
          </h3>
          <p className="text-xs text-text-muted">Append-only governance ledger covering auth, RBAC, keys, ingestion, and retention.</p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs font-mono">
          <button
            type="button"
            onClick={() => void logsQuery.refetch()}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-border-default bg-bg-primary"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${logsQuery.isFetching ? 'animate-spin' : ''}`} /> Refresh
          </button>
          <button
            type="button"
            onClick={() => void handleExport('csv')}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-border-default bg-bg-primary"
          >
            <Download className="w-3.5 h-3.5" /> CSV
          </button>
          <button
            type="button"
            onClick={() => void handleExport('json')}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-accent-cyan text-bg-primary font-semibold"
          >
            <Download className="w-3.5 h-3.5" /> JSONL
          </button>
        </div>
      </div>

      <div className="grid sm:grid-cols-2 gap-3 text-xs">
        <input
          type="text"
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          placeholder="Filter by action prefix (e.g. auth., investigation.)"
          className="rounded border border-border-default bg-bg-primary px-3 py-1.5 font-mono text-text-primary"
        />
        <input
          type="text"
          value={actorFilter}
          onChange={(e) => setActorFilter(e.target.value)}
          placeholder="Filter by actor ID"
          className="rounded border border-border-default bg-bg-primary px-3 py-1.5 font-mono text-text-primary"
        />
      </div>

      {logsQuery.error && (
        <div role="alert" className="text-xs font-mono text-accent-red">
          {logsQuery.error.message} {err?.code ? `(${err.code})` : ''}
        </div>
      )}

      <div className="overflow-x-auto rounded-lg border border-border-default bg-bg-primary/40">
        <table className="w-full text-left text-xs font-mono">
          <thead className="bg-bg-tertiary/60 text-text-muted uppercase">
            <tr>
              <th className="p-2.5">Timestamp</th>
              <th className="p-2.5">Action</th>
              <th className="p-2.5">Actor / Role</th>
              <th className="p-2.5">Resource</th>
              <th className="p-2.5">Request ID</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border-default">
            {(logsQuery.data?.items || []).map((entry) => (
              <tr key={entry.id}>
                <td className="p-2.5 whitespace-nowrap text-text-muted">
                  {new Date(entry.created_at).toLocaleString()}
                </td>
                <td className="p-2.5 text-accent-cyan">{entry.action}</td>
                <td className="p-2.5 text-text-primary">
                  {entry.actor_id} ({entry.actor_role})
                </td>
                <td className="p-2.5 text-text-secondary">
                  {entry.resource_type}:{entry.resource_id}
                </td>
                <td className="p-2.5 text-text-muted">{entry.request_id || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
