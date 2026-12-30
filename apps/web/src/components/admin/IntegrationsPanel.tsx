import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { History, Play, Send, Trash2 } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import type { OutboundIntegrationCreateRequest } from '../../lib/api/types';
import { Banner } from '../ui/Banner';
import { Card } from '../ui/Card';
import { Chip } from '../ui/Chip';
import { RelativeTime } from '../ui/RelativeTime';
import { SkeletonRows } from '../ui/Skeleton';
import { useToast } from '../ui/Toast';
import { ConfirmDialog } from './ConfirmDialog';

export function IntegrationsPanel({ canManage = true }: { canManage?: boolean }) {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  const listQuery = useQuery({
    queryKey: ['admin', 'integrations'],
    queryFn: () => api.integrations.list(),
  });

  const [name, setName] = useState('');
  const [integrationType, setIntegrationType] =
    useState<OutboundIntegrationCreateRequest['integration_type']>('webhook');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [secretToken, setSecretToken] = useState('');
  const [minRiskScore, setMinRiskScore] = useState('55');
  const [selectedIdForLogs, setSelectedIdForLogs] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{
    id: string;
    name: string;
    type: string;
  } | null>(null);

  const deliveriesQuery = useQuery({
    queryKey: ['admin', 'integrations', selectedIdForLogs, 'deliveries'],
    queryFn: () => api.integrations.deliveries(selectedIdForLogs!),
    enabled: Boolean(selectedIdForLogs),
  });

  const createIntegration = useMutation({
    mutationFn: () => {
      const config: Record<string, unknown> = {};
      const credentials: Record<string, unknown> = {};
      if (integrationType === 'jira' || integrationType === 'servicenow') {
        config.base_url = endpointUrl.trim();
        if (secretToken) credentials.api_token = secretToken;
      } else {
        config.url = endpointUrl.trim();
        if (secretToken) credentials.signing_secret = secretToken;
      }
      return api.integrations.create({
        name: name.trim(),
        integration_type: integrationType,
        enabled: true,
        config,
        credentials,
        rules: {
          min_risk_score: Number(minRiskScore) || 0,
          verdicts: ['malicious', 'phishing', 'suspicious'],
        },
      });
    },
    onSuccess: () => {
      setName('');
      setEndpointUrl('');
      setSecretToken('');
      setErrMsg(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'integrations'] });
      pushToast({ tone: 'success', title: 'Outbound alert channel created.' });
    },
    onError: (e) => {
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const testIntegration = useMutation({
    mutationFn: (id: string) => api.integrations.test(id),
    onSuccess: () => {
      setErrMsg(null);
      pushToast({ tone: 'success', title: 'Test webhook delivery executed.' });
    },
    onError: (e) => {
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const removeIntegration = useMutation({
    mutationFn: (id: string) => api.integrations.remove(id),
    onSuccess: () => {
      setErrMsg(null);
      setDeleteTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'integrations'] });
      pushToast({ tone: 'success', title: 'Deleted outbound integration.' });
    },
    onError: (e) => {
      setDeleteTarget(null);
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const items = listQuery.data?.items || [];

  return (
    <Card>
      <Card.Header className="space-y-0.5">
        <h3 className="text-base font-semibold text-ink-primary flex items-center gap-2">
          <Send className="w-4 h-4 text-accent" aria-hidden="true" />
          <span>Outbound Alerts, Webhooks &amp; Ticketing</span>
        </h3>
        <p className="text-xs text-ink-muted">
          Disabled unless <code>OUTBOUND_INTEGRATIONS_ENABLED=true</code>. Dispatches defanged evidence only (never raw email bodies).
        </p>
      </Card.Header>

      <Card.Body className="p-4 sm:p-5 space-y-5">
        {errMsg && (
          <Banner tone="error" title="Integration error">
            {errMsg}
          </Banner>
        )}

        {canManage && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createIntegration.mutate();
            }}
            className="grid sm:grid-cols-2 lg:grid-cols-6 gap-2.5 text-xs p-3.5 rounded-lg border border-line-subtle bg-surface-inset"
          >
            <input
              type="text"
              required
              aria-label="Channel name"
              placeholder="Name (e.g. SOC Slack)"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
            />
            <select
              aria-label="Integration channel type"
              value={integrationType}
              onChange={(e) =>
                setIntegrationType(
                  e.target.value as OutboundIntegrationCreateRequest['integration_type'],
                )
              }
              className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
            >
              <option value="webhook">webhook</option>
              <option value="slack">slack</option>
              <option value="teams">teams</option>
              <option value="jira">jira</option>
              <option value="servicenow">servicenow</option>
            </select>
            <input
              type="url"
              required
              aria-label="Endpoint URL"
              placeholder="https://endpoint.example.org/hook"
              value={endpointUrl}
              onChange={(e) => setEndpointUrl(e.target.value)}
              className="lg:col-span-2 min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
            />
            <input
              type="number"
              min={0}
              max={100}
              aria-label="Minimum risk score"
              placeholder="Min score"
              value={minRiskScore}
              onChange={(e) => setMinRiskScore(e.target.value)}
              className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 font-mono text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
            />
            <button
              type="submit"
              disabled={createIntegration.isPending}
              className="min-h-[38px] rounded-md bg-accent-fill text-accent-fill-fg font-semibold px-3 py-1.5 hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
            >
              {createIntegration.isPending ? 'Adding…' : 'Add Channel'}
            </button>
          </form>
        )}

        {listQuery.isLoading ? (
          <SkeletonRows rows={3} />
        ) : items.length === 0 ? (
          <p className="text-sm text-ink-secondary py-2">No outbound integrations configured.</p>
        ) : (
          <div className="space-y-2.5 text-xs">
            {items.map((item) => (
              <div
                key={item.id}
                className="p-4 rounded-lg border border-line-subtle bg-surface-inset space-y-2"
              >
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-ink-primary">{item.name}</span>
                      <Chip label={item.integration_type.toUpperCase()} tone="neutral" />
                      <Chip
                        label={item.enabled ? 'Enabled' : 'Disabled'}
                        tone={item.enabled ? 'pass' : 'neutral'}
                      />
                    </div>
                    <p className="text-xs text-ink-muted font-mono">
                      Minimum risk score:{' '}
                      {String((item.rules as Record<string, unknown>)?.min_risk_score ?? 0)}
                    </p>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {canManage && (
                      <button
                        type="button"
                        onClick={() => testIntegration.mutate(item.id)}
                        className="inline-flex items-center gap-1 min-h-[32px] px-2.5 py-1 rounded border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
                      >
                        <Play className="w-3 h-3" aria-hidden="true" />
                        <span>Test</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        setSelectedIdForLogs((prev) => (prev === item.id ? null : item.id))
                      }
                      className="inline-flex items-center gap-1 min-h-[32px] px-2.5 py-1 rounded border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
                    >
                      <History className="w-3 h-3" aria-hidden="true" />
                      <span>Deliveries</span>
                    </button>
                    {canManage && (
                      <button
                        type="button"
                        onClick={() =>
                          setDeleteTarget({
                            id: item.id,
                            name: item.name,
                            type: item.integration_type,
                          })
                        }
                        className="inline-flex items-center gap-1 min-h-[32px] px-2.5 py-1 rounded border border-verdict-malicious-border bg-verdict-malicious-bg text-verdict-malicious-fg hover:opacity-90"
                      >
                        <Trash2 className="w-3 h-3" aria-hidden="true" />
                        <span>Delete</span>
                      </button>
                    )}
                  </div>
                </div>

                {selectedIdForLogs === item.id && (
                  <div className="pt-2.5 border-t border-line-subtle space-y-1.5">
                    {(deliveriesQuery.data?.items || []).length === 0 ? (
                      <p className="text-xs text-ink-muted">No delivery attempts recorded.</p>
                    ) : (
                      (deliveriesQuery.data?.items || []).map((log) => (
                        <div
                          key={log.id}
                          className="flex flex-wrap justify-between gap-2 text-xs text-ink-secondary font-mono"
                        >
                          <span>
                            {log.event_type} · status={log.status} (
                            {log.http_status ?? 'no HTTP code'})
                          </span>
                          <RelativeTime iso={log.created_at} className="text-xs text-ink-muted" />
                        </div>
                      ))
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card.Body>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={
          deleteTarget
            ? `Delete outbound channel "${deleteTarget.name}" (${deleteTarget.type})?`
            : 'Delete outbound channel?'
        }
        description="Removes webhook/ticketing configuration and credentials. Alert dispatches to this destination will stop immediately."
        confirmLabel="Confirm Delete Channel"
        pending={removeIntegration.isPending}
        onConfirm={async () => {
          if (deleteTarget) await removeIntegration.mutateAsync(deleteTarget.id);
        }}
      />
    </Card>
  );
}
