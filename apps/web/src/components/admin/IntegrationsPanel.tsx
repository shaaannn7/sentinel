import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { History, Play, Send, Trash2 } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import type { OutboundIntegrationCreateRequest } from '../../lib/api/types';

export function IntegrationsPanel() {
  const queryClient = useQueryClient();
  const listQuery = useQuery({ queryKey: ['admin', 'integrations'], queryFn: () => api.integrations.list() });

  const [name, setName] = useState('');
  const [integrationType, setIntegrationType] =
    useState<OutboundIntegrationCreateRequest['integration_type']>('webhook');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [secretToken, setSecretToken] = useState('');
  const [minRiskScore, setMinRiskScore] = useState('55');
  const [selectedIdForLogs, setSelectedIdForLogs] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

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
      setNotice('Outbound integration created.');
      void queryClient.invalidateQueries({ queryKey: ['admin', 'integrations'] });
    },
    onError: (e) => {
      setNotice(null);
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const testIntegration = useMutation({
    mutationFn: (id: string) => api.integrations.test(id),
    onSuccess: () => {
      setErrMsg(null);
      setNotice('Test delivery executed.');
    },
    onError: (e) => {
      setNotice(null);
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const removeIntegration = useMutation({
    mutationFn: (id: string) => api.integrations.remove(id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['admin', 'integrations'] }),
    onError: (e) => setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  return (
    <div className="space-y-6">
      <div>
        <h3 className="text-base font-semibold text-text-primary flex items-center gap-2">
          <Send className="w-4 h-4 text-accent-cyan" /> Outbound Alerts, Webhooks &amp; Ticketing
        </h3>
        <p className="text-xs text-text-muted">
          Disabled unless <code>OUTBOUND_INTEGRATIONS_ENABLED=true</code>. Dispatches only defanged evidence (never raw email bodies).
        </p>
      </div>

      {notice && <p role="status" className="text-xs font-mono text-accent-green">{notice}</p>}
      {errMsg && <p role="alert" className="text-xs font-mono text-accent-red">{errMsg}</p>}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          createIntegration.mutate();
        }}
        className="grid sm:grid-cols-2 lg:grid-cols-6 gap-2 text-xs p-4 rounded-lg border border-border-default bg-bg-primary/50"
      >
        <input
          type="text"
          required
          placeholder="Name (e.g. SOC Slack)"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
        />
        <select
          aria-label="Integration channel type"
          value={integrationType}
          onChange={(e) =>
            setIntegrationType(e.target.value as OutboundIntegrationCreateRequest['integration_type'])
          }
          className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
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
          placeholder="https://endpoint.example.org/hook"
          value={endpointUrl}
          onChange={(e) => setEndpointUrl(e.target.value)}
          className="lg:col-span-2 rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
        />
        <input
          type="number"
          min={0}
          max={100}
          placeholder="Min score"
          value={minRiskScore}
          onChange={(e) => setMinRiskScore(e.target.value)}
          className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 font-mono text-text-primary"
        />
        <button
          type="submit"
          disabled={createIntegration.isPending}
          className="rounded bg-accent-cyan text-bg-primary font-semibold px-3 py-1.5"
        >
          Add Channel
        </button>
      </form>

      <div className="space-y-2 text-xs font-mono">
        {(listQuery.data?.items || []).map((item) => (
          <div key={item.id} className="p-4 rounded-lg border border-border-default bg-bg-primary/40 space-y-2">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
              <div>
                <div className="font-bold text-text-primary">
                  {item.name} <span className="text-accent-cyan uppercase">[{item.integration_type}]</span>
                </div>
                <div className="text-text-muted">
                  Enabled: {String(item.enabled)} · Rule min score:{' '}
                  {String((item.rules as Record<string, unknown>)?.min_risk_score ?? 0)}
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => testIntegration.mutate(item.id)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-border-default hover:border-accent-cyan"
                >
                  <Play className="w-3 h-3" /> Test
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedIdForLogs((prev) => (prev === item.id ? null : item.id))}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-border-default hover:border-accent-cyan"
                >
                  <History className="w-3 h-3" /> Deliveries
                </button>
                <button
                  type="button"
                  onClick={() => removeIntegration.mutate(item.id)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-accent-red/30 text-accent-red"
                >
                  <Trash2 className="w-3 h-3" /> Delete
                </button>
              </div>
            </div>

            {selectedIdForLogs === item.id && (
              <div className="pt-2 border-t border-border-default/60 space-y-1">
                {(deliveriesQuery.data?.items || []).length === 0 ? (
                  <p className="text-text-muted">No delivery attempts recorded.</p>
                ) : (
                  (deliveriesQuery.data?.items || []).map((log) => (
                    <div key={log.id} className="flex justify-between text-[11px] text-text-secondary">
                      <span>
                        {log.event_type} · status={log.status} ({log.http_status || '—'})
                      </span>
                      <span>{new Date(log.created_at).toLocaleString()}</span>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        ))}
        {(listQuery.data?.items || []).length === 0 && !listQuery.isLoading && (
          <p className="text-text-muted">No outbound integrations configured.</p>
        )}
      </div>
    </div>
  );
}
