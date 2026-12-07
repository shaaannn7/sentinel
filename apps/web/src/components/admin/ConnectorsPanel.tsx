import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Play, Plug, RefreshCw, Trash2 } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import type { ConnectorCreateRequest } from '../../lib/api/types';

export function ConnectorsPanel() {
  const queryClient = useQueryClient();
  const listQuery = useQuery({ queryKey: ['admin', 'connectors'], queryFn: () => api.connectors.list() });

  const [name, setName] = useState('');
  const [connectorType, setConnectorType] = useState<ConnectorCreateRequest['connector_type']>('phishing_intake');
  const [hostOrTenant, setHostOrTenant] = useState('');
  const [secretToken, setSecretToken] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const createConn = useMutation({
    mutationFn: () => {
      const config: Record<string, unknown> = {};
      const credentials: Record<string, unknown> = {};
      if (connectorType === 'imap') {
        config.host = hostOrTenant.trim() || 'imap.example.org';
        config.port = 993;
        config.use_tls = true;
        if (secretToken) credentials.password = secretToken;
      } else if (connectorType === 'm365') {
        if (hostOrTenant) config.tenant_id = hostOrTenant.trim();
        if (secretToken) credentials.client_secret = secretToken;
      } else if (connectorType === 'gmail') {
        if (hostOrTenant) config.delegated_user = hostOrTenant.trim();
        if (secretToken) credentials.refresh_token = secretToken;
      } else if (secretToken) {
        credentials.shared_secret = secretToken;
      }
      return api.connectors.create({
        name: name.trim(),
        connector_type: connectorType,
        enabled: true,
        read_only: true,
        config,
        credentials,
      });
    },
    onSuccess: () => {
      setName('');
      setHostOrTenant('');
      setSecretToken('');
      setErrMsg(null);
      setNotice('Read-only mail connector registered.');
      void queryClient.invalidateQueries({ queryKey: ['admin', 'connectors'] });
    },
    onError: (e) => {
      setNotice(null);
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const testConn = useMutation({
    mutationFn: (id: string) => api.connectors.test(id),
    onSuccess: (res) => {
      setErrMsg(null);
      setNotice(`Health check (${res.health_status}): ${res.detail}`);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'connectors'] });
    },
    onError: (e) => setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const syncConn = useMutation({
    mutationFn: (id: string) => api.connectors.sync(id),
    onSuccess: (res) => {
      setErrMsg(null);
      setNotice(`Sync complete: fetched=${res.fetched}, ingested=${res.ingested}, duplicates=${res.duplicates}`);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'connectors'] });
    },
    onError: (e) => setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const rotateKeys = useMutation({
    mutationFn: () => api.connectors.rotateKeys(),
    onSuccess: (res) => {
      setErrMsg(null);
      setNotice(`Rotated tenant DEK to version ${res.key_version} (${res.rotated_connectors} connectors re-wrapped).`);
    },
    onError: (e) => setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const removeConn = useMutation({
    mutationFn: (id: string) => api.connectors.remove(id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['admin', 'connectors'] }),
    onError: (e) => setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-text-primary flex items-center gap-2">
            <Plug className="w-4 h-4 text-accent-cyan" /> Read-Only Mail Ingestion Connectors
          </h3>
          <p className="text-xs text-text-muted">Credentials are envelope-encrypted with AES-256-GCM and always masked after save.</p>
        </div>
        <button
          type="button"
          onClick={() => rotateKeys.mutate()}
          disabled={rotateKeys.isPending}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border-default bg-bg-primary text-xs font-mono text-text-secondary hover:text-accent-cyan"
        >
          <KeyRound className="w-3.5 h-3.5" /> Rotate Encryption Keys
        </button>
      </div>

      {notice && <p role="status" className="text-xs font-mono text-accent-green">{notice}</p>}
      {errMsg && <p role="alert" className="text-xs font-mono text-accent-red">{errMsg}</p>}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          createConn.mutate();
        }}
        className="grid sm:grid-cols-2 lg:grid-cols-5 gap-2 text-xs p-4 rounded-lg border border-border-default bg-bg-primary/50"
      >
        <input
          type="text"
          required
          placeholder="Connector name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
        />
        <select
          aria-label="Connector type"
          value={connectorType}
          onChange={(e) => setConnectorType(e.target.value as ConnectorCreateRequest['connector_type'])}
          className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
        >
          <option value="phishing_intake">phishing_intake</option>
          <option value="m365">m365</option>
          <option value="gmail">gmail</option>
          <option value="imap">imap</option>
        </select>
        <input
          type="text"
          placeholder="Host / Tenant / Mailbox"
          value={hostOrTenant}
          onChange={(e) => setHostOrTenant(e.target.value)}
          className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
        />
        <input
          type="password"
          placeholder="Secret / Password (optional)"
          value={secretToken}
          onChange={(e) => setSecretToken(e.target.value)}
          className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
        />
        <button
          type="submit"
          disabled={createConn.isPending}
          className="rounded bg-accent-cyan text-bg-primary font-semibold px-3 py-1.5"
        >
          Add Connector
        </button>
      </form>

      <div className="space-y-2 text-xs font-mono">
        {(listQuery.data?.items || []).map((c) => (
          <div key={c.id} className="p-4 rounded-lg border border-border-default bg-bg-primary/40 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="font-bold text-text-primary">
                {c.name} <span className="text-accent-cyan uppercase">[{c.connector_type}]</span>
              </div>
              <div className="text-text-muted">
                Health: {c.health_status} · Failures: {c.consecutive_failures} · Read-only: {String(c.read_only)}
              </div>
              {c.last_error && <div className="text-accent-red">Last error: {c.last_error}</div>}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => testConn.mutate(c.id)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-border-default hover:border-accent-cyan"
              >
                <Play className="w-3 h-3" /> Test
              </button>
              <button
                type="button"
                onClick={() => syncConn.mutate(c.id)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-border-default hover:border-accent-cyan"
              >
                <RefreshCw className="w-3 h-3" /> Sync
              </button>
              <button
                type="button"
                onClick={() => removeConn.mutate(c.id)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-accent-red/30 text-accent-red"
              >
                <Trash2 className="w-3 h-3" /> Delete
              </button>
            </div>
          </div>
        ))}
        {(listQuery.data?.items || []).length === 0 && !listQuery.isLoading && (
          <p className="text-text-muted">No connectors configured for this tenant.</p>
        )}
      </div>
    </div>
  );
}
