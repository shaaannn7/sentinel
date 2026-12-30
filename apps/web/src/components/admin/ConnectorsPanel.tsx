import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Play, Plug, RefreshCw, Trash2 } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import type { ConnectorCreateRequest } from '../../lib/api/types';
import { Banner } from '../ui/Banner';
import { Card } from '../ui/Card';
import { Chip } from '../ui/Chip';
import { SkeletonRows } from '../ui/Skeleton';
import { useToast } from '../ui/Toast';
import { ConfirmDialog } from './ConfirmDialog';

export function ConnectorsPanel({ canManage = true }: { canManage?: boolean }) {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  const listQuery = useQuery({
    queryKey: ['admin', 'connectors'],
    queryFn: () => api.connectors.list(),
  });

  const [name, setName] = useState('');
  const [connectorType, setConnectorType] =
    useState<ConnectorCreateRequest['connector_type']>('phishing_intake');
  const [hostOrTenant, setHostOrTenant] = useState('');
  const [secretToken, setSecretToken] = useState('');
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [rotateConfirmOpen, setRotateConfirmOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<{
    id: string;
    name: string;
    type: string;
  } | null>(null);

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
      void queryClient.invalidateQueries({ queryKey: ['admin', 'connectors'] });
      pushToast({ tone: 'success', title: 'Read-only mail connector registered.' });
    },
    onError: (e) => {
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const testConn = useMutation({
    mutationFn: (id: string) => api.connectors.test(id),
    onSuccess: (res) => {
      setErrMsg(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'connectors'] });
      pushToast({
        tone: res.health_status === 'healthy' ? 'success' : 'warning',
        title: `Health check (${res.health_status})`,
        description: res.detail,
      });
    },
    onError: (e) => setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const syncConn = useMutation({
    mutationFn: (id: string) => api.connectors.sync(id),
    onSuccess: (res) => {
      setErrMsg(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'connectors'] });
      pushToast({
        tone: 'success',
        title: `Sync complete (${res.ingested} ingested, ${res.duplicates} duplicates)`,
      });
    },
    onError: (e) => setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const rotateKeys = useMutation({
    mutationFn: () => api.connectors.rotateKeys(),
    onSuccess: (res) => {
      setErrMsg(null);
      setRotateConfirmOpen(false);
      pushToast({
        tone: 'success',
        title: `Rotated encryption key to v${res.key_version} (${res.rotated_connectors} connector(s) re-wrapped)`,
      });
    },
    onError: (e) => {
      setRotateConfirmOpen(false);
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const removeConn = useMutation({
    mutationFn: (id: string) => api.connectors.remove(id),
    onSuccess: () => {
      setErrMsg(null);
      setDeleteTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'connectors'] });
      pushToast({ tone: 'success', title: 'Deleted mail connector.' });
    },
    onError: (e) => {
      setDeleteTarget(null);
      setErrMsg(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const items = listQuery.data?.items || [];

  return (
    <Card>
      <Card.Header className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <h3 className="text-base font-semibold text-ink-primary flex items-center gap-2">
            <Plug className="w-4 h-4 text-accent" aria-hidden="true" />
            <span>Read-Only Mail Ingestion Connectors</span>
          </h3>
          <p className="text-xs text-ink-muted">
            Credentials are envelope-encrypted with AES-256-GCM and masked after saving.
          </p>
        </div>

        {canManage && (
          <button
            type="button"
            onClick={() => setRotateConfirmOpen(true)}
            disabled={rotateKeys.isPending}
            className="inline-flex items-center gap-1.5 min-h-[36px] px-3 py-1.5 rounded-md border border-line-control bg-surface-raised text-xs font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated transition-colors"
          >
            <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Rotate Encryption Keys</span>
          </button>
        )}
      </Card.Header>

      <Card.Body className="p-4 sm:p-5 space-y-5">
        {errMsg && (
          <Banner tone="error" title="Connector operation failed">
            {errMsg}
          </Banner>
        )}

        {canManage && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createConn.mutate();
            }}
            className="grid sm:grid-cols-2 lg:grid-cols-5 gap-2.5 text-xs p-3.5 rounded-lg border border-line-subtle bg-surface-inset"
          >
            <input
              type="text"
              required
              aria-label="Connector name"
              placeholder="Connector name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
            />
            <select
              aria-label="Connector type"
              value={connectorType}
              onChange={(e) =>
                setConnectorType(e.target.value as ConnectorCreateRequest['connector_type'])
              }
              className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
            >
              <option value="phishing_intake">phishing_intake</option>
              <option value="m365">m365</option>
              <option value="gmail">gmail</option>
              <option value="imap">imap</option>
            </select>
            <input
              type="text"
              aria-label="Host, tenant ID, or mailbox"
              placeholder="Host / Tenant / Mailbox"
              value={hostOrTenant}
              onChange={(e) => setHostOrTenant(e.target.value)}
              className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
            />
            <input
              type="password"
              aria-label="Connector secret or password"
              placeholder="Secret / Password (optional)"
              value={secretToken}
              onChange={(e) => setSecretToken(e.target.value)}
              className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
            />
            <button
              type="submit"
              disabled={createConn.isPending}
              className="min-h-[38px] rounded-md bg-accent-fill text-accent-fill-fg font-semibold px-3 py-1.5 hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
            >
              {createConn.isPending ? 'Adding…' : 'Add Connector'}
            </button>
          </form>
        )}

        {listQuery.isLoading ? (
          <SkeletonRows rows={3} />
        ) : items.length === 0 ? (
          <p className="text-sm text-ink-secondary py-2">
            No mailbox connectors configured for this tenant.
          </p>
        ) : (
          <div className="space-y-2.5 text-xs">
            {items.map((c) => {
              const failing = (c.consecutive_failures ?? 0) > 0 || c.health_status === 'failing';
              return (
                <div
                  key={c.id}
                  className="p-4 rounded-lg border border-line-subtle bg-surface-inset flex flex-col md:flex-row md:items-center justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-ink-primary">{c.name}</span>
                      <Chip label={c.connector_type.toUpperCase()} tone="neutral" />
                      <Chip
                        label={c.health_status}
                        tone={failing ? 'fail' : c.enabled ? 'pass' : 'neutral'}
                      />
                    </div>
                    <p className="text-xs text-ink-muted font-mono">
                      Failures: {c.consecutive_failures} · Read-only: {String(c.read_only)}
                    </p>
                    {c.last_error && (
                      <p className="text-xs text-verdict-malicious-fg font-mono">
                        Last error: {c.last_error}
                      </p>
                    )}
                  </div>

                  {canManage && (
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => testConn.mutate(c.id)}
                        className="inline-flex items-center gap-1 min-h-[32px] px-2.5 py-1 rounded border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
                      >
                        <Play className="w-3 h-3" aria-hidden="true" />
                        <span>Test</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => syncConn.mutate(c.id)}
                        className="inline-flex items-center gap-1 min-h-[32px] px-2.5 py-1 rounded border border-line-control bg-surface-raised text-ink-primary hover:bg-surface-elevated"
                      >
                        <RefreshCw className="w-3 h-3" aria-hidden="true" />
                        <span>Sync</span>
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          setDeleteTarget({ id: c.id, name: c.name, type: c.connector_type })
                        }
                        className="inline-flex items-center gap-1 min-h-[32px] px-2.5 py-1 rounded border border-verdict-malicious-border bg-verdict-malicious-bg text-verdict-malicious-fg hover:opacity-90"
                      >
                        <Trash2 className="w-3 h-3" aria-hidden="true" />
                        <span>Delete</span>
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </Card.Body>

      <ConfirmDialog
        open={rotateConfirmOpen}
        onOpenChange={setRotateConfirmOpen}
        title="Rotate tenant connector encryption keys?"
        description="Generates a new data encryption key version and re-wraps stored connector credentials. Existing connector sync continues without re-entering secrets."
        confirmLabel="Confirm Key Rotation"
        tone="primary"
        pending={rotateKeys.isPending}
        onConfirm={() => rotateKeys.mutateAsync()}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title={
          deleteTarget
            ? `Delete connector "${deleteTarget.name}" (${deleteTarget.type})?`
            : 'Delete connector?'
        }
        description="Removes encrypted credentials and halts scheduled ingestion from this mailbox connector. Previously created investigations remain intact."
        confirmLabel="Confirm Delete Connector"
        pending={removeConn.isPending}
        onConfirm={async () => {
          if (deleteTarget) await removeConn.mutateAsync(deleteTarget.id);
        }}
      />
    </Card>
  );
}
