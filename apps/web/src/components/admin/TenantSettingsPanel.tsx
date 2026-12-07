import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Trash2 } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';

export function TenantSettingsPanel() {
  const queryClient = useQueryClient();
  const { data, isLoading, error } = useQuery({
    queryKey: ['admin', 'tenant', 'settings'],
    queryFn: () => api.tenant.getSettings(),
  });

  const [storeRaw, setStoreRaw] = useState(true);
  const [allowAi, setAllowAi] = useState(false);
  const [retentionDays, setRetentionDays] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  useEffect(() => {
    if (!data) return;
    const t = setTimeout(() => {
      setStoreRaw(data.store_raw_email);
      setAllowAi(Boolean(data.allow_third_party_ai));
      setRetentionDays(data.retention_days != null ? String(data.retention_days) : '');
    }, 0);
    return () => clearTimeout(t);
  }, [data]);

  const updateMutation = useMutation({
    mutationFn: () =>
      api.tenant.updateSettings({
        store_raw_email: storeRaw,
        allow_third_party_ai: allowAi,
        retention_days: retentionDays.trim() ? Number(retentionDays.trim()) : null,
      }),
    onSuccess: () => {
      setActionErr(null);
      setNotice('Tenant governance settings saved.');
      void queryClient.invalidateQueries({ queryKey: ['admin', 'tenant', 'settings'] });
    },
    onError: (err) => {
      setNotice(null);
      setActionErr(err instanceof ApiError ? `${err.message} (${err.code})` : 'Failed to update settings');
    },
  });

  const purgeMutation = useMutation({
    mutationFn: () => api.tenant.purgeExpired(),
    onSuccess: (res) => {
      setActionErr(null);
      setNotice(
        `Purge complete: removed ${res.deleted_investigations} investigations and ${res.deleted_artifacts} artifacts.`,
      );
    },
    onError: (err) => {
      setNotice(null);
      setActionErr(err instanceof ApiError ? `${err.message} (${err.code})` : 'Purge failed');
    },
  });

  if (isLoading) return <p className="text-xs text-text-muted font-mono">Loading tenant settings...</p>;
  if (error) {
    const ae = error instanceof ApiError ? error : null;
    return (
      <div role="alert" className="text-xs text-accent-red font-mono">
        {error.message} {ae?.code ? `(${ae.code})` : ''}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="p-5 rounded-xl border border-border-default bg-bg-primary/50 space-y-4">
        <div className="flex items-center justify-between border-b border-border-default pb-3">
          <div>
            <h3 className="text-base font-semibold text-text-primary">Organization Data &amp; AI Policy</h3>
            <p className="text-xs text-text-muted font-mono">
              Org: {data?.name} ({data?.slug}) · Global store_raw_email: {String(data?.global_store_raw_email)}
            </p>
          </div>
        </div>

        <label className="flex items-center justify-between p-3 rounded-lg border border-border-default bg-bg-secondary text-xs cursor-pointer">
          <div>
            <span className="font-semibold text-text-primary block">Store Raw Email Artifacts</span>
            <span className="text-text-muted">Retain uploaded .eml/.msg source files inside tenant-isolated storage.</span>
          </div>
          <input
            type="checkbox"
            checked={storeRaw}
            onChange={(e) => setStoreRaw(e.target.checked)}
            className="rounded border-border-strong bg-bg-primary text-accent-cyan"
          />
        </label>

        <label className="flex items-center justify-between p-3 rounded-lg border border-border-default bg-bg-secondary text-xs cursor-pointer">
          <div>
            <span className="font-semibold text-text-primary block">Allow Third-Party AI Egress (Opt-in)</span>
            <span className="text-text-muted">
              Disabled by default. When enabled, analysts may explicitly trigger bounded LLM forensic narration via external providers.
            </span>
          </div>
          <input
            type="checkbox"
            aria-label="Allow Third-Party AI Egress"
            checked={allowAi}
            onChange={(e) => setAllowAi(e.target.checked)}
            className="rounded border-border-strong bg-bg-primary text-accent-cyan"
          />
        </label>

        <div className="text-xs max-w-xs">
          <label htmlFor="retention-days" className="block text-text-secondary font-medium mb-1">
            Data Retention Window (Days, blank = indefinite)
          </label>
          <input
            id="retention-days"
            type="number"
            min={1}
            max={3650}
            value={retentionDays}
            onChange={(e) => setRetentionDays(e.target.value)}
            placeholder="90"
            className="w-full rounded border border-border-default bg-bg-secondary px-3 py-1.5 font-mono text-text-primary"
          />
        </div>

        {notice && <p role="status" className="text-xs text-accent-green font-mono">{notice}</p>}
        {actionErr && <p role="alert" className="text-xs text-accent-red font-mono">{actionErr}</p>}

        <div className="flex flex-wrap items-center gap-3 pt-2">
          <button
            type="button"
            onClick={() => updateMutation.mutate()}
            disabled={updateMutation.isPending}
            className="px-4 py-2 rounded-lg bg-accent-cyan text-bg-primary font-semibold text-xs disabled:opacity-50"
          >
            {updateMutation.isPending ? 'Saving...' : 'Save Tenant Policy'}
          </button>

          <button
            type="button"
            onClick={() => purgeMutation.mutate()}
            disabled={purgeMutation.isPending}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-accent-red/30 bg-accent-red/10 text-accent-red font-semibold text-xs disabled:opacity-50"
          >
            <Trash2 className="w-3.5 h-3.5" />
            {purgeMutation.isPending ? 'Purging...' : 'Run Expired Retention Purge'}
          </button>
        </div>
      </div>
    </div>
  );
}
