import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Shield, Trash2 } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import { Banner } from '../ui/Banner';
import { Card } from '../ui/Card';
import { Chip } from '../ui/Chip';
import { SkeletonText } from '../ui/Skeleton';
import { useToast } from '../ui/Toast';
import { ConfirmDialog } from './ConfirmDialog';

export function TenantSettingsPanel({ canEdit = true }: { canEdit?: boolean }) {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  const { data, isLoading, error } = useQuery({
    queryKey: ['admin', 'tenant', 'settings'],
    queryFn: () => api.tenant.getSettings(),
  });

  const [draftStoreRaw, setDraftStoreRaw] = useState<boolean | null>(null);
  const [draftAllowAi, setDraftAllowAi] = useState<boolean | null>(null);
  const [draftRetention, setDraftRetention] = useState<string | null>(null);
  const [purgeOpen, setPurgeOpen] = useState(false);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const storeRaw = draftStoreRaw ?? data?.store_raw_email ?? true;
  const allowAi = draftAllowAi ?? Boolean(data?.allow_third_party_ai);
  const retentionDays =
    draftRetention ?? (data?.retention_days != null ? String(data.retention_days) : '');

  const updateMutation = useMutation({
    mutationFn: () =>
      api.tenant.updateSettings({
        store_raw_email: storeRaw,
        allow_third_party_ai: allowAi,
        retention_days: retentionDays.trim() ? Number(retentionDays.trim()) : null,
      }),
    onSuccess: () => {
      setActionErr(null);
      setDraftStoreRaw(null);
      setDraftAllowAi(null);
      setDraftRetention(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'tenant', 'settings'] });
      pushToast({ tone: 'success', title: 'Tenant governance settings saved.' });
    },
    onError: (err) => {
      setActionErr(
        err instanceof ApiError ? `${err.message} (${err.code})` : 'Failed to update settings',
      );
    },
  });

  const purgeMutation = useMutation({
    mutationFn: () => api.tenant.purgeExpired(),
    onSuccess: (res) => {
      setActionErr(null);
      setPurgeOpen(false);
      pushToast({
        tone: 'success',
        title: `Purge complete: ${res.deleted_investigations} case(s) and ${res.deleted_artifacts} artifact(s) removed.`,
      });
    },
    onError: (err) => {
      setPurgeOpen(false);
      setActionErr(err instanceof ApiError ? `${err.message} (${err.code})` : 'Purge failed');
    },
  });

  if (isLoading) {
    return (
      <Card>
        <Card.Body className="p-5">
          <SkeletonText lines={4} />
        </Card.Body>
      </Card>
    );
  }

  if (error) {
    const ae = error instanceof ApiError ? error : null;
    return (
      <Banner tone="error" title="Unable to load tenant policy">
        {error.message} {ae?.code ? `(${ae.code})` : ''}
      </Banner>
    );
  }

  const retentionTargetLabel = retentionDays.trim()
    ? `artifacts older than ${retentionDays.trim()} days`
    : 'all expired tenant artifacts';

  return (
    <Card>
      <Card.Header className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <h3 className="text-base font-semibold text-ink-primary flex items-center gap-2">
            <Shield className="w-4 h-4 text-accent" aria-hidden="true" />
            <span>Organization Data &amp; AI Policy</span>
          </h3>
          <p className="text-xs text-ink-muted font-mono">
            Org: {data?.name} ({data?.slug}) · Global raw artifact storage:{' '}
            {String(data?.global_store_raw_email)}
          </p>
        </div>
        <Chip
          label={allowAi ? 'Opt-in AI Allowed' : 'Zero Third-Party AI Egress'}
          tone={allowAi ? 'warning' : 'pass'}
        />
      </Card.Header>

      <Card.Body className="p-4 sm:p-5 space-y-4">
        <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg border border-line-subtle bg-surface-inset text-xs cursor-pointer">
          <div className="space-y-0.5">
            <span className="text-sm font-medium text-ink-primary block">
              Store Raw Email Artifacts
            </span>
            <span className="text-xs text-ink-secondary block">
              Retain uploaded .eml/.msg source files inside tenant-isolated storage.
            </span>
          </div>
          <input
            type="checkbox"
            disabled={!canEdit}
            checked={storeRaw}
            onChange={(e) => setDraftStoreRaw(e.target.checked)}
            className="w-4 h-4 rounded border-line-control bg-surface-raised text-accent focus:ring-2 focus:ring-focus-ring"
          />
        </label>

        <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg border border-line-subtle bg-surface-inset text-xs cursor-pointer">
          <div className="space-y-0.5">
            <span className="text-sm font-medium text-ink-primary block">
              Allow Third-Party AI Egress (Opt-in)
            </span>
            <span className="text-xs text-ink-secondary block">
              Disabled by default. When enabled, authorized analysts may explicitly trigger bounded LLM forensic narration via external providers.
            </span>
          </div>
          <input
            type="checkbox"
            aria-label="Allow Third-Party AI Egress"
            disabled={!canEdit}
            checked={allowAi}
            onChange={(e) => setDraftAllowAi(e.target.checked)}
            className="w-4 h-4 rounded border-line-control bg-surface-raised text-accent focus:ring-2 focus:ring-focus-ring"
          />
        </label>

        <div className="max-w-xs space-y-1.5">
          <label htmlFor="retention-days" className="block text-xs font-medium text-ink-secondary">
            Data Retention Window (Days, blank = indefinite)
          </label>
          <input
            id="retention-days"
            type="number"
            min={1}
            max={3650}
            disabled={!canEdit}
            value={retentionDays}
            onChange={(e) => setDraftRetention(e.target.value)}
            placeholder="90"
            className="w-full min-h-[38px] rounded-md border border-line-control bg-surface-inset px-3 py-1.5 font-mono text-sm text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring disabled:opacity-60"
          />
        </div>

        {actionErr && (
          <Banner tone="error" title="Policy update failed">
            {actionErr}
          </Banner>
        )}

        <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-line-subtle">
          <button
            type="button"
            onClick={() => updateMutation.mutate()}
            disabled={!canEdit || updateMutation.isPending}
            className="min-h-[38px] px-4 py-1.5 rounded-md bg-accent text-accent-fg font-semibold text-xs hover:bg-accent-hover transition-colors disabled:opacity-50"
          >
            {updateMutation.isPending ? 'Saving…' : 'Save Tenant Policy'}
          </button>

          <button
            type="button"
            onClick={() => setPurgeOpen(true)}
            disabled={!canEdit || purgeMutation.isPending}
            className="inline-flex items-center gap-1.5 min-h-[38px] px-4 py-1.5 rounded-md border border-verdict-malicious-border bg-verdict-malicious-bg text-verdict-malicious-fg font-semibold text-xs hover:opacity-90 transition-opacity disabled:opacity-50"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{purgeMutation.isPending ? 'Purging…' : 'Run Expired Retention Purge'}</span>
          </button>
        </div>
      </Card.Body>

      <ConfirmDialog
        open={purgeOpen}
        onOpenChange={setPurgeOpen}
        title={`Purge ${retentionTargetLabel} for ${data?.name || 'tenant'}?`}
        description="This permanently deletes investigation records and raw email artifacts past the configured retention threshold. This operation is recorded in the audit ledger and cannot be undone."
        confirmLabel="Confirm Retention Purge"
        pending={purgeMutation.isPending}
        onConfirm={() => purgeMutation.mutateAsync()}
      />
    </Card>
  );
}
