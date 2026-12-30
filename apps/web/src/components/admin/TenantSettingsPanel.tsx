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

function ToggleSwitch({
  checked,
  disabled,
  ariaLabel,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean;
  ariaLabel: string;
  onChange: (next: boolean) => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-5 w-10 shrink-0 items-center rounded-full border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring disabled:opacity-50 ${
        checked
          ? 'bg-accent-fill border-accent-fill'
          : 'bg-surface-inset border-line-control'
      }`}
    >
      <span
        aria-hidden="true"
        className={`pointer-events-none inline-block h-3.5 w-3.5 rounded-full transition-transform ${
          checked
            ? 'translate-x-[21px] bg-accent-fill-fg'
            : 'translate-x-[3px] bg-ink-muted'
        }`}
      />
    </button>
  );
}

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
    <Card className="max-w-3xl">
      <Card.Header className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold text-ink-primary flex items-center gap-2">
            <Shield className="w-4 h-4 text-accent" aria-hidden="true" />
            <span>Organization Data &amp; AI Policy</span>
          </h3>
          <p className="text-xs text-ink-muted">
            {data?.name} ({data?.slug}) · Global raw artifact storage:{' '}
            <span className="font-medium text-ink-secondary">
              {data?.global_store_raw_email ? 'enabled' : 'disabled'}
            </span>
          </p>
        </div>
        <Chip
          label={allowAi ? 'Opt-in AI Allowed' : 'Zero Third-Party AI Egress'}
          tone={allowAi ? 'warning' : 'pass'}
          variant="dot"
        />
      </Card.Header>

      <Card.Body className="p-0">
        <div className="divide-y divide-line-subtle">
          <div className="flex items-center justify-between gap-6 px-4 py-3.5 text-xs">
            <div className="space-y-0.5 min-w-0">
              <span className="text-sm font-medium text-ink-primary block">
                Store Raw Email Artifacts
              </span>
              <span className="text-xs text-ink-secondary block">
                Retain uploaded .eml/.msg source files inside tenant-isolated storage.
              </span>
            </div>
            <ToggleSwitch
              ariaLabel="Store Raw Email Artifacts"
              disabled={!canEdit}
              checked={storeRaw}
              onChange={(next) => setDraftStoreRaw(next)}
            />
          </div>

          <div className="flex items-center justify-between gap-6 px-4 py-3.5 text-xs">
            <div className="space-y-0.5 min-w-0">
              <span className="text-sm font-medium text-ink-primary block">
                Allow Third-Party AI Egress (Opt-in)
              </span>
              <span className="text-xs text-ink-secondary block">
                Disabled by default. When enabled, authorized analysts may explicitly trigger bounded LLM forensic narration via external providers.
              </span>
            </div>
            <ToggleSwitch
              ariaLabel="Allow Third-Party AI Egress"
              disabled={!canEdit}
              checked={allowAi}
              onChange={(next) => setDraftAllowAi(next)}
            />
          </div>

          <div className="px-4 py-3.5">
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
                className="w-full min-h-[34px] rounded-md border border-line-control bg-surface-inset px-3 py-1 text-sm tabular-nums text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring disabled:opacity-60"
              />
            </div>
          </div>
        </div>

        {actionErr && (
          <div className="px-4 pb-3">
            <Banner tone="error" title="Policy update failed">
              {actionErr}
            </Banner>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2.5 px-4 py-3 border-t border-line-subtle bg-surface-inset/40">
          <button
            type="button"
            onClick={() => updateMutation.mutate()}
            disabled={!canEdit || updateMutation.isPending}
            className="min-h-[34px] px-3.5 py-1.5 rounded-md bg-accent-fill text-accent-fill-fg font-medium text-xs hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
          >
            {updateMutation.isPending ? 'Saving…' : 'Save Tenant Policy'}
          </button>

          <button
            type="button"
            onClick={() => setPurgeOpen(true)}
            disabled={!canEdit || purgeMutation.isPending}
            className="inline-flex items-center gap-1.5 min-h-[34px] px-3.5 py-1.5 rounded-md border border-line-default bg-surface-raised text-verdict-malicious-fg font-medium text-xs hover:bg-verdict-malicious-bg hover:border-verdict-malicious-border transition-colors disabled:opacity-50"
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
