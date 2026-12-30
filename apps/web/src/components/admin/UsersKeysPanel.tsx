import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Key, RefreshCw, ShieldOff, Trash2, UserPlus } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import type { UserCreateRequest } from '../../lib/api/types';
import { Banner } from '../ui/Banner';
import { Card } from '../ui/Card';
import { Chip } from '../ui/Chip';
import { CopyButton } from '../ui/CopyButton';
import { SkeletonRows } from '../ui/Skeleton';
import { useToast } from '../ui/Toast';
import { ConfirmDialog } from './ConfirmDialog';

interface PendingTarget {
  kind: 'delete-user' | 'rotate-key' | 'revoke-key';
  id: string;
  label: string;
}

export function UsersKeysPanel({
  canManageUsers = true,
  canManageKeys = true,
}: {
  canManageUsers?: boolean;
  canManageKeys?: boolean;
}) {
  const queryClient = useQueryClient();
  const { pushToast } = useToast();

  const usersQuery = useQuery({
    queryKey: ['admin', 'users'],
    queryFn: () => api.users.list(),
    enabled: canManageUsers,
  });
  const keysQuery = useQuery({
    queryKey: ['admin', 'keys'],
    queryFn: () => api.auth.keys.list(),
    enabled: canManageKeys,
  });

  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [userRole, setUserRole] = useState<UserCreateRequest['role']>('analyst');

  const [keyName, setKeyName] = useState('');
  const [keyRole, setKeyRole] = useState<'viewer' | 'analyst' | 'admin' | 'owner'>('analyst');
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [panelError, setPanelError] = useState<string | null>(null);
  const [pendingTarget, setPendingTarget] = useState<PendingTarget | null>(null);

  const createUser = useMutation({
    mutationFn: () =>
      api.users.create({
        email: email.trim(),
        display_name: displayName.trim(),
        password: password || null,
        role: userRole,
      }),
    onSuccess: () => {
      setEmail('');
      setDisplayName('');
      setPassword('');
      setPanelError(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] });
      pushToast({ tone: 'success', title: 'Member account created.' });
    },
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const updateUserRole = useMutation({
    mutationFn: ({ id, role }: { id: string; role: 'viewer' | 'analyst' | 'admin' | 'owner' }) =>
      api.users.updateRole(id, { role }),
    onSuccess: () => {
      setPanelError(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] });
      pushToast({ tone: 'success', title: 'Updated member role.' });
    },
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const deleteUser = useMutation({
    mutationFn: (id: string) => api.users.remove(id),
    onSuccess: () => {
      setPanelError(null);
      setPendingTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] });
      pushToast({ tone: 'success', title: 'Removed member account.' });
    },
    onError: (e) => {
      setPendingTarget(null);
      setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const createKey = useMutation({
    mutationFn: () => api.auth.keys.create({ name: keyName.trim(), role: keyRole }),
    onSuccess: (res) => {
      setKeyName('');
      setRevealedKey(res.api_key);
      setPanelError(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'keys'] });
      pushToast({ tone: 'success', title: 'Issued new API key. Copy it now before dismissing.' });
    },
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const rotateKey = useMutation({
    mutationFn: (id: string) => api.auth.keys.rotate(id),
    onSuccess: (res) => {
      setRevealedKey(res.api_key);
      setPanelError(null);
      setPendingTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'keys'] });
      pushToast({ tone: 'success', title: 'Rotated API key. Copy the new secret now.' });
    },
    onError: (e) => {
      setPendingTarget(null);
      setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const revokeKey = useMutation({
    mutationFn: (id: string) => api.auth.keys.revoke(id),
    onSuccess: () => {
      setPanelError(null);
      setPendingTarget(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'keys'] });
      pushToast({ tone: 'success', title: 'API key revoked.' });
    },
    onError: (e) => {
      setPendingTarget(null);
      setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message);
    },
  });

  const handleConfirmPending = async () => {
    if (!pendingTarget) return;
    if (pendingTarget.kind === 'delete-user') {
      await deleteUser.mutateAsync(pendingTarget.id);
    } else if (pendingTarget.kind === 'rotate-key') {
      await rotateKey.mutateAsync(pendingTarget.id);
    } else {
      await revokeKey.mutateAsync(pendingTarget.id);
    }
  };

  const pendingBusy = deleteUser.isPending || rotateKey.isPending || revokeKey.isPending;

  return (
    <div className="space-y-6">
      {panelError && (
        <Banner tone="error" title="Identity & key action failed">
          {panelError}
        </Banner>
      )}

      {revealedKey && (
        <Banner tone="warning" title="Copy new API key now (shown once)">
          <div className="space-y-2 pt-1">
            <p className="text-xs">
              This secret cannot be retrieved again after you dismiss this notice. Subsequent views show only the masked prefix.
            </p>
            <div className="flex flex-wrap items-center gap-2 rounded-md border border-line-default bg-surface-inset p-2.5">
              <code className="flex-1 min-w-0 font-mono text-xs text-ink-primary break-all">
                {revealedKey}
              </code>
              <CopyButton value={revealedKey} label="Copy secret" />
              <button
                type="button"
                onClick={() => setRevealedKey(null)}
                className="min-h-[32px] px-2.5 py-1 rounded border border-line-control bg-surface-elevated text-xs font-medium text-ink-primary"
              >
                Dismiss secret
              </button>
            </div>
          </div>
        </Banner>
      )}

      {canManageUsers && (
        <Card>
          <Card.Header>
            <h3 className="text-base font-semibold text-ink-primary flex items-center gap-2">
              <UserPlus className="w-4 h-4 text-accent" aria-hidden="true" />
              <span>Tenant Members &amp; Roles</span>
            </h3>
          </Card.Header>
          <Card.Body className="p-4 sm:p-5 space-y-4">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                createUser.mutate();
              }}
              className="grid sm:grid-cols-2 lg:grid-cols-5 gap-2.5 text-xs p-3.5 rounded-lg border border-line-subtle bg-surface-inset"
            >
              <input
                type="email"
                required
                aria-label="New member email"
                placeholder="user@company.org"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
              />
              <input
                type="text"
                required
                aria-label="New member display name"
                placeholder="Display Name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
              />
              <input
                type="password"
                aria-label="New member password"
                placeholder="Password (12+ chars)"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
              />
              <select
                aria-label="New user role"
                value={userRole}
                onChange={(e) => setUserRole(e.target.value as UserCreateRequest['role'])}
                className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
              >
                <option value="viewer">viewer</option>
                <option value="analyst">analyst</option>
                <option value="admin">admin</option>
                <option value="owner">owner</option>
              </select>
              <button
                type="submit"
                disabled={createUser.isPending}
                className="min-h-[38px] rounded-md bg-accent-fill text-accent-fill-fg font-semibold px-3 py-1.5 hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
              >
                {createUser.isPending ? 'Adding…' : 'Add User'}
              </button>
            </form>

            {usersQuery.isLoading ? (
              <SkeletonRows rows={3} />
            ) : (
              <div className="overflow-x-auto rounded-md border border-line-subtle">
                <table className="w-full text-left text-xs font-mono border-collapse">
                  <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                    <tr>
                      <th scope="col" className="px-3 py-2.5">Email</th>
                      <th scope="col" className="px-3 py-2.5">Name</th>
                      <th scope="col" className="px-3 py-2.5">Role</th>
                      <th scope="col" className="px-3 py-2.5">TOTP MFA</th>
                      <th scope="col" className="px-3 py-2.5 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line-subtle">
                    {(usersQuery.data?.items || []).map((u) => (
                      <tr key={u.id} className="hover:bg-surface-elevated/40 transition-colors">
                        <td className="px-3 py-2.5 text-ink-primary">{u.email}</td>
                        <td className="px-3 py-2.5 text-ink-secondary">{u.display_name}</td>
                        <td className="px-3 py-2.5">
                          <select
                            aria-label={`Role for ${u.email}`}
                            value={u.role}
                            onChange={(e) =>
                              updateUserRole.mutate({
                                id: u.id,
                                role: e.target.value as 'viewer' | 'analyst' | 'admin' | 'owner',
                              })
                            }
                            className="min-h-[32px] rounded border border-line-control bg-surface-inset px-2 py-1 text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
                          >
                            <option value="viewer">viewer</option>
                            <option value="analyst">analyst</option>
                            <option value="admin">admin</option>
                            <option value="owner">owner</option>
                          </select>
                        </td>
                        <td className="px-3 py-2.5">
                          <Chip
                            label={u.totp_enabled ? 'Enabled' : 'Off'}
                            tone={u.totp_enabled ? 'pass' : 'neutral'}
                          />
                        </td>
                        <td className="px-3 py-2.5 text-right">
                          <button
                            type="button"
                            onClick={() =>
                              setPendingTarget({
                                kind: 'delete-user',
                                id: u.id,
                                label: u.email,
                              })
                            }
                            aria-label={`Remove ${u.email}`}
                            className="inline-flex items-center justify-center min-h-[32px] px-2 py-1 rounded border border-verdict-malicious-border bg-verdict-malicious-bg text-verdict-malicious-fg hover:opacity-90 transition-opacity"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card.Body>
        </Card>
      )}

      {canManageKeys && (
        <Card>
          <Card.Header className="space-y-0.5">
            <h3 className="text-base font-semibold text-ink-primary flex items-center gap-2">
              <Key className="w-4 h-4 text-accent" aria-hidden="true" />
              <span>Tenant Scoped API Keys</span>
            </h3>
            <p className="text-xs text-ink-muted">
              Full key secrets are revealed once upon issuance or rotation and masked afterward.
            </p>
          </Card.Header>
          <Card.Body className="p-4 sm:p-5 space-y-4">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                createKey.mutate();
              }}
              className="flex flex-wrap gap-2.5 text-xs p-3.5 rounded-lg border border-line-subtle bg-surface-inset"
            >
              <input
                type="text"
                required
                aria-label="New API key label"
                placeholder="Key label (e.g. siem-ingester)"
                value={keyName}
                onChange={(e) => setKeyName(e.target.value)}
                className="flex-1 min-w-[200px] min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary placeholder:text-ink-muted focus:outline-none focus:ring-2 focus:ring-focus-ring"
              />
              <select
                aria-label="New API key role"
                value={keyRole}
                onChange={(e) => setKeyRole(e.target.value as typeof keyRole)}
                className="min-h-[38px] rounded-md border border-line-control bg-surface-raised px-2.5 py-1.5 text-xs text-ink-primary focus:outline-none focus:ring-2 focus:ring-focus-ring"
              >
                <option value="viewer">viewer</option>
                <option value="analyst">analyst</option>
                <option value="admin">admin</option>
                <option value="owner">owner</option>
              </select>
              <button
                type="submit"
                disabled={createKey.isPending}
                className="min-h-[38px] rounded-md bg-accent-fill text-accent-fill-fg font-semibold px-4 py-1.5 hover:bg-accent-fill-hover transition-colors disabled:opacity-50"
              >
                {createKey.isPending ? 'Issuing…' : 'Issue API Key'}
              </button>
            </form>

            {keysQuery.isLoading ? (
              <SkeletonRows rows={3} />
            ) : (
              <div className="overflow-x-auto rounded-md border border-line-subtle">
                <table className="w-full text-left text-xs font-mono border-collapse">
                  <thead className="bg-surface-elevated border-b border-line-default text-ink-secondary font-semibold">
                    <tr>
                      <th scope="col" className="px-3 py-2.5">Name</th>
                      <th scope="col" className="px-3 py-2.5">Masked Prefix</th>
                      <th scope="col" className="px-3 py-2.5">Role</th>
                      <th scope="col" className="px-3 py-2.5">Status</th>
                      <th scope="col" className="px-3 py-2.5 text-right">Lifecycle</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line-subtle">
                    {(keysQuery.data?.items || []).map((k) => (
                      <tr key={k.id} className="hover:bg-surface-elevated/40 transition-colors">
                        <td className="px-3 py-2.5 text-ink-primary">{k.name}</td>
                        <td className="px-3 py-2.5 text-accent">{k.key_prefix}***</td>
                        <td className="px-3 py-2.5 text-ink-secondary">{k.role}</td>
                        <td className="px-3 py-2.5">
                          <Chip
                            label={k.is_active ? 'Active' : 'Revoked'}
                            tone={k.is_active ? 'pass' : 'neutral'}
                          />
                        </td>
                        <td className="px-3 py-2.5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() =>
                                setPendingTarget({
                                  kind: 'rotate-key',
                                  id: k.id,
                                  label: `${k.name} (${k.key_prefix}***)`,
                                })
                              }
                              className="inline-flex items-center gap-1 min-h-[30px] px-2.5 py-1 rounded border border-line-control bg-surface-raised text-ink-secondary hover:text-ink-primary"
                            >
                              <RefreshCw className="w-3 h-3" aria-hidden="true" />
                              <span>Rotate</span>
                            </button>
                            {k.is_active && (
                              <button
                                type="button"
                                onClick={() =>
                                  setPendingTarget({
                                    kind: 'revoke-key',
                                    id: k.id,
                                    label: `${k.name} (${k.key_prefix}***)`,
                                  })
                                }
                                className="inline-flex items-center gap-1 min-h-[30px] px-2.5 py-1 rounded border border-verdict-malicious-border bg-verdict-malicious-bg text-verdict-malicious-fg hover:opacity-90"
                              >
                                <ShieldOff className="w-3 h-3" aria-hidden="true" />
                                <span>Revoke</span>
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card.Body>
        </Card>
      )}

      <ConfirmDialog
        open={Boolean(pendingTarget)}
        onOpenChange={(open) => {
          if (!open) setPendingTarget(null);
        }}
        title={
          pendingTarget?.kind === 'delete-user'
            ? `Remove member ${pendingTarget.label}?`
            : pendingTarget?.kind === 'rotate-key'
              ? `Rotate API key ${pendingTarget.label}?`
              : `Revoke API key ${pendingTarget?.label || ''}?`
        }
        description={
          pendingTarget?.kind === 'delete-user'
            ? 'This permanently removes workspace login access for this member and records an immutable audit event.'
            : pendingTarget?.kind === 'rotate-key'
              ? 'Rotating issues a new one-time secret and immediately invalidates the prior secret.'
              : 'Revoking immediately disables all integrations or scripts using this API key.'
        }
        confirmLabel={
          pendingTarget?.kind === 'delete-user'
            ? 'Confirm Remove User'
            : pendingTarget?.kind === 'rotate-key'
              ? 'Confirm Rotate Key'
              : 'Confirm Revoke Key'
        }
        tone={pendingTarget?.kind === 'rotate-key' ? 'primary' : 'danger'}
        pending={pendingBusy}
        onConfirm={handleConfirmPending}
      />
    </div>
  );
}
