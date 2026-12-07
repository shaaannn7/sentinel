import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Key, RefreshCw, ShieldOff, Trash2, UserPlus } from 'lucide-react';
import { api, ApiError } from '../../lib/api/client';
import type { UserCreateRequest } from '../../lib/api/types';

export function UsersKeysPanel() {
  const queryClient = useQueryClient();
  const usersQuery = useQuery({ queryKey: ['admin', 'users'], queryFn: () => api.users.list() });
  const keysQuery = useQuery({ queryKey: ['admin', 'keys'], queryFn: () => api.auth.keys.list() });

  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [userRole, setUserRole] = useState<UserCreateRequest['role']>('analyst');

  const [keyName, setKeyName] = useState('');
  const [keyRole, setKeyRole] = useState<'viewer' | 'analyst' | 'admin' | 'owner'>('analyst');
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [panelError, setPanelError] = useState<string | null>(null);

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
    },
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const updateUserRole = useMutation({
    mutationFn: ({ id, role }: { id: string; role: 'viewer' | 'analyst' | 'admin' | 'owner' }) =>
      api.users.updateRole(id, { role }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] }),
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const deleteUser = useMutation({
    mutationFn: (id: string) => api.users.remove(id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['admin', 'users'] }),
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const createKey = useMutation({
    mutationFn: () => api.auth.keys.create({ name: keyName.trim(), role: keyRole }),
    onSuccess: (res) => {
      setKeyName('');
      setRevealedKey(res.api_key);
      setPanelError(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'keys'] });
    },
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const rotateKey = useMutation({
    mutationFn: (id: string) => api.auth.keys.rotate(id),
    onSuccess: (res) => {
      setRevealedKey(res.api_key);
      setPanelError(null);
      void queryClient.invalidateQueries({ queryKey: ['admin', 'keys'] });
    },
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  const revokeKey = useMutation({
    mutationFn: (id: string) => api.auth.keys.revoke(id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['admin', 'keys'] }),
    onError: (e) => setPanelError(e instanceof ApiError ? `${e.message} (${e.code})` : e.message),
  });

  return (
    <div className="space-y-8">
      {panelError && (
        <div role="alert" className="p-3 rounded-lg border border-accent-red/30 bg-accent-red/10 text-xs text-accent-red font-mono">
          {panelError}
        </div>
      )}

      {revealedKey && (
        <div role="status" className="p-4 rounded-lg border border-accent-amber/40 bg-accent-amber/10 text-xs font-mono space-y-1">
          <div className="font-bold text-accent-amber">Copy new API key now (shown once):</div>
          <code className="block break-all text-text-primary bg-bg-primary p-2 rounded border border-border-default">
            {revealedKey}
          </code>
        </div>
      )}

      {/* Users & Roles */}
      <section className="space-y-4">
        <h3 className="text-base font-semibold text-text-primary flex items-center gap-2">
          <UserPlus className="w-4 h-4 text-accent-cyan" /> Tenant Members &amp; Roles
        </h3>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createUser.mutate();
          }}
          className="grid sm:grid-cols-2 lg:grid-cols-5 gap-2 text-xs p-4 rounded-lg border border-border-default bg-bg-primary/50"
        >
          <input
            type="email"
            required
            placeholder="user@company.org"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
          />
          <input
            type="text"
            required
            placeholder="Display Name"
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
          />
          <input
            type="password"
            placeholder="Password (12+ chars)"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
          />
          <select
            aria-label="New user role"
            value={userRole}
            onChange={(e) => setUserRole(e.target.value as UserCreateRequest['role'])}
            className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
          >
            <option value="viewer">viewer</option>
            <option value="analyst">analyst</option>
            <option value="admin">admin</option>
            <option value="owner">owner</option>
          </select>
          <button
            type="submit"
            disabled={createUser.isPending}
            className="rounded bg-accent-cyan text-bg-primary font-semibold px-3 py-1.5"
          >
            Add User
          </button>
        </form>

        <div className="overflow-x-auto rounded-lg border border-border-default bg-bg-primary/40">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-bg-tertiary/60 text-text-muted uppercase">
              <tr>
                <th className="p-2.5">Email</th>
                <th className="p-2.5">Name</th>
                <th className="p-2.5">Role</th>
                <th className="p-2.5">TOTP</th>
                <th className="p-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-default">
              {(usersQuery.data?.items || []).map((u) => (
                <tr key={u.id}>
                  <td className="p-2.5 text-text-primary">{u.email}</td>
                  <td className="p-2.5 text-text-secondary">{u.display_name}</td>
                  <td className="p-2.5">
                    <select
                      aria-label={`Role for ${u.email}`}
                      value={u.role}
                      onChange={(e) =>
                        updateUserRole.mutate({
                          id: u.id,
                          role: e.target.value as 'viewer' | 'analyst' | 'admin' | 'owner',
                        })
                      }
                      className="rounded border border-border-default bg-bg-secondary px-2 py-1 text-text-primary"
                    >
                      <option value="viewer">viewer</option>
                      <option value="analyst">analyst</option>
                      <option value="admin">admin</option>
                      <option value="owner">owner</option>
                    </select>
                  </td>
                  <td className="p-2.5">{u.totp_enabled ? 'Enabled' : 'Off'}</td>
                  <td className="p-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => deleteUser.mutate(u.id)}
                      aria-label={`Remove ${u.email}`}
                      className="p-1 rounded text-accent-red hover:bg-accent-red/10"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* API Keys */}
      <section className="space-y-4 border-t border-border-default pt-6">
        <h3 className="text-base font-semibold text-text-primary flex items-center gap-2">
          <Key className="w-4 h-4 text-accent-cyan" /> Tenant Scoped API Keys
        </h3>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            createKey.mutate();
          }}
          className="flex flex-wrap gap-2 text-xs p-4 rounded-lg border border-border-default bg-bg-primary/50"
        >
          <input
            type="text"
            required
            placeholder="Key label (e.g. siem-ingester)"
            value={keyName}
            onChange={(e) => setKeyName(e.target.value)}
            className="flex-1 min-w-[200px] rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
          />
          <select
            aria-label="New API key role"
            value={keyRole}
            onChange={(e) => setKeyRole(e.target.value as typeof keyRole)}
            className="rounded border border-border-default bg-bg-secondary px-2.5 py-1.5 text-text-primary"
          >
            <option value="viewer">viewer</option>
            <option value="analyst">analyst</option>
            <option value="admin">admin</option>
            <option value="owner">owner</option>
          </select>
          <button
            type="submit"
            disabled={createKey.isPending}
            className="rounded bg-accent-cyan text-bg-primary font-semibold px-4 py-1.5"
          >
            Issue API Key
          </button>
        </form>

        <div className="overflow-x-auto rounded-lg border border-border-default bg-bg-primary/40">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-bg-tertiary/60 text-text-muted uppercase">
              <tr>
                <th className="p-2.5">Name</th>
                <th className="p-2.5">Prefix</th>
                <th className="p-2.5">Role</th>
                <th className="p-2.5">Status</th>
                <th className="p-2.5 text-right">Lifecycle</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-default">
              {(keysQuery.data?.items || []).map((k) => (
                <tr key={k.id}>
                  <td className="p-2.5 text-text-primary">{k.name}</td>
                  <td className="p-2.5 text-accent-cyan">{k.key_prefix}***</td>
                  <td className="p-2.5">{k.role}</td>
                  <td className="p-2.5">{k.is_active ? 'Active' : 'Revoked'}</td>
                  <td className="p-2.5 text-right space-x-2">
                    <button
                      type="button"
                      onClick={() => rotateKey.mutate(k.id)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-border-default text-text-secondary hover:text-accent-cyan"
                    >
                      <RefreshCw className="w-3 h-3" /> Rotate
                    </button>
                    {k.is_active && (
                      <button
                        type="button"
                        onClick={() => revokeKey.mutate(k.id)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-accent-red/30 text-accent-red hover:bg-accent-red/10"
                      >
                        <ShieldOff className="w-3 h-3" /> Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
