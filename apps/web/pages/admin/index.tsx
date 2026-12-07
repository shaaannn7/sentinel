import React, { useState } from 'react';
import Head from 'next/head';
import Link from 'next/link';
import { FileCheck, Key, Plug, Send, Shield } from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import PageHeader from '../../src/components/PageHeader';
import { useAuth } from '../../src/lib/auth/AuthContext';
import { TenantSettingsPanel } from '../../src/components/admin/TenantSettingsPanel';
import { UsersKeysPanel } from '../../src/components/admin/UsersKeysPanel';
import { ConnectorsPanel } from '../../src/components/admin/ConnectorsPanel';
import { IntegrationsPanel } from '../../src/components/admin/IntegrationsPanel';
import { AuditLogsPanel } from '../../src/components/admin/AuditLogsPanel';

type AdminTab = 'tenant' | 'users' | 'connectors' | 'integrations' | 'audit';

export default function AdminPage() {
  const { isAuthenticated, principal } = useAuth();
  const [activeTab, setActiveTab] = useState<AdminTab>('tenant');

  const tabs: Array<{ id: AdminTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'tenant', label: 'Tenant & AI Policy', icon: Shield },
    { id: 'users', label: 'Users & API Keys', icon: Key },
    { id: 'connectors', label: 'Mail Connectors', icon: Plug },
    { id: 'integrations', label: 'Outbound & Rules', icon: Send },
    { id: 'audit', label: 'Audit Logs', icon: FileCheck },
  ];

  return (
    <AppShell>
      <Head>
        <title>Admin Console — SENTINEL</title>
      </Head>

      <div className="mx-auto max-w-6xl px-4 md:px-8 py-8 space-y-6">
        <PageHeader
          title="Tenant Administration & Governance"
          description="Manage tenant isolation policies, RBAC users, scoped API keys, read-only mail connectors, outbound rules, and immutable audit logs."
        />

        {!isAuthenticated && (
          <div role="status" className="rounded-lg border border-accent-amber/30 bg-accent-amber/10 p-4 text-xs flex items-center justify-between gap-4">
            <span className="text-accent-amber font-mono">
              Sign in as an authenticated admin or owner to view and modify tenant governance resources.
            </span>
            <Link href="/login?next=/admin" className="px-3 py-1.5 rounded bg-accent-cyan text-bg-primary font-semibold whitespace-nowrap">
              Sign In
            </Link>
          </div>
        )}

        {principal && (
          <div className="text-xs font-mono text-text-muted">
            Acting as <span className="text-text-primary">{principal.key_name}</span> · role{' '}
            <span className="text-accent-cyan uppercase">{principal.role}</span> · tenant{' '}
            <span className="text-text-primary">{principal.tenant_id}</span>
          </div>
        )}

        <div className="flex border-b border-border-default space-x-1 overflow-x-auto" role="tablist" aria-label="Admin sections">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                role="tab"
                type="button"
                aria-selected={selected}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2 px-4 py-3 text-xs md:text-sm font-medium border-b-2 whitespace-nowrap transition-colors ${
                  selected
                    ? 'border-accent-cyan text-accent-cyan bg-bg-secondary/40'
                    : 'border-transparent text-text-muted hover:text-text-secondary hover:bg-bg-hover'
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <div className="rounded-xl border border-border-default bg-bg-secondary p-6">
          {activeTab === 'tenant' && <TenantSettingsPanel />}
          {activeTab === 'users' && <UsersKeysPanel />}
          {activeTab === 'connectors' && <ConnectorsPanel />}
          {activeTab === 'integrations' && <IntegrationsPanel />}
          {activeTab === 'audit' && <AuditLogsPanel />}
        </div>
      </div>
    </AppShell>
  );
}
