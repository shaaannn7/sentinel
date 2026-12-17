import React, { useMemo, useRef, useState } from 'react';
import Head from 'next/head';
import { Bell, FileCheck, Plug, Settings, Shield } from 'lucide-react';
import AppShell from '../../src/components/AppShell';
import { AuditLogsPanel } from '../../src/components/admin/AuditLogsPanel';
import { ConnectorsPanel } from '../../src/components/admin/ConnectorsPanel';
import { IntegrationsPanel } from '../../src/components/admin/IntegrationsPanel';
import { TenantSettingsPanel } from '../../src/components/admin/TenantSettingsPanel';
import { UsersKeysPanel } from '../../src/components/admin/UsersKeysPanel';
import { ForbiddenShell } from '../../src/components/navigation/ForbiddenShell';
import { Page } from '../../src/components/ui/Page';
import { cn } from '../../src/components/ui/cn';
import { useAuth } from '../../src/lib/auth/AuthContext';

type AdminTabId = 'policy' | 'users' | 'connectors' | 'integrations' | 'audit';

interface AdminTabDef {
  id: AdminTabId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  visible: boolean;
}

export default function AdminConsolePage() {
  const { principal, hasPermission } = useAuth();

  const canTenantSettings = hasPermission('tenant:settings');
  const canManageUsers = hasPermission('users:manage');
  const canManageKeys = hasPermission('keys:manage');
  const canReadConnectors = hasPermission('connectors:read');
  const canManageConnectors = hasPermission('connectors:manage');
  const canReadIntegrations = hasPermission('integrations:read');
  const canManageIntegrations = hasPermission('integrations:manage');
  const canReadAudit = hasPermission('audit:read');

  const tabs = useMemo<AdminTabDef[]>(
    () =>
      [
        {
          id: 'policy' as const,
          label: 'Tenant & Retention Policy',
          icon: Settings,
          visible: canTenantSettings,
        },
        {
          id: 'users' as const,
          label: 'Users & API Keys',
          icon: Shield,
          visible: canManageUsers || canManageKeys,
        },
        {
          id: 'connectors' as const,
          label: 'Mail Connectors',
          icon: Plug,
          visible: canReadConnectors || canManageConnectors,
        },
        {
          id: 'integrations' as const,
          label: 'Outbound Alerts',
          icon: Bell,
          visible: canReadIntegrations || canManageIntegrations,
        },
        {
          id: 'audit' as const,
          label: 'Audit Logs',
          icon: FileCheck,
          visible: canReadAudit,
        },
      ].filter((t) => t.visible),
    [
      canTenantSettings,
      canManageUsers,
      canManageKeys,
      canReadConnectors,
      canManageConnectors,
      canReadIntegrations,
      canManageIntegrations,
      canReadAudit,
    ],
  );

  const [selectedTab, setSelectedTab] = useState<AdminTabId>('policy');
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  if (tabs.length === 0) {
    return (
      <ForbiddenShell
        routeLabel="Admin Console"
        currentRole={principal?.role || 'viewer'}
        requiredRoleLabel="Admin or Owner"
        requiredPermission="tenant:settings"
      />
    );
  }

  const activeTab = tabs.some((t) => t.id === selectedTab) ? selectedTab : tabs[0].id;

  const handleTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = tabs.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      setSelectedTab(tabs[nextIdx].id);
      tabRefs.current[nextIdx]?.focus();
    }
  };

  return (
    <AppShell routeLabel="Admin Console">
      <Head>
        <title>Admin Console — SENTINEL</title>
      </Head>

      <Page.Frame>
        <Page.Header
          title="Tenant Admin & Governance"
          description="Control data storage & retention, RBAC accounts & API keys, mail ingestion connectors, outbound alerts, and immutable audit telemetry."
        />

        <div
          role="tablist"
          aria-label="Admin configuration sections"
          className="flex border-b border-line-subtle gap-1 overflow-x-auto"
        >
          {tabs.map((tab, idx) => {
            const Icon = tab.icon;
            const selected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[idx] = el;
                }}
                id={`admin-tab-${tab.id}`}
                role="tab"
                type="button"
                aria-selected={selected}
                aria-controls={`admin-panel-${tab.id}`}
                tabIndex={selected ? 0 : -1}
                onClick={() => setSelectedTab(tab.id)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
                className={cn(
                  'inline-flex items-center gap-2 px-3.5 min-h-[42px] text-xs sm:text-sm font-medium border-b-2 whitespace-nowrap rounded-t-md transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus-ring',
                  selected
                    ? 'border-accent text-accent bg-surface-raised'
                    : 'border-transparent text-ink-secondary hover:text-ink-primary hover:bg-surface-elevated/60',
                )}
              >
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <Page.Body>
          <div
            key={activeTab}
            role="tabpanel"
            id={`admin-panel-${activeTab}`}
            aria-labelledby={`admin-tab-${activeTab}`}
            className="sentinel-tab-panel"
          >
            {activeTab === 'policy' && <TenantSettingsPanel canEdit={canTenantSettings} />}
            {activeTab === 'users' && (
              <UsersKeysPanel canManageUsers={canManageUsers} canManageKeys={canManageKeys} />
            )}
            {activeTab === 'connectors' && <ConnectorsPanel canManage={canManageConnectors} />}
            {activeTab === 'integrations' && (
              <IntegrationsPanel canManage={canManageIntegrations} />
            )}
            {activeTab === 'audit' && <AuditLogsPanel />}
          </div>
        </Page.Body>
      </Page.Frame>
    </AppShell>
  );
}
