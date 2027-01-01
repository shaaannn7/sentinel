import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import AdminConsolePage from '../../../pages/admin/index';

const { pushMock } = vi.hoisted(() => ({
  pushMock: vi.fn().mockResolvedValue(true),
}));

vi.mock('next/router', () => ({
  default: { router: { push: pushMock }, push: pushMock },
  useRouter: () => ({
    pathname: '/admin',
    asPath: '/admin',
    isReady: true,
    query: {},
    push: pushMock,
    replace: vi.fn().mockResolvedValue(true),
  }),
}));

const authState = {
  principal: {
    actor_type: 'user',
    is_authenticated: true,
    tenant_id: '00000000-0000-0000-0000-000000000001',
    role: 'owner',
    key_name: 'owner@sentinel.local',
    user_id: 'usr-owner',
    key_id: null,
    permissions: [
      'tenant:settings',
      'users:manage',
      'keys:manage',
      'connectors:read',
      'connectors:manage',
      'integrations:read',
      'integrations:manage',
      'audit:read',
    ],
  },
  isLoading: false,
  isAuthenticated: true,
  sessionExpired: false,
  demoModeDetected: false,
  tenantLabel: 'Default Workspace',
  hasPermission: (perm: string) => authState.principal.permissions.includes(perm),
  refreshPrincipal: vi.fn(),
  loginWithPassword: vi.fn(),
  loginWithApiKey: vi.fn(),
  logout: vi.fn().mockResolvedValue(undefined),
  clearSessionExpired: vi.fn(),
};

vi.mock('../../lib/auth/AuthContext', () => ({
  useAuth: () => authState,
  AuthProvider: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

const getSettingsMock = vi.fn();
const purgeExpiredMock = vi.fn();
const usersListMock = vi.fn();
const userRemoveMock = vi.fn();
const keysListMock = vi.fn();
const keyCreateMock = vi.fn();
const keyRevokeMock = vi.fn();
const connectorsListMock = vi.fn();
const integrationsListMock = vi.fn();
const auditListMock = vi.fn();

vi.mock('../../lib/api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api/client')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      tenant: {
        ...actual.api.tenant,
        getSettings: () => getSettingsMock(),
        updateSettings: vi.fn().mockResolvedValue({}),
        purgeExpired: () => purgeExpiredMock(),
      },
      users: {
        ...actual.api.users,
        list: () => usersListMock(),
        remove: (id: string) => userRemoveMock(id),
        create: vi.fn(),
        updateRole: vi.fn(),
      },
      auth: {
        ...actual.api.auth,
        keys: {
          ...actual.api.auth.keys,
          list: () => keysListMock(),
          create: (body: unknown) => keyCreateMock(body),
          revoke: (id: string) => keyRevokeMock(id),
          rotate: vi.fn(),
        },
      },
      connectors: {
        ...actual.api.connectors,
        list: () => connectorsListMock(),
        rotateKeys: vi.fn(),
        remove: vi.fn(),
      },
      integrations: {
        ...actual.api.integrations,
        list: () => integrationsListMock(),
        remove: vi.fn(),
      },
      audit: {
        ...actual.api.audit,
        list: (params: unknown) => auditListMock(params),
        exportLogs: vi.fn().mockResolvedValue(''),
      },
    },
  };
});

function renderAdmin() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>
          <AdminConsolePage />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

describe('Stage 5 Admin Console page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authState.principal.role = 'owner';
    authState.principal.permissions = [
      'tenant:settings',
      'users:manage',
      'keys:manage',
      'connectors:read',
      'connectors:manage',
      'integrations:read',
      'integrations:manage',
      'audit:read',
    ];
    getSettingsMock.mockResolvedValue({
      name: 'Default Workspace',
      slug: 'default',
      store_raw_email: true,
      allow_third_party_ai: false,
      retention_days: 90,
      global_store_raw_email: true,
    });
    purgeExpiredMock.mockResolvedValue({ deleted_investigations: 2, deleted_artifacts: 2 });
    usersListMock.mockResolvedValue({
      items: [
        {
          id: 'u1',
          email: 'analyst@sentinel.local',
          display_name: 'SOC Analyst',
          role: 'analyst',
          totp_enabled: false,
        },
      ],
    });
    keysListMock.mockResolvedValue({
      items: [
        {
          id: 'k1',
          name: 'siem-collector',
          key_prefix: 'snt_ab12',
          role: 'analyst',
          is_active: true,
        },
      ],
    });
    keyCreateMock.mockResolvedValue({
      api_key: 'snt_ab12_one_time_secret_token_999',
    });
    auditListMock.mockResolvedValue({
      items: [
        {
          id: 'a1',
          created_at: '2026-12-16T10:00:00Z',
          action: 'auth.login.succeeded',
          actor_id: 'owner@sentinel.local',
          actor_role: 'owner',
          resource_type: 'session',
          resource_id: 's1',
          request_id: 'req-123',
        },
        {
          id: 'a2',
          created_at: '2026-12-16T10:05:00Z',
          action: 'investigation.feedback_recorded',
          actor_id: 'owner@sentinel.local',
          actor_role: 'owner',
          resource_type: 'investigation',
          resource_id: 'inv-1',
          request_id: 'req-124',
        },
      ],
    });
  });

  it('blocks viewers/analysts cleanly with ForbiddenShell without leaking admin requests', () => {
    authState.principal.role = 'viewer';
    authState.principal.permissions = ['investigations:read', 'brain:read'];

    renderAdmin();

    expect(screen.getByText(/Access restricted/i)).toBeInTheDocument();
    expect(getSettingsMock).not.toHaveBeenCalled();
    expect(usersListMock).not.toHaveBeenCalled();
    expect(auditListMock).not.toHaveBeenCalled();
  });

  it('preserves E2E tenant policy & audit selectors and gates destructive actions behind target confirmations', async () => {
    renderAdmin();

    // E2E Policy heading
    expect(await screen.findByText('Organization Data & AI Policy')).toBeInTheDocument();

    // Destructive purge requires explicit confirmation naming retention target
    fireEvent.click(screen.getByRole('button', { name: /Run Expired Retention Purge/i }));
    expect(await screen.findByText(/Purge artifacts older than 90 days/i)).toBeInTheDocument();
    expect(purgeExpiredMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /Confirm Retention Purge/i }));
    await waitFor(() => expect(purgeExpiredMock).toHaveBeenCalledTimes(1));

    // Switch to Users & API Keys tab
    fireEvent.click(screen.getByRole('tab', { name: /Users & API Keys/i }));
    expect(await screen.findByText('analyst@sentinel.local')).toBeInTheDocument();
    expect(screen.getByText('snt_ab12***')).toBeInTheDocument();

    // Issue key reveals raw key once while leaving prefix masked in table
    fireEvent.change(screen.getByLabelText('New API key label'), {
      target: { value: 'soar-runner' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Issue API Key/i }));
    expect(await screen.findByText(/Copy new API key now \(shown once\)/i)).toBeInTheDocument();
    expect(screen.getByText('snt_ab12_one_time_secret_token_999')).toBeInTheDocument();

    // Revoke key requires target confirmation dialog
    fireEvent.click(screen.getByRole('button', { name: /Revoke/i }));
    expect(await screen.findByText(/Revoke API key siem-collector \(snt_ab12\*\*\*\)\?/i)).toBeInTheDocument();
    expect(keyRevokeMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /Confirm Revoke Key/i }));
    await waitFor(() => expect(keyRevokeMock).toHaveBeenCalledWith('k1'));

    // Switch to Audit Logs tab and confirm E2E audit events
    fireEvent.click(screen.getByRole('tab', { name: /Audit Logs/i }));
    expect(await screen.findByText('auth.login.succeeded')).toBeInTheDocument();
    expect(screen.getByText('investigation.feedback_recorded')).toBeInTheDocument();
  });

  it('uses only semantic tokens and >=12px text across Admin Console files', () => {
    const files = [
      'pages/admin/index.tsx',
      'src/components/admin/ConfirmDialog.tsx',
      'src/components/admin/TenantSettingsPanel.tsx',
      'src/components/admin/UsersKeysPanel.tsx',
      'src/components/admin/ConnectorsPanel.tsx',
      'src/components/admin/IntegrationsPanel.tsx',
      'src/components/admin/AuditLogsPanel.tsx',
    ];
    for (const rel of files) {
      const content = fs.readFileSync(path.join(process.cwd(), rel), 'utf8');
      expect(content).not.toMatch(/#[0-9a-fA-F]{6}\b/);
      expect(content).not.toMatch(/text-\[(9|10|11)px\]/);
    }
  });
});
