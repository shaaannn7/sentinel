import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import SettingsPage from '../../../pages/settings/index';

const { pushMock } = vi.hoisted(() => ({
  pushMock: vi.fn().mockResolvedValue(true),
}));

vi.mock('next/router', () => ({
  default: { router: { push: pushMock }, push: pushMock },
  useRouter: () => ({
    pathname: '/settings',
    asPath: '/settings',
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
    role: 'viewer',
    key_name: 'viewer@sentinel.local',
    user_id: 'usr-viewer',
    key_id: null,
    permissions: ['investigations:read'],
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

const healthReadyMock = vi.fn();
const brainStatusMock = vi.fn();

vi.mock('../../lib/api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api/client')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      health: {
        ...actual.api.health,
        ready: () => healthReadyMock(),
      },
      brain: {
        ...actual.api.brain,
        status: () => brainStatusMock(),
      },
    },
  };
});

function renderSettings() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>
          <SettingsPage />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

describe('Stage 5 Settings page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authState.principal.role = 'viewer';
    authState.principal.permissions = ['investigations:read'];
    healthReadyMock.mockResolvedValue({ ready: true });
    brainStatusMock.mockResolvedValue({ version: '2.1.0' });
  });

  it('skips brain status call when brain:read is absent and shows honest diagnostics', async () => {
    renderSettings();

    fireEvent.click(screen.getByRole('tab', { name: /System Diagnostics/i }));
    expect(await screen.findByText('Restricted (brain:read)')).toBeInTheDocument();
    expect(brainStatusMock).not.toHaveBeenCalled();
    expect(screen.queryByText('—')).not.toBeInTheDocument();
  });

  it('uses only semantic tokens and >=12px font sizes on Settings page', () => {
    const content = fs.readFileSync(path.join(process.cwd(), 'pages/settings/index.tsx'), 'utf8');
    expect(content).not.toMatch(/#[0-9a-fA-F]{6}\b/);
    expect(content).not.toMatch(/text-\[(9|10|11)px\]/);
  });
});
