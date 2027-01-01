import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import AppShell from '../AppShell';
import { ConsoleRouteGuard } from './ConsoleRouteGuard';
import LoginPage from '../../../pages/login';
import { ApiError } from '../../lib/api/client';

const pushMock = vi.fn().mockResolvedValue(true);
const replaceMock = vi.fn().mockResolvedValue(true);
let mockRouter = {
  pathname: '/',
  asPath: '/',
  query: {} as Record<string, string>,
  push: pushMock,
  replace: replaceMock,
};

vi.mock('next/router', () => ({
  useRouter: () => mockRouter,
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
    permissions: ['investigations:read', 'brain:read'],
  } as {
    actor_type: string;
    is_authenticated: boolean;
    tenant_id: string;
    role: string;
    key_name: string;
    user_id: string | null;
    key_id: string | null;
    permissions: string[];
  } | null,
  isLoading: false,
  isAuthenticated: true,
  sessionExpired: false,
  demoModeDetected: false,
  tenantLabel: 'Default Workspace',
  hasPermission: (perm: string) => Boolean(authState.principal?.permissions.includes(perm)),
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

const listInvestigationsMock = vi.fn().mockResolvedValue({
  total: 1,
  page: 1,
  pageSize: 25,
  investigations: [
    {
      id: 'inv-1',
      externalId: 'INV-E01',
      status: 'completed',
      subject: 'Urgent billing reset',
      sender: 'support@paypa1-example.test',
      verdict: 'malicious',
      riskScore: 84,
      confidence: 0.9,
      confidenceLevel: 'HIGH',
      summary: 'Matched spoofed billing domain',
      scoreBreakdown: {},
      analysisWarnings: [],
      createdAt: '2026-12-13T10:00:00Z',
      updatedAt: '2026-12-13T10:00:05Z',
    },
  ],
});

const readyHealthMock = vi.fn().mockResolvedValue({
  ready: true,
  queue: { mode: 'sync', queued: 2, failed: 0 },
  checks: {},
});

vi.mock('../../lib/api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api/client')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      investigations: {
        ...actual.api.investigations,
        list: (...args: unknown[]) => listInvestigationsMock(...args),
      },
      health: {
        ...actual.api.health,
        ready: () => readyHealthMock(),
      },
    },
  };
});

function renderWithProviders(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>{ui}</ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

describe('Stage 2 AppShell, CommandPalette, Route Guard, and LoginPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockRouter = {
      pathname: '/',
      asPath: '/',
      query: {},
      push: pushMock,
      replace: replaceMock,
    };
    authState.isLoading = false;
    authState.isAuthenticated = true;
    authState.sessionExpired = false;
    authState.demoModeDetected = false;
    authState.tenantLabel = 'Default Workspace';
    authState.principal = {
      actor_type: 'user',
      is_authenticated: true,
      tenant_id: '00000000-0000-0000-0000-000000000001',
      role: 'viewer',
      key_name: 'viewer@sentinel.local',
      user_id: 'usr-viewer',
      key_id: null,
      permissions: ['investigations:read', 'brain:read'],
    };
  });

  it('redirects unauthenticated visits on protected routes to /login without mounting protected children', async () => {
    authState.isAuthenticated = false;
    authState.principal = null;
    mockRouter.pathname = '/investigations/new';
    mockRouter.asPath = '/investigations/new?source=mail';

    const childMountSpy = vi.fn();
    function ProtectedDummy() {
      childMountSpy();
      return <div>Secret Page Content</div>;
    }

    renderWithProviders(
      <ConsoleRouteGuard>
        <ProtectedDummy />
      </ConsoleRouteGuard>,
    );

    expect(childMountSpy).not.toHaveBeenCalled();
    expect(screen.queryByText('Secret Page Content')).not.toBeInTheDocument();
    await waitFor(() => {
      expect(replaceMock).toHaveBeenCalledWith(
        '/login?next=%2Finvestigations%2Fnew%3Fsource%3Dmail',
      );
    });
  });

  it('shows designed ForbiddenView when viewer navigates directly to /admin', async () => {
    mockRouter.pathname = '/admin';
    mockRouter.asPath = '/admin';
    const adminMountSpy = vi.fn();
    function AdminDummy() {
      adminMountSpy();
      return <div>Admin Secrets</div>;
    }

    renderWithProviders(
      <ConsoleRouteGuard>
        <AdminDummy />
      </ConsoleRouteGuard>,
    );

    expect(adminMountSpy).not.toHaveBeenCalled();
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Access restricted' })).toBeInTheDocument();
    });
    expect(screen.getByText('Admin or Owner')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Back to Overview' })).toHaveAttribute('href', '/');
  });

  it('renders plain-language navigation without legacy jargon, and opens session menu & shortcuts', () => {
    renderWithProviders(
      <AppShell>
        <div>Overview Body</div>
      </AppShell>,
    );

    expect(screen.getAllByText('Email investigation').length).toBeGreaterThan(0);
    expect(screen.queryByText(/Threat Interceptor/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/01 \/\//i)).not.toBeInTheDocument();
    expect(screen.queryByText('Admin Console')).not.toBeInTheDocument();
    expect(screen.queryByText('Workspace')).not.toBeInTheDocument();

    // Exact principal name visible for E2E & analyst clarity
    expect(screen.getAllByText('viewer@sentinel.local').length).toBeGreaterThan(0);

    // Non-input global shortcut `?` opens keyboard shortcuts help dialog
    fireEvent.keyDown(window, { key: '?' });
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText('Keyboard Shortcuts')).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByText('Keyboard Shortcuts')).not.toBeInTheDocument();

    // Shift + / also opens Keyboard Shortcuts rather than Command Palette
    fireEvent.keyDown(window, { key: '/', shiftKey: true });
    expect(screen.getByText('Keyboard Shortcuts')).toBeInTheDocument();
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
  });

  it('opens CommandPalette via Ctrl+K, debounces/fetches without logging, defangs senders, and ignores / inside inputs', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    renderWithProviders(
      <AppShell>
        <input aria-label="Filter input" />
      </AppShell>,
    );

    // Typing `/` inside input should NOT open CommandPalette
    const input = screen.getByLabelText('Filter input');
    input.focus();
    fireEvent.keyDown(input, { key: '/' });
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument();

    // Ctrl+K opens CommandPalette
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    const combobox = screen.getByRole('combobox');
    expect(combobox).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText('Urgent billing reset')).toBeInTheDocument();
    });
    expect(screen.getByText(/support\[at\]paypa1-example\[\.\]test/)).toBeInTheDocument();

    // Typing query triggers debounced search and never logs query text
    await act(async () => {
      fireEvent.change(combobox, { target: { value: 'billing' } });
      await new Promise((r) => setTimeout(r, 250));
    });

    expect(logSpy).not.toHaveBeenCalled();
    logSpy.mockRestore();

    // Escape closes dialog cleanly
    fireEvent.keyDown(combobox, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
    });
  });

  it('renders non-blocking session expiry banner with safe Re-authenticate return URL', () => {
    authState.sessionExpired = true;
    mockRouter.pathname = '/investigations';
    mockRouter.asPath = '/investigations?verdict=malicious';

    renderWithProviders(
      <AppShell>
        <div>Queue still visible</div>
      </AppShell>,
    );

    expect(screen.getByText('Session expired')).toBeInTheDocument();
    expect(screen.getByText('Queue still visible')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Re-authenticate' })).toHaveAttribute(
      'href',
      '/login?next=%2Finvestigations%3Fverdict%3Dmalicious',
    );
  });

  it('handles LoginPage locked account errors, uniform 401 errors, demo mode notice, and blocks //evil.com next', async () => {
    authState.isAuthenticated = false;
    authState.principal = null;
    authState.demoModeDetected = true;
    mockRouter.pathname = '/login';
    mockRouter.asPath = '/login?next=//evil.com';
    mockRouter.query = { next: '//evil.com' };

    authState.loginWithPassword
      .mockRejectedValueOnce(new ApiError('Invalid credentials', 401, {}, 'UNAUTHORIZED'))
      .mockRejectedValueOnce(new ApiError('Account locked', 423, {}, 'LOCKED'))
      .mockResolvedValueOnce(undefined);

    renderWithProviders(<LoginPage />);

    expect(screen.getByText('Demo mode active')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Email Address'), {
      target: { value: 'analyst@sentinel.local' },
    });
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'wrong-pass' },
    });

    // 1. 401 uniform non-leaking credential error
    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));
    await waitFor(() => {
      expect(screen.getByText('Sign-in failed')).toBeInTheDocument();
      expect(screen.getByText(/Invalid credentials\. Verify your email address/)).toBeInTheDocument();
    });

    // 2. 423 locked account state
    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));
    await waitFor(() => {
      expect(screen.getByText('Account temporarily locked')).toBeInTheDocument();
    });

    // 3. Success with malicious next=//evil.com redirects strictly to '/'
    fireEvent.click(screen.getByRole('button', { name: 'Sign In' }));
    await waitFor(() => {
      expect(pushMock).toHaveBeenCalledWith('/');
    });
  });

  it('enforces Stage 2 token & microtext hygiene across Stage 2 navigation and shell files', () => {
    const files = [
      path.resolve(__dirname, '../AppShell.tsx'),
      path.resolve(__dirname, './CommandPalette.tsx'),
      path.resolve(__dirname, './ShortcutsDialog.tsx'),
      path.resolve(__dirname, './ForbiddenView.tsx'),
      path.resolve(__dirname, './ConsoleRouteGuard.tsx'),
      path.resolve(__dirname, '../../../pages/login/index.tsx'),
    ];
    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      expect(content, `raw hex in ${path.basename(file)}`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
      expect(content, `<12px font in ${path.basename(file)}`).not.toMatch(
        /text-\[(?:9|10|11)px\]/,
      );
      expect(content, `console.log in ${path.basename(file)}`).not.toContain('console.log');
    }
  });
});
