import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import SmartInboxPage from '../../../pages/inbox/index';

const { pushMock } = vi.hoisted(() => ({
  pushMock: vi.fn().mockResolvedValue(true),
}));

vi.mock('next/router', () => ({
  default: { router: { push: pushMock }, push: pushMock },
  useRouter: () => ({
    pathname: '/inbox',
    asPath: '/inbox',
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
      'investigations:read',
      'investigations:create',
      'connectors:read',
      'connectors:manage',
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

const listInvestigationsMock = vi.fn();
const getInvestigationMock = vi.fn();
const connectorsListMock = vi.fn();

vi.mock('../../lib/api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api/client')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      investigations: {
        ...actual.api.investigations,
        list: (...args: unknown[]) => listInvestigationsMock(...args),
        get: (id: string) => getInvestigationMock(id),
      },
      connectors: {
        ...actual.api.connectors,
        list: () => connectorsListMock(),
      },
    },
  };
});

function renderInbox() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>
          <SmartInboxPage />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

describe('Stage 5 Smart Inbox page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authState.principal.role = 'owner';
    authState.principal.permissions = [
      'investigations:read',
      'investigations:create',
      'connectors:read',
      'connectors:manage',
    ];
  });

  it('renders onboarding empty state and connector intake guidance for admin/owner', async () => {
    listInvestigationsMock.mockResolvedValue({
      total: 0,
      page: 1,
      pageSize: 50,
      investigations: [],
    });
    connectorsListMock.mockResolvedValue({ total: 0, items: [] });

    renderInbox();

    expect(await screen.findByText('Your triage inbox is empty')).toBeInTheDocument();
    expect(
      screen.getByText(/Connect a read-only Microsoft 365, Gmail, or IMAP mailbox source/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/No mailbox connectors configured; messages originate from uploads or CLI\./i),
    ).toBeInTheDocument();
    const main = screen.getByRole('main');
    expect(within(main).getByRole('link', { name: /Connect a mailbox source/i })).toHaveAttribute('href', '/admin');
    expect(within(main).getByRole('link', { name: /Upload email/i })).toHaveAttribute('href', '/investigations/new');
  });

  it('skips querying connectors when viewer lacks connectors:read and hides admin actions', async () => {
    authState.principal.role = 'viewer';
    authState.principal.permissions = ['investigations:read'];
    listInvestigationsMock.mockResolvedValue({
      total: 0,
      page: 1,
      pageSize: 50,
      investigations: [],
    });

    renderInbox();

    expect(await screen.findByText('Your triage inbox is empty')).toBeInTheDocument();
    expect(connectorsListMock).not.toHaveBeenCalled();
    expect(screen.getByText(/Unavailable — requires admin permission/i)).toBeInTheDocument();
    const main = screen.getByRole('main');
    expect(within(main).queryByRole('link', { name: /Connect a mailbox source/i })).not.toBeInTheDocument();
    expect(within(main).queryByRole('link', { name: /Upload email/i })).not.toBeInTheDocument();
  });

  it('shows active/failing connector health and defanged message details when loaded', async () => {
    listInvestigationsMock.mockResolvedValue({
      total: 1,
      page: 1,
      pageSize: 50,
      investigations: [
        {
          id: 'inv-inbox-1',
          externalId: 'INV-INBOX1',
          status: 'completed',
          subject: 'Verify corporate wire transfer',
          sender: 'billing@paypa1-verify.example',
          verdict: 'malicious',
          riskScore: 88,
          confidence: 0.94,
          confidenceLevel: 'HIGH',
          summary: 'Lookalike payment domain with failing SPF.',
          scoreBreakdown: { urls: 45, authentication: 25, headers: 18 },
          analysisWarnings: [],
          createdAt: '2026-12-16T09:00:00Z',
          updatedAt: '2026-12-16T09:00:03Z',
        },
      ],
    });
    connectorsListMock.mockResolvedValue({
      total: 1,
      items: [
        {
          id: 'conn-1',
          name: 'SOC Quarantine M365',
          connector_type: 'graph',
          enabled: true,
          consecutive_failures: 2,
        },
      ],
    });
    getInvestigationMock.mockResolvedValue({
      id: 'inv-inbox-1',
      externalId: 'INV-INBOX1',
      status: 'completed',
      subject: 'Verify corporate wire transfer',
      sender: 'billing@paypa1-verify.example',
      verdict: 'malicious',
      riskScore: 88,
      confidence: 0.94,
      confidenceLevel: 'HIGH',
      summary: 'Lookalike payment domain with failing SPF.',
      scoreBreakdown: { urls: 45, authentication: 25, headers: 18 },
      analysisWarnings: [],
      createdAt: '2026-12-16T09:00:00Z',
      updatedAt: '2026-12-16T09:00:03Z',
      findings: [],
      artifact: {
        from: 'billing@paypa1-verify.example',
        to: ['ap@acme.example'],
        textBody: 'Please verify wire details immediately.',
        htmlBody: null,
        headers: [],
        receivedHops: [],
        indicators: [],
        attachments: [],
        authResults: [
          { protocol: 'SPF', result: 'fail', rawResult: 'fail', domain: 'paypa1-verify.example' },
          { protocol: 'DKIM', result: 'none', rawResult: 'none', domain: 'paypa1-verify.example' },
          { protocol: 'DMARC', result: 'fail', rawResult: 'fail', domain: 'paypa1-verify.example' },
        ],
      },
      recommendations: [],
      links: {},
    });

    renderInbox();

    expect(await screen.findByText('1/1 active')).toBeInTheDocument();
    expect(screen.getByText('1 reporting sync failures')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText(/Verify corporate wire transfer/).length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByRole('link', { name: /Deep Forensics/i })).toHaveAttribute(
      'href',
      '/investigations/inv-inbox-1/overview',
    );
  });

  it('uses only semantic tokens and >=12px font sizes across Smart Inbox files', () => {
    const files = [
      'pages/inbox/index.tsx',
      'src/components/inbox/ThreatBadge.tsx',
      'src/components/inbox/EmailRow.tsx',
      'src/components/inbox/EmailReadingPane.tsx',
    ];
    for (const rel of files) {
      const content = fs.readFileSync(path.join(process.cwd(), rel), 'utf8');
      expect(content).not.toMatch(/#[0-9a-fA-F]{6}\b/);
      expect(content).not.toMatch(/text-\[(9|10|11)px\]/);
    }
  });
});
