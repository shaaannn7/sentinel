import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import IndicatorsPage from '../../../pages/indicators/index';

const { replaceMock, pushMock, routerState } = vi.hoisted(() => ({
  replaceMock: vi.fn().mockResolvedValue(true),
  pushMock: vi.fn().mockResolvedValue(true),
  routerState: {
    pathname: '/indicators',
    asPath: '/indicators',
    isReady: true,
    query: {} as Record<string, string>,
  },
}));

vi.mock('next/router', () => ({
  default: { router: { push: pushMock }, push: pushMock },
  useRouter: () => ({
    ...routerState,
    push: pushMock,
    replace: replaceMock,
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
    permissions: ['investigations:read', 'investigations:create'],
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
    },
  };
});

function renderIndicators() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>
          <IndicatorsPage />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

describe('Stage 5 Threat Indicators page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    routerState.query = {};
    authState.principal.role = 'owner';
    authState.principal.permissions = ['investigations:read', 'investigations:create'];
  });

  it('deduplicates IOCs across cases, defangs values without links, and supports multi-case click-through', async () => {
    listInvestigationsMock.mockResolvedValue({
      total: 2,
      page: 1,
      pageSize: 50,
      investigations: [
        { id: 'inv-1', externalId: 'INV-CASE1', subject: 'First lure', verdict: 'malicious' },
        { id: 'inv-2', externalId: 'INV-CASE2', subject: 'Second lure', verdict: 'phishing' },
      ],
    });

    getInvestigationMock.mockImplementation((id: string) => {
      if (id === 'inv-1') {
        return Promise.resolve({
          id: 'inv-1',
          externalId: 'INV-CASE1',
          subject: 'First lure',
          sender: 'bad@evil-login.example',
          verdict: 'malicious',
          riskScore: 90,
          createdAt: '2026-12-16T10:00:00Z',
          artifact: {
            from: 'bad@evil-login.example',
            to: ['victim@acme.example'],
            textBody: 'Visit https://evil-login.example/auth',
            htmlBody: null,
            headers: [],
            receivedHops: [],
            attachments: [],
            authResults: [],
            indicators: [
              {
                id: 'ind-1',
                type: 'URL',
                value: 'https://evil-login.example/auth',
                threatVerdict: 'malicious',
                source: 'Rule engine',
                confidence: 0.95,
              },
            ],
          },
        });
      }
      return Promise.resolve({
        id: 'inv-2',
        externalId: 'INV-CASE2',
        subject: 'Second lure',
        sender: 'bad2@evil-login.example',
        verdict: 'phishing',
        riskScore: 76,
        createdAt: '2026-12-16T12:00:00Z',
        artifact: {
          from: 'bad2@evil-login.example',
          to: ['victim2@acme.example'],
          textBody: 'Visit https://EVIL-LOGIN.example/auth',
          htmlBody: null,
          headers: [],
          receivedHops: [],
          attachments: [],
          authResults: [],
          indicators: [
            {
              id: 'ind-2',
              type: 'URL',
              value: 'https://EVIL-LOGIN.example/auth',
              threatVerdict: 'phishing',
              source: 'MockVT',
              confidence: 0.85,
            },
            {
              id: 'ind-3',
              type: 'DOMAIN',
              value: 'legit-cdn.example',
              threatVerdict: 'benign',
              source: 'Rule engine',
              confidence: 0.2,
            },
          ],
        },
      });
    });

    renderIndicators();

    // Shared URL is deduplicated across inv-1 & inv-2 with 2 linked cases and defanged display.
    expect(await screen.findByText('2 cases')).toBeInTheDocument();
    expect(screen.getAllByText('hxxps://evil-login[.]example/auth').length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByRole('link', { name: /https:\/\/evil-login\.example/i })).not.toBeInTheDocument();

    // Mock provider badge is shown on MockVT.
    expect(screen.getAllByText('Mock provider').length).toBeGreaterThanOrEqual(1);

    // Expanding shows both linked investigations with click-through to /indicators tab.
    fireEvent.click(screen.getByRole('button', { name: /\+1 more/i }));
    await waitFor(() => {
      const inv1Links = screen.getAllByRole('link', { name: /INV-CASE1/i });
      expect(inv1Links[0]).toHaveAttribute('href', '/investigations/inv-1/indicators');
    });

    // Type filter narrows down to DOMAIN only.
    fireEvent.change(screen.getByLabelText('Filter by indicator type'), { target: { value: 'DOMAIN' } });
    await waitFor(() => {
      expect(screen.getAllByText('legit-cdn[.]example').length).toBeGreaterThanOrEqual(1);
      expect(screen.queryByText('hxxps://evil-login[.]example/auth')).not.toBeInTheDocument();
    });
  });

  it('honors initial ?q= URL search filter and handles empty state cleanly', async () => {
    routerState.query = { q: 'nonexistent-ioc' };
    listInvestigationsMock.mockResolvedValue({
      total: 0,
      page: 1,
      pageSize: 50,
      investigations: [],
    });

    renderIndicators();

    expect(await screen.findByText('No threat indicators extracted yet')).toBeInTheDocument();
    expect(screen.getByLabelText('Search indicators')).toHaveValue('nonexistent-ioc');
  });

  it('enforces semantic tokens and >=12px text across indicators files', () => {
    for (const rel of ['pages/indicators/index.tsx', 'src/lib/indicators/aggregate.ts']) {
      const content = fs.readFileSync(path.join(process.cwd(), rel), 'utf8');
      expect(content).not.toMatch(/#[0-9a-fA-F]{6}\b/);
      expect(content).not.toMatch(/text-\[(9|10|11)px\]/);
    }
  });
});
