import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import SecurityReportsPage from '../../../pages/reports/index';

const { replaceMock, pushMock, routerState } = vi.hoisted(() => ({
  replaceMock: vi.fn().mockResolvedValue(true),
  pushMock: vi.fn().mockResolvedValue(true),
  routerState: {
    pathname: '/reports',
    asPath: '/reports',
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
const reportMock = vi.fn();
const exportBundleMock = vi.fn();

vi.mock('../../lib/api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api/client')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      investigations: {
        ...actual.api.investigations,
        list: (...args: unknown[]) => listInvestigationsMock(...args),
        report: (id: string, fmt: string) => reportMock(id, fmt),
        exportBundle: (id: string, fmt: string) => exportBundleMock(id, fmt),
      },
    },
  };
});

function renderReports() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>
          <SecurityReportsPage />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

describe('Stage 5 Security Reports page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    routerState.query = {};
    authState.principal.role = 'owner';
    authState.principal.permissions = ['investigations:read', 'investigations:create'];
  });

  it('shows honest empty state without placeholder dashes when tenant has no cases', async () => {
    listInvestigationsMock.mockResolvedValue({
      total: 0,
      page: 1,
      pageSize: 100,
      investigations: [],
    });

    renderReports();

    expect(await screen.findByText('No security reports generated yet')).toBeInTheDocument();
    expect(screen.getByText('No cases yet')).toBeInTheDocument();
    expect(screen.queryByText('—')).not.toBeInTheDocument();
  });

  it('filters by date range and opens inline structured report preview modal', async () => {
    listInvestigationsMock.mockResolvedValue({
      total: 1,
      page: 1,
      pageSize: 100,
      investigations: [
        {
          id: 'inv-rep-1',
          externalId: 'INV-REP01',
          status: 'completed',
          subject: 'CEO Wire Transfer Request',
          sender: 'ceo@evil-spoof.example',
          verdict: 'malicious',
          riskScore: 84,
          confidence: 0.92,
          confidenceLevel: 'HIGH',
          summary: 'Lookalike display name with SPF fail.',
          scoreBreakdown: { headers: 30, urls: 54 },
          analysisWarnings: [],
          createdAt: '2026-12-16T08:00:00Z',
          updatedAt: '2026-12-16T08:00:05Z',
        },
      ],
    });
    reportMock.mockResolvedValue({
      investigation_id: 'inv-rep-1',
      external_id: 'INV-REP01',
      verdict: 'malicious',
      risk_score: 84,
      summary: 'Lookalike display name with SPF fail.',
      findings: [
        { rule_id: 'SPF-FAIL', title: 'SPF alignment failed', severity: 'HIGH', points: 30 },
      ],
      indicators: [{ type: 'URL', value: 'https://evil-spoof.example/wire', threat_verdict: 'malicious' }],
    });

    renderReports();

    expect(await screen.findAllByText('CEO Wire Transfer Request')).not.toHaveLength(0);
    expect(screen.getAllByText('ceo[at]evil-spoof[.]example').length).toBeGreaterThanOrEqual(1);

    // Date filter pushes ISO boundaries to query hook.
    fireEvent.change(screen.getByLabelText('From date'), { target: { value: '2026-12-01' } });
    await waitFor(() => {
      expect(listInvestigationsMock).toHaveBeenCalledWith(
        expect.objectContaining({ startDate: '2026-12-01T00:00:00Z' }),
        expect.anything(),
      );
    });

    // Open preview dialog after filtered refetch settles
    const previewBtns = await screen.findAllByRole('button', { name: /Preview/i });
    fireEvent.click(previewBtns[0]);
    expect(await screen.findByText('Report preview — INV-REP01')).toBeInTheDocument();
    expect(await screen.findByText(/SPF-FAIL: SPF alignment failed/)).toBeInTheDocument();
    expect(screen.getByText(/hxxps:\/\/evil-spoof\[\.\]example\/wire/)).toBeInTheDocument();
  });

  it('uses only semantic tokens and >=12px text on Security Reports page', () => {
    const content = fs.readFileSync(path.join(process.cwd(), 'pages/reports/index.tsx'), 'utf8');
    expect(content).not.toMatch(/#[0-9a-fA-F]{6}\b/);
    expect(content).not.toMatch(/text-\[(9|10|11)px\]/);
  });
});
