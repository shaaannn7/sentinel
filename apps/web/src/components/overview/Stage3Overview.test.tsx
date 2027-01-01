import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import { RelativeTime } from '../ui/RelativeTime';
import DashboardPage from '../../../pages/index';
import UploadDropzone from '../UploadDropzone';

const pushMock = vi.fn().mockResolvedValue(true);

vi.mock('next/router', () => ({
  useRouter: () => ({
    pathname: '/',
    asPath: '/',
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
    permissions: ['investigations:read', 'investigations:create', 'brain:read', 'connectors:read', 'connectors:manage'],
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
const feedbackListMock = vi.fn();
const jobsStatusMock = vi.fn();
const connectorsListMock = vi.fn();
const brainStatusMock = vi.fn();
const uploadMock = vi.fn();

vi.mock('../../lib/api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api/client')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      investigations: {
        ...actual.api.investigations,
        list: (...args: unknown[]) => listInvestigationsMock(...args),
        upload: (...args: unknown[]) => uploadMock(...args),
      },
      feedback: {
        list: (...args: unknown[]) => feedbackListMock(...args),
      },
      jobs: {
        status: () => jobsStatusMock(),
        dlq: vi.fn(),
      },
      connectors: {
        ...actual.api.connectors,
        list: () => connectorsListMock(),
      },
      brain: {
        ...actual.api.brain,
        status: () => brainStatusMock(),
      },
      health: {
        ...actual.api.health,
        ready: vi.fn().mockResolvedValue({ ready: true, queue: { mode: 'inline', queued: 0, failed: 0 }, checks: {} }),
      },
    },
  };
});

function renderOverview() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>
          <DashboardPage />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

describe('Stage 3 Overview page & compact UploadDropzone', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authState.principal.role = 'owner';
    authState.principal.permissions = [
      'investigations:read',
      'investigations:create',
      'brain:read',
      'connectors:read',
      'connectors:manage',
    ];
  });

  it('answers what needs attention with real unreviewed counts, queue links, recent rows, and holdout disclaimer', async () => {
    listInvestigationsMock.mockImplementation((params: { verdict?: string }) => {
      if (params?.verdict === 'malicious') {
        return Promise.resolve({
          total: 2,
          page: 1,
          pageSize: 100,
          investigations: [
            {
              id: 'inv-m1',
              externalId: 'INV-MAL1',
              status: 'completed',
              subject: 'Urgent billing portal verification',
              sender: 'notice@paypa1-example.test',
              verdict: 'malicious',
              riskScore: 86,
              confidence: 0.9,
              confidenceLevel: 'HIGH',
              summary: 'Phishing links',
              scoreBreakdown: {},
              analysisWarnings: [],
              createdAt: '2026-12-16T10:00:00Z',
              updatedAt: '2026-12-16T10:00:02Z',
            },
            {
              id: 'inv-m2',
              externalId: 'INV-MAL2',
              status: 'completed',
              subject: 'Invoice macro attachment',
              sender: 'billing@example.test',
              verdict: 'malicious',
              riskScore: 68,
              confidence: 0.85,
              confidenceLevel: 'MEDIUM',
              summary: 'Suspicious attachment',
              scoreBreakdown: {},
              analysisWarnings: [],
              createdAt: '2026-12-16T09:00:00Z',
              updatedAt: '2026-12-16T09:00:02Z',
            },
          ],
        });
      }
      if (params?.verdict === 'suspicious') {
        return Promise.resolve({
          total: 1,
          page: 1,
          pageSize: 100,
          investigations: [
            {
              id: 'inv-s1',
              externalId: 'INV-SUS1',
              status: 'completed',
              subject: 'External sender check',
              sender: 'vendor@suspicious.test',
              verdict: 'suspicious',
              riskScore: 44,
              confidence: 0.72,
              confidenceLevel: 'MEDIUM',
              summary: 'SPF fail',
              scoreBreakdown: {},
              analysisWarnings: [],
              createdAt: '2026-12-16T08:00:00Z',
              updatedAt: '2026-12-16T08:00:02Z',
            },
          ],
        });
      }
      if (params?.verdict === 'phishing') {
        return Promise.resolve({ total: 0, page: 1, pageSize: 100, investigations: [] });
      }
      return Promise.resolve({
        total: 5,
        page: 1,
        pageSize: 10,
        investigations: [
          {
            id: 'inv-m1',
            externalId: 'INV-MAL1',
            status: 'completed',
            subject: 'Urgent billing portal verification',
            sender: 'notice@paypa1-example.test',
            verdict: 'malicious',
            riskScore: 86,
            confidence: 0.9,
            confidenceLevel: 'HIGH',
            summary: 'Phishing links',
            scoreBreakdown: {},
            analysisWarnings: [],
            createdAt: '2026-12-16T10:00:00Z',
            updatedAt: '2026-12-16T10:00:02Z',
          },
        ],
      });
    });

    feedbackListMock.mockResolvedValue({
      total: 1,
      skip: 0,
      limit: 200,
      summary: { correct: 1, false_positive: 0, false_negative: 0 },
      items: [{ id: 'fb-1', investigation_id: 'inv-m2', label: 'correct', actor_name: 'owner', created_at: '2026-12-16T09:10:00Z' }],
    });

    jobsStatusMock.mockResolvedValue({
      mode: 'redis',
      queue_name: 'sentinel',
      tenant_queued: 3,
      tenant_active: 1,
      global_failed_registry: 0,
    });

    connectorsListMock.mockResolvedValue({
      total: 1,
      skip: 0,
      limit: 50,
      items: [{ id: 'c1', name: 'SecOps Gmail', connector_type: 'gmail', enabled: true, consecutive_failures: 0 }],
    });

    brainStatusMock.mockResolvedValue({
      version: '2.0',
      architecture: 'Ensemble',
      model_loaded: true,
      metrics: {
        accuracy: 0.964,
        macro_f1: 0.95,
        n_train: 2400,
        n_test: 600,
        n_features: 80,
        trained_at: '2026-12-15T12:00:00Z',
        per_class: {},
      },
      ensemble_weights: { ml_classifier: 0.25, deterministic_rules: 0.65, threat_memory: 0.1 },
      thresholds: {},
      memory: { total_records: 10, threat_senders: 2, threat_domains: 3, threat_url_patterns: 5, confirmed_safe: 1, confirmed_threat: 2, created_at: '' },
    });

    renderOverview();

    await waitFor(() => {
      expect(screen.getByText('Urgent billing portal verification')).toBeInTheDocument();
    });

    // Legacy marketing/CLI KPI noise removed
    expect(screen.queryByText(/COMMAND DECK/i)).not.toBeInTheDocument();
    expect(screen.queryByText('CLI ANALYSIS')).not.toBeInTheDocument();

    // Unreviewed malicious = 2 total - 1 reviewed (inv-m2) = 1
    expect(screen.getByRole('link', { name: /Malicious to review/i })).toHaveAttribute(
      'href',
      '/investigations?verdict=malicious',
    );
    expect(screen.getByRole('link', { name: /Malicious to review/i })).toHaveTextContent('1');

    // Queue depth = 3 queued + 1 active = 4
    expect(screen.getByRole('link', { name: /Queue depth/i })).toHaveTextContent('4');

    // Connector health displayed honestly
    expect(screen.getByText('1/1 active')).toBeInTheDocument();

    // Defanged sender in Recent Investigations table
    expect(screen.getByText('notice[at]paypa1-example[.]test')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View all (5)' })).toHaveAttribute('href', '/investigations');

    // Secondary Brain card shows plain title, dataset size, and mandatory disclaimer
    expect(screen.getByText('Holdout classification accuracy')).toBeInTheDocument();
    expect(screen.getByText('96.4%')).toBeInTheDocument();
    expect(
      screen.getByText('Measured on a test set, not a guarantee of real-world accuracy.'),
    ).toBeInTheDocument();
  });

  it('shows FirstRunState without zeros when tenant has no investigations, and avoids unauthorized connector calls for viewer', async () => {
    authState.principal.role = 'viewer';
    authState.principal.permissions = ['investigations:read', 'brain:read'];

    listInvestigationsMock.mockResolvedValue({ total: 0, page: 1, pageSize: 10, investigations: [] });
    feedbackListMock.mockResolvedValue({ total: 0, skip: 0, limit: 200, summary: {}, items: [] });
    jobsStatusMock.mockResolvedValue({ mode: 'inline', queue_name: 'default', tenant_queued: 0, tenant_active: 0, global_failed_registry: 0 });
    brainStatusMock.mockResolvedValue({
      version: '2.0',
      model_loaded: false,
      metrics: { accuracy: null },
      ensemble_weights: {},
      thresholds: {},
      memory: {},
    });

    renderOverview();

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'No emails analyzed yet' })).toBeInTheDocument();
    });

    expect(connectorsListMock).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Upload email' })).not.toBeInTheDocument();
    expect(screen.getByText('Advisory model offline')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Open Brain & Drift/i })).toHaveAttribute('href', '/brain');
  });

  it('shows Unavailable with reason across tiles when backend endpoints fail', async () => {
    listInvestigationsMock.mockRejectedValue(new Error('Backend connection refused'));
    feedbackListMock.mockRejectedValue(new Error('Feedback unavailable'));
    jobsStatusMock.mockRejectedValue(new Error('Queue endpoint offline'));
    connectorsListMock.mockRejectedValue(new Error('Connectors offline'));
    brainStatusMock.mockRejectedValue(new Error('Brain offline'));

    renderOverview();

    await waitFor(
      () => {
        expect(screen.getByText('Failed to load investigations')).toBeInTheDocument();
        expect(screen.getByText(/Queue endpoint offline/)).toBeInTheDocument();
      },
      { timeout: 3000 },
    );

    expect(screen.getAllByText('Unavailable').length).toBeGreaterThanOrEqual(4);
  });

  it('validates file size limit (> 10 MB) and expands compact UploadDropzone on window file drag', () => {
    const onUpload = vi.fn();
    const { container } = render(<UploadDropzone variant="compact" onUpload={onUpload} />);

    // Compact mode renders single button and trust note
    expect(screen.getByRole('button', { name: 'Upload email' })).toBeInTheDocument();
    expect(screen.getByText(/Attachments are never executed/)).toBeInTheDocument();

    // Window drag expands compact dropzone
    fireEvent.dragEnter(window, { dataTransfer: { types: ['Files'] } });
    expect(screen.getByText('Drop email file to start analysis')).toBeInTheDocument();

    // Oversized .eml rejected (> 10 MB)
    const input = container.querySelector('input[type="file"]') as HTMLInputElement;
    const huge = new File(['x'], 'large.eml', { type: 'message/rfc822' });
    Object.defineProperty(huge, 'size', { value: 11 * 1024 * 1024 });
    fireEvent.change(input, { target: { files: [huge] } });
    expect(screen.getByRole('alert')).toHaveTextContent('File exceeds maximum allowed size of 10 MB');
    expect(onUpload).not.toHaveBeenCalled();
  });

  it('enforces token and >=12px font hygiene across Stage 3 files', () => {
    const files = [
      path.resolve(__dirname, '../../../pages/index.tsx'),
      path.resolve(__dirname, '../UploadDropzone.tsx'),
      path.resolve(__dirname, '../InvestigationTable.tsx'),
      path.resolve(__dirname, './AttentionStrip.tsx'),
      path.resolve(__dirname, './SecondaryMetrics.tsx'),
      path.resolve(__dirname, './FirstRunState.tsx'),
    ];
    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      expect(content, `raw hex in ${path.basename(file)}`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
      expect(content, `<12px font in ${path.basename(file)}`).not.toMatch(/text-\[(?:9|10|11)px\]/);
    }
  });

  it('parses timezone-naive ISO timestamps from the backend as UTC in RelativeTime', () => {
    const now = new Date('2026-12-16T16:00:30Z');
    render(<RelativeTime iso="2026-12-16T16:00:00" now={now} showTooltip={false} />);
    const timeEl = screen.getByText(/less than a minute ago|1 minute ago/);
    expect(timeEl.tagName).toBe('TIME');
    expect(timeEl).toHaveAttribute('datetime', '2026-12-16T16:00:00.000Z');
    expect(timeEl).not.toHaveAttribute('tabindex');
  });
});
