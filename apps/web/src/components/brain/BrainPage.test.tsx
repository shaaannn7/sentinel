import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import BrainAndDriftPage from '../../../pages/brain/index';

const { pushMock } = vi.hoisted(() => ({
  pushMock: vi.fn().mockResolvedValue(true),
}));

if (typeof globalThis.ResizeObserver === 'undefined') {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;
}

vi.mock('next/router', () => ({
  default: { router: { push: pushMock }, push: pushMock },
  useRouter: () => ({
    pathname: '/brain',
    asPath: '/brain',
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
    permissions: ['brain:read', 'brain:retrain'],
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

const brainStatusMock = vi.fn();
const brainDriftMock = vi.fn();
const brainRetrainMock = vi.fn();

vi.mock('../../lib/api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api/client')>();
  return {
    ...actual,
    api: {
      ...actual.api,
      brain: {
        ...actual.api.brain,
        status: () => brainStatusMock(),
        drift: (window?: number) => brainDriftMock(window),
        retrain: () => brainRetrainMock(),
      },
    },
  };
});

function renderBrain() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>
          <BrainAndDriftPage />
        </ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

const SAMPLE_STATUS = {
  version: '2.1.0',
  architecture: 'GradientBoostingClassifier + ThreatMemory',
  model_loaded: true,
  model_sha256: 'abc123def4567890abc123def4567890',
  feature_schema: 'email-v3',
  metrics: {
    accuracy: 0.942,
    macro_f1: 0.918,
    n_train: 4200,
    n_test: 1050,
    n_features: 48,
    trained_at: '2026-12-10T14:30:00Z',
    per_class: {
      malicious: { precision: 0.95, recall: 0.93, f1: 0.94 },
      phishing: { precision: 0.91, recall: 0.89, f1: 0.9 },
      benign: { precision: 0.96, recall: 0.97, f1: 0.965 },
    },
  },
  ensemble_weights: {
    ml_classifier: 0.45,
    deterministic_rules: 0.4,
    threat_memory: 0.15,
  },
  thresholds: { malicious: 70, phishing: 55, suspicious: 35 },
  memory: {
    total_records: 312,
    threat_senders: 94,
    threat_domains: 120,
    threat_url_patterns: 58,
    confirmed_safe: 22,
    confirmed_threat: 18,
    created_at: '2026-12-10T14:30:00Z',
  },
};

describe('Stage 5 Brain & Drift page', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authState.principal.role = 'owner';
    authState.principal.permissions = ['brain:read', 'brain:retrain'];
  });

  it('renders model provenance, held-out disclaimer, data table alternatives, and drift alerts', async () => {
    brainStatusMock.mockResolvedValue(SAMPLE_STATUS);
    brainDriftMock.mockResolvedValue({
      window: 100,
      sample_count: 42,
      mean_risk_score: 48.2,
      psi: 0.184,
      drift_detected: false,
      feedback_disagreement_rate: 0.05,
      feedback_total: 20,
      alerts: ['Moderate score distribution shift detected over recent window.'],
    });

    renderBrain();

    expect(await screen.findByText('2.1.0')).toBeInTheDocument();
    expect(
      screen.getByText(/Measured on a test set, not a guarantee of real-world accuracy/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/4,200 train \/ 1,050 holdout \(48 features\)/i)).toBeInTheDocument();
    expect(screen.getByText('94.2%')).toBeInTheDocument();
    expect(screen.getByText('91.8%')).toBeInTheDocument();
    expect(screen.getByText('0.184')).toBeInTheDocument();
    expect(screen.getByText('Moderate score distribution shift detected over recent window.')).toBeInTheDocument();

    // Accessible table alternatives present for screen readers
    expect(screen.getByRole('table', { name: 'Per-class model metrics data table' })).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Ensemble weights table' })).toBeInTheDocument();

    // Retrain button opens confirmation dialog and triggers mutation
    brainRetrainMock.mockResolvedValue({ status: 'ok' });
    fireEvent.click(screen.getByRole('button', { name: /Trigger Retrain/i }));
    expect(await screen.findByText(/Trigger ML Brain retraining \(2\.1\.0\)\?/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Confirm Retrain/i }));
    await waitFor(() => expect(brainRetrainMock).toHaveBeenCalledTimes(1));
  });

  it('disables Trigger Retrain for analysts/viewers lacking brain:retrain permission', async () => {
    authState.principal.role = 'analyst';
    authState.principal.permissions = ['brain:read'];
    brainStatusMock.mockResolvedValue(SAMPLE_STATUS);
    brainDriftMock.mockResolvedValue({
      window: 100,
      sample_count: 0,
      mean_risk_score: null,
      psi: null,
      drift_detected: false,
      feedback_disagreement_rate: null,
      feedback_total: 0,
      alerts: [],
    });

    renderBrain();

    expect(await screen.findByText('No feedback recorded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Trigger Retrain/i })).toBeDisabled();
  });

  it('shows honest ErrorState when ML Brain artifact fails to load (e.g. skops error)', async () => {
    brainStatusMock.mockRejectedValue(new Error('skops artifact unavailable on host runtime'));
    brainDriftMock.mockResolvedValue({
      window: 100,
      sample_count: 0,
      mean_risk_score: null,
      psi: null,
      drift_detected: false,
      feedback_disagreement_rate: null,
      feedback_total: 0,
      alerts: [],
    });

    renderBrain();

    expect(await screen.findByText('ML Brain telemetry unavailable')).toBeInTheDocument();
    expect(screen.getByText(/skops artifact unavailable on host runtime/i)).toBeInTheDocument();
    expect(screen.queryByText('—')).not.toBeInTheDocument();
  });

  it('enforces semantic tokens and >=12px font sizes across Brain & Drift files', () => {
    for (const rel of ['pages/brain/index.tsx', 'src/components/brain/BrainCharts.tsx']) {
      const content = fs.readFileSync(path.join(process.cwd(), rel), 'utf8');
      expect(content).not.toMatch(/#[0-9a-fA-F]{6}\b/);
      expect(content).not.toMatch(/text-\[(9|10|11)px\]/);
    }
  });
});
