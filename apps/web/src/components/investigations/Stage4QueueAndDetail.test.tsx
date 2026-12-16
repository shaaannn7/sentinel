import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../../lib/theme/ThemeContext';
import { ToastProvider } from '../ui/Toast';
import type { InvestigationDetail } from '../../lib/api/types';
import InvestigationsPage from '../../../pages/investigations/index';
import InvestigationDetailTabPage from '../../../pages/investigations/[id]/[tab]';
import { IndicatorsPanel } from './detail/IndicatorsPanel';
import { TimelinePanel } from './detail/TimelinePanel';
import { AiEnrichmentPanel, CaseAuditPanel } from './detail/ReportAiAuditPanels';

const { replaceMock, pushMock, routerState } = vi.hoisted(() => ({
  replaceMock: vi.fn().mockResolvedValue(true),
  pushMock: vi.fn().mockResolvedValue(true),
  routerState: {
    pathname: '/investigations',
    asPath: '/investigations',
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
    permissions: [
      'investigations:read',
      'investigations:create',
      'investigations:analyze',
      'investigations:delete',
      'ai:run',
      'enrich:run',
      'brain:read',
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
}));

const listInvestigationsMock = vi.fn();
const getInvestigationMock = vi.fn();
const feedbackTenantMock = vi.fn();
const feedbackCaseMock = vi.fn();
const brainExplainMock = vi.fn();
const auditListMock = vi.fn();
const removeInvestigationMock = vi.fn();

vi.mock('../../lib/api/client', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api/client')>('../../lib/api/client');
  return {
    ...actual,
    api: {
      ...actual.api,
      investigations: {
        ...actual.api.investigations,
        list: (...args: unknown[]) => listInvestigationsMock(...args),
        get: (id: string) => getInvestigationMock(id),
        listFeedback: (id: string) => feedbackCaseMock(id),
        remove: (id: string) => removeInvestigationMock(id),
      },
      feedback: {
        ...actual.api.feedback,
        list: (limit?: number) => feedbackTenantMock(limit),
      },
      brain: {
        ...actual.api.brain,
        explain: (id: string) => brainExplainMock(id),
      },
      audit: {
        ...actual.api.audit,
        list: (params: unknown) => auditListMock(params),
      },
    },
  };
});

function renderWithProviders(ui: React.ReactElement) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 0 } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <ToastProvider>{ui}</ToastProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  );
}

const SAMPLE_DETAIL: InvestigationDetail = {
  id: 'inv-1',
  externalId: 'INV-1001ABCD',
  status: 'completed' as const,
  subject: 'Urgent Account Action',
  sender: 'security@paypa1-support.example',
  verdict: 'malicious' as const,
  riskScore: 72,
  confidence: 0.91,
  confidenceLevel: 'HIGH',
  summary: 'Lookalike PayPal anchor link and SPF failure.',
  scoreBreakdown: { urls: 40, authentication: 20, headers: 12 },
  scoreVersion: '2026.10',
  analysisWarnings: [],
  startedAt: '2026-12-16T10:00:00Z',
  completedAt: '2026-12-16T10:00:02Z',
  artifactFilename: 'phish-sample.eml',
  artifactFileSize: 4096,
  createdAt: '2026-12-16T10:00:00Z',
  updatedAt: '2026-12-16T10:00:02Z',
  findings: [
    {
      id: 'f1',
      rule_id: 'URL-TEXT-MISMATCH',
      title: 'Displayed anchor differs from destination host',
      description: 'Visible URL claims paypal.com while destination points to evil-login.example.',
      category: 'urls',
      severity: 'HIGH',
      confidence: 'HIGH',
      evidence_refs: [],
      source: 'deterministic',
      points: 40,
      created_at: '2026-12-16T10:00:01Z',
    },
    {
      id: 'f2',
      rule_id: 'AUTH-SPF-FAIL',
      title: 'SPF validation failed',
      description: 'Sending server not authorized by domain SPF record.',
      category: 'authentication',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      evidence_refs: [],
      source: 'deterministic',
      points: 18,
      created_at: '2026-12-16T10:00:01Z',
    },
    {
      id: 'f3',
      rule_id: 'DOMAIN-LOOKALIKE',
      title: 'Lookalike sender domain',
      description: 'Homoglyph substitution detected in sender host.',
      category: 'headers',
      severity: 'MEDIUM',
      confidence: 'HIGH',
      evidence_refs: [],
      source: 'deterministic',
      points: 10,
      created_at: '2026-12-16T10:00:01Z',
    },
    {
      id: 'f4',
      rule_id: 'URGENCY-LANGUAGE',
      title: 'Credential urgency lure',
      description: 'Subject contains account verification pressure phrasing.',
      category: 'content',
      severity: 'LOW',
      confidence: 'MEDIUM',
      evidence_refs: [],
      source: 'deterministic',
      points: 4,
      created_at: '2026-12-16T10:00:01Z',
    },
  ],
  evidence: [],
  timeline: [],
  analysisStages: [],
  aiAudits: [],
  artifact: {
    id: 'art-1',
    messageId: '<msg1@example>',
    subject: 'Urgent Account Action',
    from: 'security@paypa1-support.example',
    to: ['analyst@company.example'],
    cc: [],
    bcc: [],
    replyTo: [],
    date: '2026-12-16T10:00:00Z',
    headers: [{ name: 'Subject', value: 'Urgent Account Action' }],
    textBody: 'Verify at https://evil-login.example/auth',
    htmlBody: '<p>Verify <a href="https://evil-login.example/auth">paypal.com</a></p>',
    attachments: [
      {
        id: 'att-1',
        filename: 'notice.html',
        contentType: 'text/html',
        size: 2048,
        sha256: 'deadbeef1234',
        magicBytes: '',
        isSuspicious: true,
        suspiciousReasons: ['html attachment'],
      },
    ],
    indicators: [
      {
        id: 'ind-1',
        type: 'URL',
        value: 'https://evil-login.example/auth',
        confidence: 0.85,
        tags: ['URL'],
        source: 'suspicious',
        threatVerdict: 'suspicious',
        isPrivate: false,
        firstSeen: '2026-12-16T10:00:00Z',
        lastSeen: '2026-12-16T10:00:00Z',
      },
    ],
    authResults: [
      {
        domain: 'paypa1-support.example',
        protocol: 'SPF',
        rawResult: 'fail',
        spf: { result: 'fail', details: '{"ip":"198.51.100.4"}', aligned: false },
        dkim: { result: 'none', details: '{}', aligned: false },
        dmarc: { result: 'none', details: '{}', aligned: false },
        overall: 'fail',
      },
    ],
    receivedHops: [
      {
        index: 1,
        from: 'edge.attacker.example',
        by: 'mx1.company.example',
        via: '',
        with: '',
        id: 'hop-1',
        for: '',
        ipAddress: '198.51.100.4',
        timestamp: '2026-12-16T09:00:00Z',
      },
      {
        index: 2,
        from: 'mx1.company.example',
        by: 'inbox.company.example',
        via: '',
        with: '',
        id: 'hop-2',
        for: '',
        ipAddress: '198.51.100.5',
        timestamp: '2026-12-16T09:45:00Z',
      },
    ],
  },
};

describe('Stage 4 Queue and Investigation Detail', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    routerState.pathname = '/investigations';
    routerState.isReady = true;
    routerState.query = {};
    authState.principal.role = 'owner';
    authState.principal.permissions = [
      'investigations:read',
      'investigations:create',
      'investigations:analyze',
      'investigations:delete',
      'ai:run',
      'enrich:run',
      'brain:read',
      'audit:read',
    ];
    brainExplainMock.mockRejectedValue(new Error('No trained model'));
    auditListMock.mockResolvedValue({ items: [], total: 0 });
    feedbackCaseMock.mockResolvedValue({ items: [], summary: {}, total: 0, skip: 0, limit: 50 });
  });

  it('syncs URL filters, focuses search with f, and clears filters on filtered empty state', async () => {
    routerState.query = { verdict: 'malicious' };
    listInvestigationsMock.mockResolvedValue({ total: 0, page: 1, pageSize: 25, investigations: [] });
    feedbackTenantMock.mockResolvedValue({ total: 0, skip: 0, limit: 200, summary: {}, items: [] });

    renderWithProviders(<InvestigationsPage />);

    await waitFor(() => {
      expect(screen.getByText('No investigations match these filters')).toBeInTheDocument();
    });

    expect(listInvestigationsMock).toHaveBeenCalledWith(
      expect.objectContaining({ verdict: 'malicious', pageSize: 25 }),
      expect.anything(),
    );

    const searchInput = screen.getByLabelText(/Search \(sender, subject, ID, recipient\)/i);
    fireEvent.keyDown(window, { key: 'f' });
    expect(document.activeElement).toBe(searchInput);

    const clearButtons = screen.getAllByRole('button', { name: /Clear filters/i });
    fireEvent.click(clearButtons[0]);
    expect(replaceMock).toHaveBeenCalledWith({ pathname: '/investigations' }, undefined, { shallow: true });
  });

  it('shows feedback chips, bulk selection toolbar, and role-gated delete confirmation', async () => {
    listInvestigationsMock.mockResolvedValue({
      total: 1,
      page: 1,
      pageSize: 25,
      investigations: [
        {
          id: 'inv-1',
          externalId: 'INV-1001ABCD',
          status: 'completed',
          subject: 'Urgent Account Action',
          sender: 'security@paypa1-support.example',
          verdict: 'malicious',
          riskScore: 72,
          confidence: 0.91,
          confidenceLevel: 'HIGH',
          summary: 'Summary',
          scoreBreakdown: {},
          analysisWarnings: [],
          createdAt: '2026-12-16T10:00:00Z',
          updatedAt: '2026-12-16T10:00:02Z',
        },
      ],
    });
    feedbackTenantMock.mockResolvedValue({
      total: 1,
      skip: 0,
      limit: 200,
      summary: { correct: 1 },
      items: [
        {
          id: 'fb-1',
          investigation_id: 'inv-1',
          label: 'correct',
          actor_name: 'Owner',
          created_at: '2026-12-16T10:05:00Z',
          risk_score_at_feedback: 72,
          verdict_at_feedback: 'malicious',
        },
      ],
    });

    renderWithProviders(<InvestigationsPage />);

    await waitFor(() => {
      expect(screen.getByText('Confirmed')).toBeInTheDocument();
    });
    expect(screen.getByText('security[at]paypa1-support[.]example')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('checkbox', { name: /Select investigation INV-1001ABCD/i }));
    expect(screen.getByText('1 investigation selected')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Delete selected/i }));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText('Delete 1 investigation?')).toBeInTheDocument();
  });

  it('renders verdict-first Detail Overview, Why top-3 + Show all N expansion, and disables unauthorized viewer actions', async () => {
    routerState.pathname = '/investigations/[id]/[tab]';
    routerState.query = { id: 'inv-1', tab: 'overview' };
    authState.principal.role = 'viewer';
    authState.principal.permissions = ['investigations:read', 'brain:read'];
    getInvestigationMock.mockResolvedValue(SAMPLE_DETAIL);

    renderWithProviders(<InvestigationDetailTabPage />);

    await waitFor(() => {
      expect(screen.getByText('Triggered Security Rules (4)')).toBeInTheDocument();
    });

    // Top 3 visible initially, #4 URGENCY-LANGUAGE hidden until expanded
    expect(screen.getByText('URL-TEXT-MISMATCH')).toBeInTheDocument();
    expect(screen.queryByText('URGENCY-LANGUAGE')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Show all 4/i }));
    expect(screen.getByText('URGENCY-LANGUAGE')).toBeInTheDocument();

    // Viewer actions disabled with explanatory titles & Delete omitted
    expect(screen.getByRole('button', { name: /Re-analyze/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Enrich IOCs/i })).toBeDisabled();
    expect(screen.getByRole('button', { name: /Run Opt-in AI/i })).toBeDisabled();
    expect(screen.queryByRole('button', { name: /^Delete$/i })).not.toBeInTheDocument();
  });

  it('labels Mock provider on enriched IOCs, flags unusual relay delays, and marks AI enrichment as advisory/mock', () => {
    renderWithProviders(
      <div>
        <IndicatorsPanel
          indicators={SAMPLE_DETAIL.artifact.indicators}
          createdAt={SAMPLE_DETAIL.createdAt}
          enrichedResults={[
            {
              indicator: 'https://evil-login.example/auth',
              indicator_type: 'url',
              verdict: 'malicious',
              confidence: 88,
              source: 'mock-threat-intel',
              first_seen: '2024-01-01T00:00:00Z',
              last_seen: '2026-12-01T00:00:00Z',
              tags: ['mock', 'phishing'],
              categories: ['phishing'],
              references: [],
            },
          ]}
        />
        <TimelinePanel
          receivedHops={SAMPLE_DETAIL.artifact.receivedHops}
          timeline={[]}
          stages={[]}
        />
        <AiEnrichmentPanel
          investigation={{
            ...SAMPLE_DETAIL,
            aiAudits: [
              {
                id: 'ai-1',
                agent: 'report',
                model: 'mock-model',
                prompt_version: 'report-agent-v1',
                input_evidence_ids: [],
                output: { summary: 'AI mock enrichment completed.', confidence: 0 },
                validation_status: 'validated',
                attempt_count: 1,
                created_at: '2026-12-16T10:01:00Z',
              },
            ],
          }}
          canRunAi
          aiPending={false}
          onRunAi={vi.fn()}
        />
        <CaseAuditPanel investigationId="inv-1" externalId="INV-1001ABCD" canReadAudit={false} />
      </div>,
    );

    expect(screen.getByText('hxxps://evil-login[.]example/auth')).toBeInTheDocument();
    expect(screen.getByText('mock-threat-intel')).toBeInTheDocument();
    expect(screen.getAllByText('Mock provider').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('+45 min delay')).toBeInTheDocument();
    expect(screen.getByText(/Unusual transit delay/)).toBeInTheDocument();
    expect(screen.getByText(/AI Enrichment — Advisory Context Only/i)).toBeInTheDocument();
    expect(screen.getByText(/requires admin permission/i)).toBeInTheDocument();
  });

  it('enforces Stage 1 token and >=12px font hygiene across Stage 4 files', () => {
    const files = [
      path.resolve(__dirname, '../../../pages/investigations/index.tsx'),
      path.resolve(__dirname, '../../../pages/investigations/[id].tsx'),
      path.resolve(__dirname, '../../../pages/investigations/[id]/[tab].tsx'),
      path.resolve(__dirname, '../../../pages/investigations/new.tsx'),
      path.resolve(__dirname, './QueueToolbar.tsx'),
      path.resolve(__dirname, './QueueTable.tsx'),
      path.resolve(__dirname, './detail/CaseHeader.tsx'),
      path.resolve(__dirname, './detail/WhyPanel.tsx'),
      path.resolve(__dirname, './detail/EmailAndAuthPanels.tsx'),
      path.resolve(__dirname, './detail/IndicatorsPanel.tsx'),
      path.resolve(__dirname, './detail/TimelinePanel.tsx'),
      path.resolve(__dirname, './detail/ReportAiAuditPanels.tsx'),
      path.resolve(__dirname, '../SafeEmailBody.tsx'),
      path.resolve(__dirname, '../BrainForensicCard.tsx'),
      path.resolve(__dirname, '../ThreatRelationshipGraph.tsx'),
    ];
    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      expect(content, `raw hex in ${path.basename(file)}`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
      expect(content, `<12px font in ${path.basename(file)}`).not.toMatch(/text-\[(?:9|10|11)px\]/);
    }
  });
});
