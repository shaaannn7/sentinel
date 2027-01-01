import type {
  ApiErrorEnvelope,
  ApiKeyCreateRequest,
  ApiKeyCreatedResponse,
  ApiKeyListResponse,
  ApiKeySummary,
  AuditLogListResponse,
  BrainDriftResponse,
  BrainExplanation,
  BrainStatus,
  ConnectorCreateRequest,
  ConnectorListResponse,
  ConnectorResponse,
  ConnectorSubscriptionRequest,
  ConnectorSubscriptionResponse,
  ConnectorSyncResponse,
  ConnectorTestResponse,
  ConnectorUpdateRequest,
  DeliveryLogListResponse,
  EnrichedIndicatorResult,
  FeedbackCreateRequest,
  FeedbackListResponse,
  FeedbackResponse,
  HealthResponse,
  InvestigationDetail,
  InvestigationDetailResponse,
  InvestigationListParams,
  InvestigationListResponse,
  InvestigationStatus,
  KeyRotationResponse,
  LoginRequest,
  MeResponse,
  OidcLoginResponse,
  OutboundIntegrationCreateRequest,
  OutboundIntegrationListResponse,
  OutboundIntegrationResponse,
  OutboundIntegrationUpdateRequest,
  QueueStatusResponse,
  ReadyResponse,
  RetentionPurgeResponse,
  TenantSettingsResponse,
  TenantSettingsUpdateRequest,
  TokenSessionResponse,
  TotpEnrollResponse,
  TotpStatusResponse,
  TotpVerifyRequest,
  UploadResponse,
  UserCreateRequest,
  UserListResponse,
  UserRoleUpdateRequest,
  UserSummary,
  Verdict,
} from './types';

export const API_BASE = (process.env.NEXT_PUBLIC_API_URL || '').replace(/\/$/, '');

const ACCESS_TOKEN_KEY = 'sentinel_access_token';
const API_KEY_STORAGE_KEY = 'sentinel_api_key';

const sessionExpiredListeners = new Set<() => void>();

export function subscribeSessionExpired(listener: () => void): () => void {
  sessionExpiredListeners.add(listener);
  return () => {
    sessionExpiredListeners.delete(listener);
  };
}

function notifySessionExpired(): void {
  sessionExpiredListeners.forEach((listener) => listener());
}

export function getStoredAccessToken(): string {
  if (typeof window === 'undefined') return '';
  if (!API_BASE) {
    window.localStorage.removeItem(ACCESS_TOKEN_KEY);
    window.sessionStorage.removeItem(ACCESS_TOKEN_KEY);
    return '';
  }
  return window.sessionStorage.getItem(ACCESS_TOKEN_KEY) || '';
}

export function setStoredAccessToken(token: string | null): void {
  if (typeof window === 'undefined') return;
  window.localStorage.removeItem(ACCESS_TOKEN_KEY);
  if (token && API_BASE) {
    window.sessionStorage.setItem(ACCESS_TOKEN_KEY, token);
  } else {
    window.sessionStorage.removeItem(ACCESS_TOKEN_KEY);
  }
}

export function getStoredApiKey(): string {
  if (typeof window === 'undefined') return process.env.NEXT_PUBLIC_API_KEY || '';
  window.localStorage.removeItem(API_KEY_STORAGE_KEY);
  return window.sessionStorage.getItem(API_KEY_STORAGE_KEY) || process.env.NEXT_PUBLIC_API_KEY || '';
}

export function setStoredApiKey(key: string | null): void {
  if (typeof window === 'undefined') return;
  window.localStorage.removeItem(API_KEY_STORAGE_KEY);
  if (key && key.trim()) {
    window.sessionStorage.setItem(API_KEY_STORAGE_KEY, key.trim());
  } else {
    window.sessionStorage.removeItem(API_KEY_STORAGE_KEY);
  }
}

export function readCsrfCookie(): string {
  if (typeof document === 'undefined') return '';
  const pairs = document.cookie.split(';');
  for (const pair of pairs) {
    const [rawName, ...rest] = pair.trim().split('=');
    if (rawName === 'sentinel_csrf') {
      return decodeURIComponent(rest.join('='));
    }
  }
  return '';
}

export class ApiError extends Error {
  public readonly code: string;
  public readonly requestId: string | null;
  public readonly validationDetails?: ApiErrorEnvelope['details'];

  constructor(
    message: string,
    public readonly status: number,
    public readonly details?: unknown,
    code?: string,
    requestId?: string | null,
    validationDetails?: ApiErrorEnvelope['details'],
  ) {
    super(message);
    this.name = 'ApiError';
    this.code = code || `HTTP_${status}`;
    this.requestId = requestId || null;
    this.validationDetails = validationDetails;
  }
}

export function parseApiError(
  status: number,
  statusText: string,
  body: unknown,
  headerRequestId?: string | null,
): ApiError {
  if (body && typeof body === 'object') {
    const rec = body as Partial<ApiErrorEnvelope> & { detail?: unknown; message?: unknown };
    if (typeof rec.error === 'string') {
      return new ApiError(
        rec.error,
        status,
        body,
        typeof rec.code === 'string' ? rec.code : `HTTP_${status}`,
        typeof rec.request_id === 'string' ? rec.request_id : headerRequestId,
        Array.isArray(rec.details) ? rec.details : undefined,
      );
    }
    if (typeof rec.detail === 'string') {
      return new ApiError(rec.detail, status, body, `HTTP_${status}`, headerRequestId);
    }
    if (typeof rec.message === 'string') {
      return new ApiError(rec.message, status, body, `HTTP_${status}`, headerRequestId);
    }
  }
  if (typeof body === 'string' && body.trim()) {
    return new ApiError(body.trim(), status, body, `HTTP_${status}`, headerRequestId);
  }
  return new ApiError(
    `API error (${status}): ${statusText || 'Request failed'}`,
    status,
    body,
    `HTTP_${status}`,
    headerRequestId,
  );
}

function buildAuthHeaders(method = 'GET'): Record<string, string> {
  const headers: Record<string, string> = {};
  const accessToken = getStoredAccessToken();
  const apiKey = getStoredApiKey();
  if (accessToken) {
    headers['Authorization'] = `Bearer ${accessToken}`;
  } else if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase())) {
    const csrf = readCsrfCookie();
    if (csrf) {
      headers['X-CSRF-Token'] = csrf;
    }
  }
  return headers;
}

let refreshPromise: Promise<boolean> | null = null;

async function attemptCookieRefresh(): Promise<boolean> {
  if (typeof window === 'undefined') return false;
  if (refreshPromise) return refreshPromise;
  refreshPromise = (async () => {
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      const csrf = readCsrfCookie();
      if (csrf) headers['X-CSRF-Token'] = csrf;
      const res = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers,
        body: JSON.stringify({}),
      });
      if (!res.ok) return false;
      const data = (await res.json()) as Partial<TokenSessionResponse>;
      if (typeof data.access_token === 'string' && data.access_token) {
        setStoredAccessToken(data.access_token);
      }
      return true;
    } catch {
      return false;
    } finally {
      refreshPromise = null;
    }
  })();
  return refreshPromise;
}

async function performFetch(
  endpoint: string,
  options: RequestInit = {},
  allowRetry = true,
): Promise<Response> {
  const url = `${API_BASE}${endpoint}`;
  const method = (options.method || 'GET').toUpperCase();
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 30_000);

  const mergedHeaders: Record<string, string> = {
    ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
    ...buildAuthHeaders(method),
    ...(options.headers as Record<string, string> | undefined),
  };

  try {
    const response = await fetch(url, {
      ...options,
      credentials: options.credentials ?? 'include',
      signal: options.signal || controller.signal,
      headers: mergedHeaders,
    });

    const isUpstreamAuthFailure =
      response.status === 401 &&
      response.headers.get('X-Auth-Scope') === 'upstream-connector';

    if (
      response.status === 401 &&
      allowRetry &&
      !isUpstreamAuthFailure &&
      !endpoint.startsWith('/api/v1/auth/login') &&
      !endpoint.startsWith('/api/v1/auth/refresh')
    ) {
      const refreshed = await attemptCookieRefresh();
      if (refreshed) {
        return performFetch(endpoint, options, false);
      }
    }

    if (!response.ok) {
      if (
        response.status === 401 &&
        !isUpstreamAuthFailure &&
        !endpoint.startsWith('/api/v1/auth/login') &&
        !endpoint.startsWith('/api/v1/auth/refresh') &&
        !endpoint.startsWith('/api/v1/auth/me')
      ) {
        setStoredAccessToken(null);
        notifySessionExpired();
      }
      let errorBody: unknown;
      try {
        errorBody = await response.json();
      } catch {
        errorBody = await response.text().catch(() => '');
      }
      throw parseApiError(
        response.status,
        response.statusText,
        errorBody,
        response.headers.get('X-Request-ID'),
      );
    }

    return response;
  } finally {
    clearTimeout(timeoutId);
  }
}

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const response = await performFetch(endpoint, options);
  if (response.status === 204) {
    return undefined as unknown as T;
  }
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return (await response.json()) as T;
  }
  return (await response.text()) as unknown as T;
}

export async function requestRaw(endpoint: string, options: RequestInit = {}): Promise<Response> {
  return performFetch(endpoint, options);
}

function normalizeStatus(raw: string | undefined): InvestigationStatus {
  const s = (raw || 'pending').toLowerCase();
  if (s === 'queued' || s === 'pending' || s === 'processing' || s === 'completed' || s === 'failed') {
    return s;
  }
  return 'pending';
}

function normalizeVerdict(raw: string | undefined): Verdict {
  const v = (raw || 'unknown').toLowerCase();
  if (v === 'benign' || v === 'suspicious' || v === 'phishing' || v === 'malicious' || v === 'unknown') {
    return v;
  }
  return 'unknown';
}

export function normalizeInvestigationDetail(raw: InvestigationDetailResponse): InvestigationDetail {
  const firstArtifact = raw.artifacts?.[0];
  const headers = firstArtifact?.headers || [];
  const findHeaderValues = (targetName: string): string[] =>
    headers
      .filter((h) => h.name.toLowerCase() === targetName.toLowerCase())
      .map((h) => h.value)
      .filter(Boolean);

  return {
    id: raw.id,
    externalId: raw.external_id || raw.id,
    status: normalizeStatus(raw.status),
    subject: raw.subject || '',
    sender: raw.sender || '',
    verdict: normalizeVerdict(raw.verdict),
    riskScore: raw.risk_score ?? 0,
    confidence: raw.confidence ?? 0,
    confidenceLevel: raw.confidence_level || 'LOW',
    summary: raw.summary || '',
    scoreBreakdown: raw.score_breakdown || {},
    scoreVersion: raw.score_version,
    analysisWarnings: raw.analysis_warnings || [],
    requestId: raw.request_id,
    queuedAt: raw.queued_at,
    startedAt: raw.started_at,
    completedAt: raw.completed_at,
    artifactFilename: firstArtifact?.filename,
    artifactFileSize: firstArtifact?.file_size,
    artifactSha256: firstArtifact?.sha256,
    createdAt: raw.created_at,
    updatedAt: raw.updated_at,
    findings: raw.findings || [],
    evidence: raw.evidence || [],
    timeline: raw.timeline || [],
    analysisStages: raw.analysis_stages || [],
    aiAudits: raw.ai_audits || [],
    artifact: {
      id: firstArtifact?.id || raw.id,
      messageId: findHeaderValues('message-id')[0] || '',
      subject: findHeaderValues('subject')[0] || raw.subject || '',
      from: findHeaderValues('from')[0] || raw.sender || '',
      to: findHeaderValues('to'),
      cc: findHeaderValues('cc'),
      bcc: findHeaderValues('bcc'),
      replyTo: findHeaderValues('reply-to'),
      date: raw.created_at,
      headers: headers.map((h) => ({ name: h.name, value: h.value })),
      textBody: firstArtifact?.plain_body || '',
      htmlBody: firstArtifact?.html_body || '',
      attachments: (firstArtifact?.attachments || []).map((a) => ({
        id: a.id || a.filename,
        filename: a.filename,
        contentType: a.mime_type,
        size: a.size,
        sha256: a.sha256,
        magicBytes: a.magic_bytes || '',
        isSuspicious: Boolean(a.is_suspicious),
        suspiciousReasons: [],
      })),
      indicators: (raw.indicators || []).map((i) => ({
        id: i.id,
        type: i.type,
        value: i.normalized_value || i.raw_value,
        confidence: i.reputation_score || 0,
        tags: [i.threat_verdict, i.type].filter(Boolean),
        source: i.threat_verdict || 'email',
        threatVerdict: i.threat_verdict,
        isPrivate: i.is_private,
        firstSeen: raw.created_at,
        lastSeen: raw.updated_at,
      })),
      authResults: (raw.auth_results || []).map((auth) => {
        const res = (auth.result || 'none').toLowerCase() as
          | 'pass'
          | 'fail'
          | 'softfail'
          | 'neutral'
          | 'none'
          | 'temperror'
          | 'permerror';
        const detailsJson = JSON.stringify(auth.details || {});
        const proto = (auth.protocol || '').toUpperCase();
        return {
          domain: String(
            (auth.details as Record<string, unknown> | undefined)?.header_d ||
              (auth.details as Record<string, unknown> | undefined)?.d ||
              raw.sender?.split('@')[1] ||
              'unknown',
          ),
          protocol: proto,
          rawResult: res,
          spf: { result: proto === 'SPF' ? res : 'none', details: detailsJson, aligned: res === 'pass' },
          dkim: { result: proto === 'DKIM' ? res : 'none', details: detailsJson, aligned: res === 'pass' },
          dmarc: { result: proto === 'DMARC' ? res : 'none', details: detailsJson, aligned: res === 'pass' },
          overall: res === 'pass' ? 'pass' : res === 'fail' ? 'fail' : 'none',
        };
      }),
      receivedHops: (raw.hops || []).map((hop) => ({
        index: hop.hop_number,
        from: hop.from_host || 'unknown',
        by: hop.by_host || 'unknown',
        via: '',
        with: '',
        id: hop.id,
        for: '',
        ipAddress: hop.ip_address || undefined,
        timestamp: hop.timestamp || '',
      })),
    },
  };
}

export const api = {
  health: {
    live: () => request<{ status: string; timestamp?: string }>('/health'),
    ready: () => request<ReadyResponse>('/ready'),
    detailed: () => request<HealthResponse>('/health'),
  },

  auth: {
    login: async (payload: LoginRequest) => {
      const res = await request<TokenSessionResponse>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setStoredAccessToken(res.access_token);
      return res;
    },
    oidcLogin: (tenantSlug = 'default') =>
      request<OidcLoginResponse>(`/api/v1/auth/oidc/login?tenant_slug=${encodeURIComponent(tenantSlug)}`),
    oidcCallback: async (code: string, state: string) => {
      const res = await request<TokenSessionResponse>(
        `/api/v1/auth/oidc/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
      );
      setStoredAccessToken(res.access_token);
      return res;
    },
    logout: async (refreshToken?: string) => {
      try {
        return await request<{ status: string }>('/api/v1/auth/logout', {
          method: 'POST',
          body: JSON.stringify({ refresh_token: refreshToken || null }),
        });
      } finally {
        setStoredAccessToken(null);
        setStoredApiKey(null);
      }
    },
    refresh: (refreshToken?: string) =>
      request<TokenSessionResponse>('/api/v1/auth/refresh', {
        method: 'POST',
        body: JSON.stringify({ refresh_token: refreshToken || null }),
      }),
    me: () => request<MeResponse>('/api/v1/auth/me'),
    enrollTotp: () =>
      request<TotpEnrollResponse>('/api/v1/auth/totp/enroll', { method: 'POST' }),
    verifyTotp: (payload: TotpVerifyRequest) =>
      request<TotpStatusResponse>('/api/v1/auth/totp/verify', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    keys: {
      list: () => request<ApiKeyListResponse>('/api/v1/auth/keys'),
      create: (payload: ApiKeyCreateRequest) =>
        request<ApiKeyCreatedResponse>('/api/v1/auth/keys', {
          method: 'POST',
          body: JSON.stringify(payload),
        }),
      rotate: (keyId: string) =>
        request<ApiKeyCreatedResponse>(`/api/v1/auth/keys/${encodeURIComponent(keyId)}/rotate`, {
          method: 'POST',
        }),
      revoke: (keyId: string) =>
        request<ApiKeySummary>(`/api/v1/auth/keys/${encodeURIComponent(keyId)}/revoke`, {
          method: 'POST',
        }),
    },
  },

  investigations: {
    list: async (
      params: InvestigationListParams = {},
      requestOptions?: { signal?: AbortSignal },
    ): Promise<InvestigationListResponse> => {
      const page = params.page || 1;
      const limit = params.pageSize || 50;
      const skip = (page - 1) * limit;
      const searchParams = new URLSearchParams();
      searchParams.set('skip', String(skip));
      searchParams.set('limit', String(limit));
      if (params.verdict) searchParams.set('verdict', params.verdict);
      if (params.status) searchParams.set('status', params.status);
      if (params.minScore !== undefined) searchParams.set('min_score', String(params.minScore));
      if (params.maxScore !== undefined) searchParams.set('max_score', String(params.maxScore));
      if (params.mailbox) searchParams.set('mailbox', params.mailbox);
      if (params.startDate) searchParams.set('start_date', params.startDate);
      if (params.endDate) searchParams.set('end_date', params.endDate);
      if (params.sortBy) searchParams.set('sort_by', params.sortBy);
      if (params.sortOrder) searchParams.set('sort_order', params.sortOrder);

      const res = await request<{ total: number; items: InvestigationDetailResponse[] }>(
        `/api/v1/investigations?${searchParams.toString()}`,
        requestOptions?.signal ? { signal: requestOptions.signal } : {},
      );
      return {
        investigations: (res.items || []).map((item) => ({
          id: item.id,
          externalId: item.external_id || item.id,
          status: normalizeStatus(item.status),
          subject: item.subject || '',
          sender: item.sender || '',
          verdict: normalizeVerdict(item.verdict),
          riskScore: item.risk_score ?? 0,
          confidence: item.confidence ?? 0,
          confidenceLevel: item.confidence_level || 'LOW',
          summary: item.summary || '',
          scoreBreakdown: item.score_breakdown || {},
          scoreVersion: item.score_version,
          analysisWarnings: item.analysis_warnings || [],
          requestId: item.request_id,
          queuedAt: item.queued_at,
          startedAt: item.started_at,
          completedAt: item.completed_at,
          createdAt: item.created_at,
          updatedAt: item.updated_at,
        })),
        total: res.total,
        page,
        pageSize: limit,
      };
    },

    get: async (id: string): Promise<InvestigationDetail> => {
      const res = await request<InvestigationDetailResponse>(
        `/api/v1/investigations/${encodeURIComponent(id)}`,
      );
      return normalizeInvestigationDetail(res);
    },

    upload: async (file: File, options?: { sync?: boolean }): Promise<UploadResponse> => {
      const formData = new FormData();
      formData.append('file', file);
      const qs = options?.sync ? '?sync=true' : '';
      const res = await request<InvestigationDetailResponse>(`/api/v1/investigations${qs}`, {
        method: 'POST',
        body: formData,
      });
      return {
        investigationId: res.id,
        externalId: res.external_id || res.id,
        status: normalizeStatus(res.status),
        message:
          res.status === 'queued'
            ? 'Investigation queued for analysis'
            : 'Investigation analyzed successfully',
      };
    },

    report: (id: string, format: 'json' | 'html' = 'json') =>
      request<unknown>(`/api/v1/investigations/${encodeURIComponent(id)}/report?format=${format}`),

    exportBundle: (id: string, format: 'stix' | 'cef' | 'jsonl' = 'stix') =>
      request<unknown>(`/api/v1/investigations/${encodeURIComponent(id)}/export?format=${format}`),

    analyze: (id: string) =>
      request<InvestigationDetailResponse>(`/api/v1/investigations/${encodeURIComponent(id)}/analyze`, {
        method: 'POST',
      }),

    requeue: (id: string) =>
      request<InvestigationDetailResponse>(`/api/v1/investigations/${encodeURIComponent(id)}/requeue`, {
        method: 'POST',
      }),

    aiAnalysis: (id: string) =>
      request<Record<string, unknown>>(`/api/v1/investigations/${encodeURIComponent(id)}/ai-analysis`, {
        method: 'POST',
      }),

    enrich: (id: string) =>
      request<{ investigation_id: string; results: EnrichedIndicatorResult[] }>(
        `/api/v1/investigations/${encodeURIComponent(id)}/enrich`,
        { method: 'POST' },
      ),

    remove: (id: string) =>
      request<{ status: string; investigation_id: string; external_id: string; deleted_artifacts: number }>(
        `/api/v1/investigations/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
      ),

    listFeedback: (id: string) =>
      request<FeedbackListResponse>(`/api/v1/investigations/${encodeURIComponent(id)}/feedback`),

    submitFeedback: (id: string, payload: FeedbackCreateRequest) =>
      request<FeedbackResponse>(`/api/v1/investigations/${encodeURIComponent(id)}/feedback`, {
        method: 'POST',
        body: JSON.stringify(payload),
      }),

    eventsUrl: (id: string) => `${API_BASE}/api/v1/investigations/${encodeURIComponent(id)}/events`,
  },

  brain: {
    status: () => request<BrainStatus>('/api/v1/brain/status'),
    drift: (window = 100) => request<BrainDriftResponse>(`/api/v1/brain/drift?window=${window}`),
    explain: (investigationId: string, topN = 10) =>
      request<BrainExplanation>(
        `/api/v1/brain/explain/${encodeURIComponent(investigationId)}?top_n=${topN}`,
      ),
    retrain: () =>
      request<{ status: string; message: string }>('/api/v1/brain/retrain', {
        method: 'POST',
      }),
  },

  users: {
    list: () => request<UserListResponse>('/api/v1/users'),
    create: (payload: UserCreateRequest) =>
      request<UserSummary>('/api/v1/users', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    updateRole: (userId: string, payload: UserRoleUpdateRequest) =>
      request<UserSummary>(`/api/v1/users/${encodeURIComponent(userId)}/role`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }),
    remove: (userId: string) =>
      request<Record<string, unknown>>(`/api/v1/users/${encodeURIComponent(userId)}`, {
        method: 'DELETE',
      }),
  },

  connectors: {
    list: () => request<ConnectorListResponse>('/api/v1/connectors'),
    create: (payload: ConnectorCreateRequest) =>
      request<ConnectorResponse>('/api/v1/connectors', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: ConnectorUpdateRequest) =>
      request<ConnectorResponse>(`/api/v1/connectors/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }),
    remove: (id: string) =>
      request<void>(`/api/v1/connectors/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    test: (id: string) =>
      request<ConnectorTestResponse>(`/api/v1/connectors/${encodeURIComponent(id)}/test`, {
        method: 'POST',
      }),
    sync: (id: string) =>
      request<ConnectorSyncResponse>(`/api/v1/connectors/${encodeURIComponent(id)}/sync`, {
        method: 'POST',
      }),
    subscription: (id: string, payload: ConnectorSubscriptionRequest) =>
      request<ConnectorSubscriptionResponse>(
        `/api/v1/connectors/${encodeURIComponent(id)}/subscription`,
        { method: 'POST', body: JSON.stringify(payload) },
      ),
    rotateKeys: () =>
      request<KeyRotationResponse>('/api/v1/connectors/rotate-keys', { method: 'POST' }),
  },

  integrations: {
    list: () => request<OutboundIntegrationListResponse>('/api/v1/integrations'),
    create: (payload: OutboundIntegrationCreateRequest) =>
      request<OutboundIntegrationResponse>('/api/v1/integrations', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: OutboundIntegrationUpdateRequest) =>
      request<OutboundIntegrationResponse>(`/api/v1/integrations/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }),
    remove: (id: string) =>
      request<Record<string, unknown>>(`/api/v1/integrations/${encodeURIComponent(id)}`, {
        method: 'DELETE',
      }),
    test: (id: string) =>
      request<Record<string, unknown>>(`/api/v1/integrations/${encodeURIComponent(id)}/test`, {
        method: 'POST',
      }),
    deliveries: (id: string) =>
      request<DeliveryLogListResponse>(`/api/v1/integrations/${encodeURIComponent(id)}/deliveries`),
  },

  tenant: {
    getSettings: () => request<TenantSettingsResponse>('/api/v1/tenant/settings'),
    updateSettings: (payload: TenantSettingsUpdateRequest) =>
      request<TenantSettingsResponse>('/api/v1/tenant/settings', {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }),
    purgeExpired: () =>
      request<RetentionPurgeResponse>('/api/v1/tenant/purge-expired', { method: 'POST' }),
  },

  audit: {
    list: (params: { skip?: number; limit?: number; action?: string; actor?: string } = {}) => {
      const qs = new URLSearchParams();
      if (params.skip !== undefined) qs.set('skip', String(params.skip));
      if (params.limit !== undefined) qs.set('limit', String(params.limit));
      if (params.action) qs.set('action', params.action);
      if (params.actor) qs.set('actor', params.actor);
      return request<AuditLogListResponse>(`/api/v1/audit-logs?${qs.toString()}`);
    },
    exportLogs: (format: 'json' | 'csv' = 'json') =>
      requestRaw(`/api/v1/audit-logs/export?format=${format}`).then((r) => r.text()),
  },

  jobs: {
    status: () => request<QueueStatusResponse>('/api/v1/jobs/status'),
    dlq: () => request<Record<string, unknown>>('/api/v1/jobs/dlq'),
  },

  feedback: {
    list: (limit = 100) => request<FeedbackListResponse>(`/api/v1/feedback?limit=${limit}`),
  },
};
