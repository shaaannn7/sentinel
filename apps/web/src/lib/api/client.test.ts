import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  api,
  ApiError,
  normalizeInvestigationDetail,
  parseApiError,
  subscribeSessionExpired,
} from './client';
import { defangTextUrls, defangUrl } from '../utils/security';

describe('API Error Parsing & Security Utilities', () => {
  it('parses Phase 2 unified {error, code, request_id} payloads', () => {
    const err = parseApiError(
      403,
      'Forbidden',
      { error: 'External AI analysis disabled by tenant policy', code: 'FORBIDDEN', request_id: 'req-abc-123' },
      'req-header-fallback',
    );
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toBe('External AI analysis disabled by tenant policy');
    expect(err.code).toBe('FORBIDDEN');
    expect(err.requestId).toBe('req-abc-123');
    expect(err.status).toBe(403);
  });

  it('falls back to X-Request-ID header when body lacks request_id', () => {
    const err = parseApiError(422, 'Unprocessable Entity', { detail: 'Bad field' }, 'req-hdr-42');
    expect(err.message).toBe('Bad field');
    expect(err.requestId).toBe('req-hdr-42');
    expect(err.code).toBe('HTTP_422');
  });

  it('defangs URLs cleanly without breaking path visibility', () => {
    expect(defangUrl('https://login.evil-phish.com/auth?next=1')).toBe(
      'hxxps://login[.]evil-phish[.]com/auth?next=1',
    );
    expect(defangTextUrls('Click http://drop.test.org/payload now')).toBe(
      'Click hxxp://drop[.]test[.]org/payload now',
    );
  });

  it('normalizes InvestigationDetailResponse preserving findings rules and score breakdown', () => {
    const detail = normalizeInvestigationDetail({
      id: 'inv-1',
      external_id: 'INV-001',
      status: 'completed',
      subject: 'Urgent wire',
      sender: 'ceo@spoof.example',
      verdict: 'malicious',
      risk_score: 90,
      confidence: 0.94,
      confidence_level: 'HIGH',
      summary: 'Lookalike BEC',
      score_breakdown: { domain: 40, links: 50 },
      created_at: '2026-12-07T00:00:00Z',
      updated_at: '2026-12-07T00:00:01Z',
      findings: [
        {
          id: 'f1',
          rule_id: 'DOM-LOOKALIKE',
          category: 'domain',
          severity: 'high',
          title: 'Lookalike Domain',
          description: 'Matches protected domain',
          confidence: 'HIGH',
          points: 40,
          source: 'analyzer',
          evidence_refs: [],
          created_at: '2026-12-07T00:00:00Z',
        },
      ],
    });
    expect(detail.scoreBreakdown.domain).toBe(40);
    expect(detail.findings[0].rule_id).toBe('DOM-LOOKALIKE');
    expect(detail.verdict).toBe('malicious');
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('does not refresh, retry, or log out on 401 with X-Auth-Scope: upstream-connector', async () => {
    const expiredSpy = vi.fn();
    const unsub = subscribeSessionExpired(expiredSpy);
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ error: 'IMAP auth failed', code: 'UNAUTHORIZED', request_id: 'r1' }), {
        status: 401,
        headers: {
          'Content-Type': 'application/json',
          'X-Auth-Scope': 'upstream-connector',
        },
      }),
    );

    try {
      await expect(api.connectors.sync('conn-1')).rejects.toMatchObject({
        status: 401,
        message: 'IMAP auth failed',
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(expiredSpy).not.toHaveBeenCalled();
    } finally {
      unsub();
    }
  });
});
