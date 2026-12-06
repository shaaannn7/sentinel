# SENTINEL Web Console Audit & Phase 8 Architecture

## 1. Current State & Gap Audit (`P8-00`)

An engineering audit of `apps/web/` against the Phase 2–7 backend API revealed the following verified gaps and vulnerabilities:

1. **Dependency Security Debt (`npm audit`)**:
   - Audited `apps/web/package-lock.json` (`841` total dependencies): **60 advisories** (`29 moderate`, `12 high`, `19 critical`).
   - Direct high/critical packages: `next` (`^14.2.35`), `eslint` (`8.57.0`), `eslint-config-next`, `zod` (`3.23.8`), `axios` (`^1.20.0`, unused in application code), `dompurify` (`^3.4.16`), `postcss`, `jest-environment-jsdom`.
   - `react-flow-renderer` (`10.3.17`) sits unused in `package.json` and is unmaintained on React 18+.

2. **Duplicate & Outdated API Clients / Hooks**:
   - Two parallel client modules existed (`src/lib/api.ts` and `src/lib/api/client.ts`) alongside duplicate hook trees (`src/hooks/` and `src/lib/hooks/`).
   - `src/lib/api.ts` parsed legacy FastAPI `error.detail`, whereas Phase 2 unified error responses (`app/main.py`) return `{ error, code, request_id, details? }`.
   - Handwritten interfaces in `src/lib/api/types.ts` drifted from Pydantic schemas (omitting `queued` status, `phishing` verdict, `rule_id` on `FindingSchema`, `score_breakdown`, `analysis_stages`, `ai_audits`, `allow_third_party_ai`, connector/outbound/feedback/audit/user models).

3. **Mock Fallbacks, Hardcoded Placeholders & Fabricated Metrics**:
   - `src/lib/inbox/service.ts`: `getInboxDataset` silently substituted `DEMO_INBOX_EMAILS` when live investigations were empty, and hardcoded `recipient: 'security-team@enterprise.org'`.
   - `pages/index.tsx`: defaulted investigation total count to `DEMO_INBOX_EMAILS.length` and included simulated synthetic `.eml` upload helpers.
   - `pages/reports/index.tsx`: fell back to `DEMO_INBOX_EMAILS` and rendered static hardcoded numbers (`authFailRate: '42.8%'`, `avgLatency: '312ms'`, `mttd: '1.4s'`, static `attackVectors`).
   - `pages/indicators/index.tsx`: shipped static `defaultIndicators` sample items alongside live extracted IOCs.
   - `pages/brain/index.tsx`: fell back to `'99.4%'`, `'0.9916'`, `+4.2%`, and `'Validated on 1,350 test samples'` when API data was absent.
   - `src/components/inbox/EmailReadingPane.tsx`: rendered hardcoded `mockHops` instead of actual `Received` hop data and had local unauthenticated UI quarantine button state.
   - `src/components/AppShell.tsx`: hardcoded Smart Inbox badge `'5'`.
   - `src/components/ThreatRelationshipGraph.tsx`: static 4-column Framer Motion card grid instead of an interactive node-capped graph.

4. **Security & Rendering Hardening Needed**:
   - `next.config.js` lacked HTTP security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`).
   - `SafeEmailBody.tsx` sanitized HTML via DOMPurify and mounted it directly via `dangerouslySetInnerHTML` with clickable external links rather than inside a sandboxed CSP `iframe` with defanged links and zero script execution.
   - Missing `/login` flow for local password + TOTP MFA / OIDC / API key sessions, missing server-side `/api/v1/auth/logout` revocation flow, and missing Admin UI for users/roles, API keys, connectors, outbound integrations, tenant retention/`allow_third_party_ai`, and audit log export.

## 2. Target Architecture & Contract Generation (`P8-00`–`P8-03`)

- **OpenAPI Source of Truth**: `scripts/export_openapi.py` exports FastAPI's `app.openapi()` schema (`65` route operations, `63` schema components) into [`docs/api/openapi.json`](../api/openapi.json) and generates TypeScript DTOs in `apps/web/src/lib/api/generated.ts`. Both `apps/api/tests/test_openapi_contract.py` and CI fail if OpenAPI schemas drift.
- **Unified API Client (`apps/web/src/lib/api/client.ts`)**: Single typed client parsing `{ error, code, request_id, details? }` envelopes into `ApiError`, carrying Bearer JWT / API key / cookie credentials, and normalizing snake_case FastAPI payloads alongside full `FindingSchema.rule_id`, `score_breakdown`, `analysis_stages`, and `ai_audits`.
- **Upgrades Delivered Next**:
  - `P8-01`: Next.js / ESLint / Zod / test stack security upgrade (`npm audit --audit-level=high` clean), CSP/security headers, auth/session proxy & `/login`, plus server-side filter/sort parameters on `GET /api/v1/investigations`.
  - `P8-02`: Removal of all mock fallbacks/hardcoded metrics, live SSE/`202` upload/queue filtering, interactive `@xyflow/react` node-capped `ThreatRelationshipGraph`, hardened sandboxed-iframe `SafeEmailBody`, analyst feedback workflow, and JSON/STIX/CEF/PDF-print report export.
  - `P8-03`: Admin console (Users/Roles, API Keys, Mail Connectors, Outbound Integrations & Routing Rules, Tenant Governance, Brain Drift, Audit Log Export), keyboard accessibility polish, React unit tests, and Playwright E2E coverage against live API + Next.js servers.
