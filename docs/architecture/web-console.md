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
- **Delivered Across `P8-01`–`P8-03`**:
  - `P8-01`: Next.js `16.5.0` / ESLint `10.16.0` / Zod `4.6.7` / Vitest `4.1.0` / `@xyflow/react` `13.0.3` upgrade (`npm audit --audit-level=high` cleanly passes with `0` vulnerabilities across `557` packages), CSP & security headers in `next.config.js`, HttpOnly `sentinel_access`/`sentinel_refresh` + double-submit `sentinel_csrf` session cookies (`core/auth.py`, `routes/auth.py`), `AuthContext` & `/login`, and server-side queue filters/sorting on `GET /api/v1/investigations`.
  - `P8-02`: Removal of all mock fallbacks/hardcoded metrics (`mockData.ts` deleted), live SSE/`202` upload/queue filtering, interactive `@xyflow/react` node-capped `ThreatRelationshipGraph` (`<= 60` nodes), hardened `<iframe sandbox="">` `SafeEmailBody`, analyst feedback workflow, and JSON/HTML/STIX/CEF/PDF-print report export.
  - `P8-03`: Dynamic runtime Next.js API proxy (`pages/api/v1/[...path].ts`, `pages/api/{health,ready}.ts` reading `BACKEND_INTERNAL_URL`), Admin Console (`/admin` for Tenant Governance, Users/Roles, API Keys, Mail Connectors, Outbound Integrations/Routing Rules, and Immutable Audit Logs), updated Workspace MFA settings (`/settings`), expanded Vitest component/client unit suite (`8` files, `32` tests), and live Playwright Chromium E2E test (`apps/web/e2e/run_e2e.py`) against FastAPI + Next.js.

---

## 3. Redesigned Console Architecture & Benchmarks (`ui/web-redesign`, Stages 1–8)

The Web Console was modernized on branch `ui/web-redesign` without altering backend APIs, authentication cookies, CSP headers, or sandbox boundaries (`React 18.3.1`, Next.js `16.5.0` Pages Router, Tailwind CSS `3.4`, TanStack Query `5.90`).

### 3.1 Tokenized Shell, RBAC & Investigation Surfaces

- **Design Tokens & Primitives:** Semantic surface/ink/line/status/verdict channels in `apps/web/src/styles/tokens.css` power Dark, Light, and System themes (`ThemeContext`) alongside 18 composable primitives in `apps/web/src/components/ui/` (`Page`, `Card`, `DataTable`, `VerdictBadge`, `ScoreBar`, `DefangedValue`, `RelativeTime`, `CopyButton`, `Dialog`, `Menu`, `Toast`, `Tooltip`, `Banner`, `Chip`, `KeyValueList`, `Skeleton`, `KeyboardHint`, `ThemeSwitch`). See [Web Console Design System](../ui/web/DESIGN.md).
- **Auth & RBAC Hygiene (`Stage 2`):** Cookie-first `client.ts` drops `localStorage` credential fallbacks, `redirects.ts` validates `?next=` against open redirects (`CWE-601`), `ConsoleRouteGuard` prevents unauthenticated flash or privileged API calls from `viewer`/`analyst` roles (`ForbiddenShell`), and `CommandPalette` (`Ctrl+K` / `/`) + `ShortcutsDialog` (`?`) provide keyboard-first navigation.
- **Triage & Investigation Views (`Stages 3–5`):** Real-data Overview (`AttentionStrip`, `FirstRunState`, compact `UploadDropzone`, `InvestigationTable`), URL-synchronized Investigations Queue (`/investigations`), 9-tab Investigation Detail (`/investigations/[id]/[tab]` with sandboxed `SafeEmailBody` iframe, `IndicatorsPanel` IOC normalization/defanging, `TimelinePanel`, lazy `@xyflow/react` `ThreatRelationshipGraph`, feedback form, advisory-labeled opt-in AI, and role-gated case audit logs), Smart Inbox (`/inbox`), Threat Indicators (`/indicators` deduplicated export with CSV formula escaping), Security Reports (`/reports`), Brain & Drift (`/brain` with dynamic `recharts` + accessible tables), Admin Console (`/admin` with target-named confirmation dialogs), and Workspace Settings (`/settings`).

### 3.2 Visual Overview

| Triage Overview (Dark) | Triage Overview (Light) |
| --- | --- |
| ![SENTINEL Overview Dark](../images/web/overview-dark.png) | ![SENTINEL Overview Light](../images/web/overview-light.png) |

| Investigations Queue | Investigation Detail (Overview & Findings) |
| --- | --- |
| ![SENTINEL Investigations Queue](../images/web/investigations-dark.png) | ![SENTINEL Investigation Detail](../images/web/detail-overview-dark.png) |

| Smart Inbox | Brain & Drift Charts | Admin Governance |
| --- | --- | --- |
| ![SENTINEL Smart Inbox](../images/web/inbox-dark.png) | ![SENTINEL Brain and Drift Charts](../images/web/brain-charts-dark.png) | ![SENTINEL Admin Console](../images/web/admin-dark.png) |

### 3.3 Bundle Weight, Web Vitals & Accessibility Verification (Stage 0 vs Stage 7/8)

Measured directly from `.next/build-manifest.json` (deduplicated `_app + route` JS/CSS bytes) and headless Chromium `PerformanceObserver` (`1440x900`, warm cache disabled on page load) plus `axe-core` WCAG 2.2 AA sweeps (`78` checks = `13` routes × `6` widths: `360`, `390`, `768`, `1024`, `1440`, `1920`):

| Route | Stage 0 JS (Raw / Gzip) | Stage 7 JS (Raw / Gzip) | Stage 7 LCP / TBT / CLS |
| --- | ---: | ---: | ---: |
| `/_app` (shared runtime + CSS) | `324.8 KB` / `102.4 KB` | `385.2 KB` / `123.2 KB` (`+11.3 KB` gz CSS) | Shared shell (`ThemeContext`, `Toast`, `ConsoleRouteGuard`) |
| `/` (Overview) | `331.8 KB` / `103.7 KB` | `528.3 KB` / `168.2 KB` | `224 ms` / `0 ms` / `0.0275` |
| `/login` | `290.1 KB` / `90.9 KB` | `399.8 KB` / `127.6 KB` | — |
| `/investigations` | `328.3 KB` / `102.4 KB` | `521.3 KB` / `166.5 KB` | `104 ms` / `0 ms` / `0.0157` |
| `/investigations/[id]/[tab]` | `754.2 KB` / `245.2 KB` | **`680.5 KB` / `213.9 KB` (`-73.7 KB` / `-31.3 KB`)** | `108–176 ms` / `0 ms` / `0` |
| `/indicators` | `361.6 KB` / `116.3 KB` | `519.3 KB` / `165.4 KB` | `84 ms` / `0 ms` / `0` |
| `/brain` | `321.5 KB` / `100.7 KB` | `514.5 KB` / `163.6 KB` (dynamic `recharts`) | `88 ms` / `0 ms` / `0` |
| `/admin` | `378.6 KB` / `118.7 KB` | `540.9 KB` / `169.4 KB` | `92 ms` / `0 ms` / `0` |

- **Accessibility & Responsiveness:** `0` `axe-core` serious/critical (and `0` total) violations and `0px` horizontal overflow across all `78` checks (`13` routes × `6` widths), `0px` overflow at `200%` zoom (`720x450`, `2x` scale) on `/`, `/investigations`, detail overview, and `/admin`.
- **Security Hardening:** Verified in [Stage 7 Security Review](../ui/web/SECURITY_REVIEW.md) (XSS probes across `.eml` headers/body/filenames & palette inputs, `try/finally` `DOMPurify.removeAllHooks()` cleanup, open-redirect blocks, missing `X-CSRF-Token` `403`, `viewer` RBAC gating, and cross-tenant isolation `404`).
- **Automated Regression Suite (`Stage 8`):** `python3 apps/web/e2e/run_e2e.py` launches an isolated FastAPI + Next.js loopback stack and runs Playwright + inline `axe-core` + committed screenshot comparisons across dark/light themes and `390x844` mobile viewports.
