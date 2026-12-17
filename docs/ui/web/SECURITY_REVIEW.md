# SENTINEL Web Console — Stage 7 Security Review

- **Branch:** `ui/web-redesign` (relative to baseline `main` at `8252576`)
- **Scope:** Frontend application (`apps/web/pages/**`, `apps/web/src/**`, `apps/web/next.config.js`), tested dynamically against an isolated local FastAPI + Next.js stack (`audit_stage7.py` / `audit_stage7.mjs`). Backend (`apps/api`), database, CLI, and proxy contracts remained unchanged.
- **Skills Applied:**
  - `testing-web-applications` (active XSS injection, CSRF, open redirect, cookie/storage inspection, multi-tenant & RBAC route testing against local loopback server)
  - `differential-review` (git diff audit across `redirects.ts`, `client.ts`, `AuthContext.tsx`, `security.ts`, `SafeEmailBody.tsx`, `pages/login/index.tsx`)
  - `fp-check` (structured TRUE POSITIVE / FALSE POSITIVE gate verification on candidate findings)
  - `reporting-security-findings` (evidence-backed reporting format)
  - Manual equivalent check for `insecure-defaults` (the `insecure-defaults` skill is not installed in the local skills directory)

---

## 1. Executive Summary

No exploitably reachable **High** or **Critical** vulnerabilities were identified in the redesigned `apps/web` frontend after fixes applied during Stages 2–7. One **Low / Hardening** item (`DOMPurify.removeAllHooks()` missing `finally` guard on exception) discovered during differential review was remediated directly in [`src/lib/utils/security.ts`](../../../apps/web/src/lib/utils/security.ts) and verified via Vitest (`25` files, `104/104` tests) and Playwright live XSS probes (`0` script executions).

| Surface / Control | Verification Method | Result |
| --- | --- | --- |
| **Email-derived XSS (`subject`, `sender`, `filename`, `HTML`, `URLs`, `CommandPalette`)** | Uploaded hostile `.eml` via API + Chromium probe across `/inbox`, `/investigations`, detail tabs, `/indicators`, `/reports`, and `Ctrl+K` palette | **PASS** — `window.__xss === null`, `0` dialogs, `0` unsafe DOM sinks (`dangerouslySetInnerHTML`/`innerHTML`/`eval` grep clean) |
| **Sandboxed Email HTML Preview (`SafeEmailBody`)** | Inspected live `<iframe>` DOM attributes & generated `srcDoc` | **PASS** — `sandbox=""` (opaque origin), `referrerPolicy="no-referrer"`, `<meta http-equiv="Content-Security-Policy" content="default-src 'none'...">`, `0` `<script>` tags, `0` `javascript:` hrefs |
| **Observable Defanging (`DefangedValue`)** | Unit tests + Playwright `"Show raw"` toggle DOM inspection | **PASS** — renders `hxxps://...`, `[.]`, `[at]`; `"Show raw"` reveals text only inside `<span>` (`0` clickable `http(s):` or `javascript:` anchors) |
| **Open Redirect (`CWE-601`) on `/login?next=`** | Unit suite (`redirects.test.ts`, `8` tests) + Playwright login probes | **PASS** — `//evil.example`, `/\evil.example`, `https://evil.example`, and `javascript:alert(1)` all resolve to `/`; safe `/investigations?verdict=malicious` is preserved |
| **Session Cookies & Client Storage Hygiene** | Inspected HTTP `Set-Cookie`, `document.cookie`, `localStorage`, `sessionStorage`, rendered HTML | **PASS** — `sentinel_access` & `sentinel_refresh` carry `HttpOnly; SameSite=lax` (hidden from `document.cookie`), `localStorage` is empty, `sessionStorage` stores only `sentinel_tenant_slug`, zero tokens in HTML source |
| **CSRF Enforcement** | Cookie-authenticated `POST /api/v1/investigations/{id}/feedback` without `X-CSRF-Token` | **PASS** — blocked with HTTP `403` |
| **RBAC Route Gating (`viewer`)** | Network request listener while visiting `/admin`, `/investigations/new`, and `/inbox` as `viewer` | **PASS** — `ForbiddenShell` rendered immediately; `0` leaked API requests to `/tenant`, `/users`, `/auth/keys`, `/audit`, or `/connectors` |
| **Multi-Tenant UI & API Isolation** | Seeded second tenant (`bravo`) + secret investigation; queried as Tenant A owner across UI & API | **PASS** — Tenant B content absent from `/investigations`, `/investigations/{bravoId}/overview`, and direct API `GET` (`404`) |
| **HTTP Security Headers & CSP (`next.config.js`)** | Inspected header policy + verified zero redesign inline scripts/styles | **PASS (Unchanged Constraint)** — `default-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` |

---

## 2. Detailed Verification & `fp-check` Triage

### SEC-01 — Fixed in Stage 7: `DOMPurify.removeAllHooks()` lacked `try/finally` guarantee `[Low — TRUE POSITIVE, Fixed]`

- **Claim:** In [`src/lib/utils/security.ts`](../../../apps/web/src/lib/utils/security.ts), `sanitizeAndDefangHtml()` registered a global `afterSanitizeAttributes` hook and called `DOMPurify.removeAllHooks()` after `DOMPurify.sanitize()`. Had `DOMPurify.sanitize()` thrown on malformed input, the hook would stay registered across subsequent sanitizations.
- **Trigger & Root Cause:** Non-try/finally cleanup around global DOMPurify hook registration (`apps/web/src/lib/utils/security.ts:65-154` prior to Stage 7).
- **Remediation:** Wrapped `DOMPurify.addHook` and `return DOMPurify.sanitize(...)` inside `try { ... } finally { DOMPurify.removeAllHooks(); }` (`apps/web/src/lib/utils/security.ts:65-154`).
- **Verification:** `npx vitest run` (`104/104`) and Chromium XSS probe (`srcdocHasScript: false`, `srcdocHasJavascriptHref: false`).

### SEC-02 — Accepted / Baseline Constraint: `script-src 'self' 'unsafe-inline'` in CSP `[Informational — FALSE POSITIVE for Regression]`

- **Claim:** Production `Content-Security-Policy` in [`apps/web/next.config.js:5-7`](../../../apps/web/next.config.js) includes `script-src 'self' 'unsafe-inline'`.
- **Verification (`fp-check`):** Differential check confirmed `next.config.js` is byte-identical to pre-redesign `main` (`8252576`), and `apps/web` Next.js Pages Router requires either `'unsafe-inline'` or per-request nonce middleware for hydration boot scripts. Grep across all redesigned files confirmed `0` injected inline `<script>` tags and `0` `dangerouslySetInnerHTML`/`innerHTML`/`eval`/`new Function` sinks. Strict sandboxing inside `SafeEmailBody` (`sandbox=""` + `<meta http-equiv="Content-Security-Policy" content="default-src 'none'...; script-src 'none'">`) remains fully independent and enforced.

### SEC-03 — Accepted / Deployment Mode Note: `HttpOnly` Cookies Over Local HTTP Loopback & Optional `NEXT_PUBLIC_API_KEY` `[Informational — FALSE POSITIVE]`

- **Claim:** Observed `Set-Cookie` on `http://127.0.0.1` loopback (`sentinel_access`, `sentinel_refresh`, `sentinel_csrf`) omitted the `Secure` flag, and `client.ts` checks `process.env.NEXT_PUBLIC_API_KEY` only when no cookie session or explicit sessionStorage fallback key exists.
- **Verification (`fp-check`):**
  1. Cookie `Secure` is intentionally omitted by FastAPI when `request.url.scheme == "http"` on loopback dev servers and enabled behind HTTPS/TLS (`COOKIE_SECURE=true` in production deployment docs). `HttpOnly` (`sentinel_access` and `sentinel_refresh`) and `SameSite=lax` were observed active in Chromium, preventing JS reads via `document.cookie`.
  2. When running in standard same-origin proxy mode (`API_BASE === ""`), `getStoredAccessToken()` and `setStoredAccessToken()` refuse to store JWTs in `localStorage` or `sessionStorage` and scrub legacy `sentinel_access_token` / `sentinel_api_key` keys from `localStorage`.

### SEC-04 — CSV Formula Neutralization (`CWE-1236`) Across Table Exports `[Verified Safe — FALSE POSITIVE]`

- **Claim:** Untrusted email-derived indicator values exported via `Export defanged CSV` (`/indicators`) might trigger formula evaluation in spreadsheet clients.
- **Verification:** `buildIndicatorsCsv()` in [`src/lib/indicators/aggregate.ts:144-169`](../../../apps/web/src/lib/indicators/aggregate.ts) passes every field through `escapeCsvCell()`, prefixing leading `=`, `+`, `-`, `@`, `\t`, or `\r` with `'` and exporting only defanged values (`defangObservable`).

---

## 3. Active Local Harness Evidence Summary (`stage7_audit_report.json`)

- **Hostile EML Uploaded & Inspected:** Contained `<svg onload="window.__xss=1">` in sender display name, `<script>window.__xss=2</script>` in sender address, `<img onerror="window.__xss=3">` + `javascript:alert(4)` in Subject, `<script>` + `<form>` + external image + `javascript:` link in HTML body, and `<img onerror>` in attachment filename.
- **Observed Result in Chromium:** `window.__xss === null` across every view and after clicking `"Show raw"` in `DefangedValue` and typing raw `<img ...>` payloads into `CommandPalette`.
- **RBAC (`viewer`) & Multi-Tenant Checks:** Viewer navigation to `/admin` and `/investigations/new` rendered `Access restricted` with `0` leaked privileged API calls; Tenant A requests against Tenant B resources returned HTTP `404` and zero UI leakage.
