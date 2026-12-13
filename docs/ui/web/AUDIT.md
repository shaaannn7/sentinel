# SENTINEL Web Console — Stage 0 Baseline Audit

- **Branch:** `ui/web-redesign` (branched from `main` at `8252576`)
- **Audit Scope:** All 63 source/config/test/E2E files under `apps/web/`, live rendered pages across 3 viewports (`1440x900`, `1024x768`, `390x844`) and 6 states (`signed-out`, `signed-in-empty`, `signed-in-data` seeded with all 5 EML fixtures, `loading`, `error` with backend stopped, `forbidden` as `viewer`), `axe-core` WCAG 2.2 AA scan, mathematical contrast matrix, keyboard navigation pass, and production build bundle/performance measurements.
- **Before Screenshots:** [`docs/ui/web/before/`](./before/) (`159` PNG captures across 6 states × 3 viewports).

---

## 1. Agent Skills Inventory

| Skill (Prompt Section 3) | Status & Location | Safety Audit & Notes | Planned Use |
| --- | --- | --- | --- |
| `ui-ux-pro-max` | **Present** (`~/.gemini/config/skills/ui-ux-pro-max`, `~/.gemini/antigravity-cli/skills/ui-ux-pro-max`; `ui-ux-pro-max-skill` also present) | Safe (`scripts/*.py` use local CSVs only; no network/env exfiltration). Used `search.py --domain ux` and `--domain web` locally in Stage 0. | Stage 0–2 design direction, token hierarchy, density, WCAG checklist |
| `taste-skill` | **Present** (`~/.gemini/config/skills/taste-skill`) | `SKILL.md` (`tasteskill 2.5.1`) targets marketing sites, references Google Fonts/Iconify fetch scripts, and defines a Stop hook on `.taste-skill/build.json`. Overridden per Prompt §3/§4 (no external CDNs, keep dark calm analyst identity, never touch `.taste-skill/build.json`). | Stage 1 & 3 visual/typography/spacing anti-slop review only |
| `web-design-guidelines` | **Present** (`~/.gemini/config/skills/web-design-guidelines`, `.agents/skills/web-design-guidelines`) | `SKILL.md` requests fetching an external `command.md` from GitHub. Applied equivalent checks directly (WCAG 2.2 AA, focus, labels, touch targets, reduced motion, contrast) via `axe-core` and manual review without executing external fetch instructions. | Every stage accessibility & interface review |
| `react-best-practices` | **Present** (`~/.gemini/config/skills/react-best-practices`; `vercel-react-best-practices` also present) | Safe markdown rule catalog | Stage 2–7 waterfall removal, dynamic imports, memoization, bundle budget |
| `composition-patterns` | **Present** (`~/.gemini/config/skills/composition-patterns`; `vercel-composition-patterns` also present) | Safe markdown rule catalog | Stage 1 & 2 compound components (`VerdictBadge`, `DataTable`, `AppShell`, dialogs) |
| `react-view-transitions` | **Present** (`~/.gemini/config/skills/react-view-transitions`; `vercel-react-view-transitions` also present) | Safe markdown reference. React 18.3 constraint logged: cannot upgrade React or rely on experimental React `<ViewTransition>`; will check browser `document.startViewTransition` behind feature check + `prefers-reduced-motion` fallback. | Stage 6 only (report if limited on React 18) |
| `testing-web-applications` | **Present** (`~/.gemini/config/skills/testing-web-applications`) | Safe checklist; local server & fixtures only | Stage 7 security verification (XSS, CSRF, open redirect, cookies, RBAC) |
| `insecure-defaults` | **Missing** (not present in `~/.gemini/config/skills/`, `~/.gemini/antigravity-cli/skills/`, `.agents/skills/`, or `.github/skills/`) | Not installed per Prompt §3. Equivalent manual audit will be performed in Stage 7. | Stage 7 manual insecure-defaults audit |
| `differential-review` | **Present** (`~/.gemini/config/skills/differential-review`) | Safe workflow | Stage 7 diff security review |
| `fp-check` | **Present** (`~/.gemini/config/skills/fp-check`) | Safe verification methodology | Stage 7 finding verification |
| `reporting-security-findings` | **Present** (`~/.gemini/config/skills/reporting-security-findings`) | Safe formatting guidance | Stage 7 `docs/ui/web/SECURITY_REVIEW.md` |
| `react-native-guidelines`, Expo, Android, `burpsuite-project-parser`, XXE, deserialization, GraphQL, mobile skills | Present / N/A | Skipped per Prompt §3 (not applicable to Next.js web console) | — |

---

## 2. Baseline Verification & Performance Metrics

### 2.1 Commands Executed on `ui/web-redesign` (`main` baseline)

| Command | Result | Details |
| --- | --- | --- |
| `npm run lint` | **PASS** | `0` errors/warnings via `eslint pages src` (note: `apps/web/package.json` on `main` specifies `"eslint": "^10.16.0"` which conflicts with `eslint-config-next@16.5.0` during clean `npm ci`/`npm sbom`, while local `node_modules` currently has `eslint@9.39.5`) |
| `npm run type-check` | **PASS** | `0` errors (`tsc --noEmit --incremental false`; note `tsconfig.json` has `"strict": false`, `"strictNullChecks": true`) |
| `npm test` | **PASS** | `8` test files, `32` tests passed in `3.81s` (`vitest run`) |
| `npm run build` | **PASS** | `next build` (Next.js `16.5.0` Turbopack), `14/14` static pages built (`2` deprecation warnings for React 18 on Next 16) |
| `python3 e2e/run_e2e.py` (`npm run test:e2e`) | **PASS** | `1` E2E test passed (`4.6s`, Chromium headless `/usr/bin/chromium`) |

### 2.2 Production Route Sizes & Browser Web Vitals (`signed-in-data` @ `1440x900`)

Measured directly from `.next/build-manifest.json` (`raw_js`, `gz_js`) and headless Chromium `PerformanceObserver` (`LCP`, `TBT` from long tasks `> 50ms`, `CLS`, `DOMContentLoaded`):

| Route | Raw JS (KB) | Gzip JS (KB) | Chunks | Baseline LCP | Baseline TBT | Baseline CLS | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `/_app` (shared) | 324.8 | 102.4 (+9.7 CSS) | 6 | — | — | — | Loaded on every page (`49.8 KB` raw CSS) |
| `/` (Overview) | 331.8 | 103.7 | 6 | 92 ms | 49 ms | 0.0021 | Redirect missing when signed out |
| `/login` | 290.1 | 90.9 | 4 | — | — | — | Minimal entry; open-redirect risk on `next` |
| `/inbox` | 387.2 | 123.0 | 7 | 156 ms | 40 ms | 0.0130 | Highest base page aside from detail tab |
| `/investigations` | 328.3 | 102.4 | 6 | 76 ms | 37 ms | 0.0226 | No dynamic URL query filter sync |
| `/investigations/new` | 318.3 | 100.4 | 5 | 44 ms | 46 ms | 0.0016 | Dedicated upload route |
| `/investigations/[id]` | 278.0 | 87.4 | 4 | — | — | — | Redirects client-side to `/overview` |
| `/investigations/[id]/[tab]` | **754.2** | **245.2** | 7 | 112–136 ms | 39–45 ms | 0.0003–0.0016 | **Heaviest route:** eagerly bundles `@xyflow/react` + `framer-motion` across every tab |
| `/indicators` | 361.6 | 116.3 | 7 | 52 ms | 39 ms | 0.0016 | Fires `1 + 20` sequential/fan-out API calls on mount |
| `/reports` | 355.7 | 114.0 | 6 | 52 ms | 40 ms | 0.0037 | Fetches up to 100 investigations on mount |
| `/brain` | 321.5 | 100.7 | 5 | 68 ms | 45 ms | 0.0016 | No charts (`recharts` unused anywhere yet) |
| `/admin` | 378.6 | 118.7 | 7 | 60 ms | 39 ms | 0.0119 | Un-gated route loads admin JS for all roles |
| `/settings` | 325.6 | 102.3 | 5 | 64 ms | 39 ms | 0.0016 | Duplicate API-key & TOTP management surface |

---

## 3. Prompt Section 2 Verification & Newly Uncovered Issues

All 10 problems identified in Prompt §2 were **verified**, with the following additions and corrections:

1. **Top bar clipping root cause confirmed:** `src/components/AppShell.tsx:304` uses `h-13`, which is not a default Tailwind v3 spacing token (`h-12` = 3rem, `h-14` = 3.5rem exist, `h-13` produces `height: auto`), collapsing the sticky desktop header to text line-height right against the top viewport edge.
2. **Route scope expansion:** Beyond the 8 routes listed in §2, `apps/web/pages/` also includes `/settings` (`Workspace`), `/investigations/new`, `/investigations/[id]`, and `/investigations/[id]/[tab]` (plus Next.js server handlers `/api/health`, `/api/ready`, `/api/v1/[...path]`).
3. **Table column crushing at BOTH 1440px desktop and 390px phone (new major finding):** In `src/components/InvestigationTable.tsx:25-33,105-145`, fixed column widths (`w-48 + w-64 + w-36 + w-24 + w-32 + w-40` = 976px) compete in a flex container with `Subject` (`flex-1 min-w-0`), crushing `Subject` down to **`Ur...` / `In...` / `He...` even at `1440x900`** (visible in [`docs/ui/web/before/signed-in-data/1440x900/overview.png`](./before/signed-in-data/1440x900/overview.png)) and crushing all IDs and senders to single-letter prefixes on `390x844` ([`docs/ui/web/before/signed-in-data/390x844/investigations.png`](./before/signed-in-data/390x844/investigations.png)).
4. **Open redirect (`CWE-601`) on `/login` (new security finding):** `pages/login/index.tsx:65,84,108` validates `?next=` using only `router.query.next.startsWith('/')`, allowing protocol-relative external redirects like `/login?next=//evil.com` or `/login?next=/\evil.com`.
5. **Dual token storage & legacy `localStorage` fallback (security finding):** `src/lib/api/client.ts:58-91,421` stores `access_token` in `sessionStorage` alongside the `HttpOnly` cookie, and `getStoredApiKey()` still reads `window.localStorage.getItem('sentinel_api_key')` and `process.env.NEXT_PUBLIC_API_KEY`.
6. **API / client data mismatches (`API_GAPS.md` targets):**
   - `GET /api/v1/investigations` returns `InvestigationResponse` (without `artifacts`, `findings`, `auth_results`, `indicators`, or feedback), yet `src/lib/inbox/service.ts:49-89` tries reading those fields on every item to compute `hasAttachments`, `signals`, and `Spam` classification — silently dropping attachment badges and rule signals until a message is selected.
   - `pages/indicators/index.tsx:44-52` triggers a `1 + 20` waterfall (`useInvestigations` + `useQueries` fetching 20 individual investigations) because there is no tenant IOC endpoint; it also uses `const effectiveSearch = searchQuery || initialQuery` (line 81), which prevents clearing a `?q=` query parameter once loaded.
7. **Host `skops` absence & silent/cryptic errors:** Without optional `skops` in host `/usr/bin/python3`, `/api/v1/brain/status` and `/api/v1/brain/explain/[id]` return `500` (`apps/api/app/api/routes/brain.py:44` imports `BrainClassifier` outside its `try/except`). `BrainPage` displays `Unable to load Brain metrics (INTERNAL_SERVER_ERROR)` while leaving `Trigger Retrain` enabled, Overview displays `BRAIN ML HOLDOUT — Model status pending auth`, and `BrainForensicCard` silently returns `null`.
8. **Score vs Verdict & Color Inconsistencies:** For `phishing-like.eml` (score `56.0`, verdict `malicious`), `Detail Overview` renders a **red** `malicious` verdict pill next to an **amber** `Medium` threat-score pill (`riskScore >= 60 ? 'high' : 'medium'`), and triggered rules sum to `+66` points while the score breakdown sums to `56` due to backend category caps with zero UI explanation. Meanwhile `BrainForensicCard` colors `MALICIOUS` purple and `PHISHING` red, conflicting with `StatusBadge` and `globals.css`.
9. **Missing confirmation dialogs on destructive admin mutations:** Deleting users, revoking/rotating API keys, deleting connectors/integrations, rotating DEKs, and running retention purges in `src/components/admin/*.tsx` execute immediately on a single click without target-named confirmation.

---

## 4. Page & Role Map

| Route | Component File | Auth / Required Backend Permission(s) | Current UI Gate | Signed-Out Behavior |
| --- | --- | --- | --- | --- |
| `/login` | `pages/login/index.tsx` | Public (unauthenticated) | Redirects to `next` if authenticated (unsafe `startsWith('/')`) | Renders login / API key / OIDC form |
| `/` | `pages/index.tsx` | `investigations:read`, `brain:read`, `investigations:create` (upload) | None | Renders `0`/`—` counters, huge Dropzone, then `401 Authentication required` error card below fold |
| `/inbox` | `pages/inbox/index.tsx` | `investigations:read` (list + detail) | None | Renders empty inbox workbench ("No matching artifacts") with silent `401` |
| `/investigations` | `pages/investigations/index.tsx` | `investigations:read` | None | Renders filter bar + `401` error box + pagination `"Showing 0 of 0"` |
| `/investigations/new` | `pages/investigations/new.tsx` | `investigations:create` (`analyst`+) | None | Renders upload dropzone (even for signed-out or `viewer` users!) until upload fails |
| `/investigations/[id]` | `pages/investigations/[id].tsx` | `investigations:read` | None | Redirects client-side to `/investigations/[id]/overview` |
| `/investigations/[id]/[tab]` | `pages/investigations/[id]/[tab].tsx` | `investigations:read`, plus `investigations:analyze` / `enrich:run` / `ai:run` / feedback | None (action buttons always enabled, fail with error banner for `viewer`) | Shows raw `401` `ErrorState` |
| `/indicators` | `pages/indicators/index.tsx` | `investigations:read` | None | Renders `0` IOC stat cards + `401` `ErrorState` |
| `/reports` | `pages/reports/index.tsx` | `investigations:read` | None | Renders `0` / `—` metric tiles + `401` `ErrorState` |
| `/brain` | `pages/brain/index.tsx` | `brain:read`, `brain:retrain` | None (`Trigger Retrain` visible to all roles) | Renders `ErrorState` (`HTTP 401`) below hero + enabled `Trigger Retrain` button |
| `/admin` | `pages/admin/index.tsx` | `tenant:settings`, `users:manage`, `keys:manage`, `connectors:manage`, `integrations:manage`, `audit:read` | Yellow sign-in banner when `!isAuthenticated`; no RBAC gate for `viewer`/`analyst` | Signed-in `viewer` sees raw red text error `Forbidden: missing required permission tenant:settings` across every tab |
| `/settings` | `pages/settings/index.tsx` | Authenticated user (`auth/me`, `totp/enroll`), `/ready`, `brain:read` | None | Renders API key fallback form, non-functional TOTP button, and `Check Pending` status |
| `/api/health`, `/api/ready`, `/api/v1/[...path]` | `pages/api/{health,ready,v1/[...path]}.ts` | Proxies via `src/lib/server/proxy.ts` to `BACKEND_INTERNAL_URL` | Server-side stream proxy | Forwards headers/cookies transparently |

---

## 5. Component, Hook & Styling Audit

### 5.1 Components & Usage Map

- **Shell & Primitives:**
  - `AppShell.tsx` (used by all 11 authenticated/console pages) — Sidebar (`w-64`), mobile header/drawer (`md:hidden`), broken `h-13` top breadcrumb bar, session status card displaying raw UUID `tenant_id` (`00000000-...`), unguarded nav items, `"Threat Interceptor"` & `"01 // TRIAGE & QUEUE"` copy.
  - `PageHeader.tsx` (used by `investigations`, `investigations/new`, `investigations/[id]/[tab]`, `admin`, `settings`; **ignored** by `index`, `inbox`, `indicators`, `reports`, `brain` which hand-roll custom hero banners!).
  - `StatCard.tsx` (used ONLY inside `investigations/[id]/[tab].tsx`; `index`, `indicators`, `reports`, `brain` all hand-roll separate KPI cards with different borders/padding/typography!).
  - `StatusBadge.tsx` (used in `InvestigationTable`, `reports`, `[tab]`), `SeverityBadge.tsx` (used in `InvestigationTable`, `[tab]`; **broken string replace** on line 43: `colorClass.replace('bg-', 'bg-').replace('border-', 'bg-').replace('/10', '/20')` leaves invalid duplicate classes), `ThreatBadge.tsx` (used ONLY in `inbox` with `role="status"` on every row and hardcoded `rose-950`/`emerald-950` classes).
  - `EmptyState.tsx`, `ErrorState.tsx`, `LoadingState.tsx` — inconsistently adopted (`indicators` uses inline text `"Loading extracted observables..."`, `inbox` uses custom empty block, `admin` panels use raw `<div role="alert">` strings).
  - `UploadDropzone.tsx` (`index`, `investigations/new`) — references nonexistent `.ambient-grid` class, huge `p-8 md:p-10` height, extension validation only (no size check), no upload progress state.
  - `SafeEmailBody.tsx` (`EmailReadingPane`, `[tab]`) — solid security baseline (`DOMPurify` + empty `sandbox=""` iframe + `default-src 'none'` meta CSP + `defangTextUrls`), relies on one hardcoded `#0d1422` dark iframe background.
  - `BrainForensicCard.tsx` (`[tab]` Overview) — hardcoded `white/*` borders, inverted `MALICIOUS` purple vs `PHISHING` red, unconditional Framer Motion without reduced-motion guard, silently returns `null` when unavailable.
  - `ThreatRelationshipGraph.tsx` (`[tab]` Graph) — `28` hardcoded hex colors, node cap (`60`) and category filters implemented, lacks tabular accessible relationship view and defangs only `URL` type (not `IP`/`DOMAIN`).
  - `Admin/*Panel.tsx` (`TenantSettingsPanel`, `UsersKeysPanel`, `ConnectorsPanel`, `IntegrationsPanel`, `AuditLogsPanel`) — placeholder-only `<input>` fields missing `<label>` elements, inline raw alerts, zero destructive confirmation modals.

### 5.2 Hardcoded Colors, Typography & Contrast Failures

- **Hardcoded hex literals (`83` in non-test source across 5 files):**
  - `src/styles/globals.css` (`46` definitions including non-token `.hud-card` `#0E141C` / `#202B39`, `.kbd-key` `#283749`)
  - `src/components/ThreatRelationshipGraph.tsx` (`28` inline graph node/background/edge hexes)
  - `src/lib/utils/security.ts` (`6` iframe HTML email stylesheet hexes)
  - `src/components/inbox/EmailRow.tsx` (`2`: `#151D28`, `#121922`)
  - `src/components/SafeEmailBody.tsx` (`1`: `#0d1422`)
  - Plus Tailwind arbitrary palette classes (`bg-rose-950/*`, `bg-emerald-950/*`, `border-white/5`, `bg-white/5`, `text-purple-400`) bypassing design tokens in `ThreatBadge`, `EmailReadingPane`, `BrainForensicCard`, `InvestigationTable`.
- **Micro-typography `< 12px` (`75` instances across `15` files):** `text-[9px]` (`10`), `text-[10px]` (`16`), `text-[11px]` (`49`), plus `.eyebrow` (`0.68rem` = `10.88px`) and `.kbd-key` (`10px`) in `globals.css`. Monospace font is overused for section labels, nav headings, and body hints.
- **Removed focus outlines (`18` instances):** `focus:outline-none` without `focus-visible:ring-*` across `login/index.tsx`, `investigations/index.tsx`, `indicators/index.tsx`, `inbox/index.tsx` (`focus:ring-0` on checkboxes too), `settings/index.tsx`, and `EmailRow.tsx`.
- **Light theme:** Absent (`globals.css` defines only dark `:root` tokens except `@media print`).

#### Mathematical WCAG 2.2 Contrast Failures Measured

| Color Pair | Computed Ratio | WCAG AA Target | Verdict |
| --- | ---: | ---: | --- |
| `text-muted/60` (`#7D8B9B` @ 60%) on `bg-primary` / `bg-secondary` / `bg-tertiary` / `bg-elevated` | **2.50–2.71 : 1** | 4.5 : 1 | **FAIL** (Sidebar & Inbox hotkeys) |
| `text-muted/80` (`#7D8B9B` @ 80%) on `bg-primary`..`bg-elevated` | **3.37–3.93 : 1** | 4.5 : 1 | **FAIL** (EmailRow PTS score) |
| `verdict-unknown` (`#64748B`) on `bg-primary`..`bg-elevated` | **3.25–4.04 : 1** | 4.5 : 1 | **FAIL** |
| `text-muted` (`#7D8B9B`) on `bg-elevated` (`#1B2532`) | **4.45 : 1** | 4.5 : 1 | **FAIL** |
| `accent-red` (`#EF4444`) on `bg-elevated` (`#1B2532`) | **4.11 : 1** | 4.5 : 1 | **FAIL** |
| `StatusBadge` malicious (`#EF4444` on red/15% over `#0B0F14`) | **4.46 : 1** | 4.5 : 1 | **FAIL** (also flagged by `axe-core`) |
| `StatusBadge` phishing (`#EF4444` on red/10% over `#111720`) | **4.37 : 1** | 4.5 : 1 | **FAIL** |
| Borders: `--border-subtle` (`#1C2634`), `--border-color` (`#26313F`), `--border-strong` (`#344355`) vs card/page surfaces | **1.26–1.78 : 1** | 3.0 : 1 (UI boundary) | **FAIL** for input/control boundary contrast |

---

## 6. Accessibility Scan (`axe-core`) & Keyboard Audit Results

Automated `axe-core` (`wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa`) scanned **111** page/state/viewport combinations; **111/111** had at least one serious/critical violation:

| `axe-core` Rule | Impact | Total Node Hits | Affected Pages / Components |
| --- | --- | ---: | --- |
| `html-has-lang` | Serious | 111 | Missing `pages/_document.tsx` `<Html lang="en">` across every route |
| `document-title` | Serious | 75 | Missing `<Head><title>` on `/`, `/investigations`, `/investigations/new`, `/investigations/[id]/[tab]`, `/indicators`, `/reports`, `/brain` |
| `color-contrast` | Serious | 57 | `StatusBadge` (`malicious`), `EmailRow` (`text-muted/80`, `text-muted/90`), `Inbox` count pills (`text-[9px] text-text-muted`) |
| `label-content-name-mismatch` | Serious | 15 | `UploadDropzone.tsx:48` (`aria-label` differs from visible heading `"Upload an email artifact"`) |
| `nested-interactive` | Serious | 15 | `EmailRow.tsx:37,123` (`role="button"` container wraps `<button aria-label="Star/Unstar">`); also `InvestigationTable.tsx:100` (`onClick` div wraps `<Link>`) |
| `aria-required-children` | **Critical** | 9 | `pages/inbox/index.tsx:392` (`role="listbox"` contains `<EmailRow role="button">` / empty `<div>` instead of `role="option"`) |
| `select-name` | **Critical** | 9 | `pages/inbox/index.tsx:375` (`Sort` `<select>` lacks `<label>` or `aria-label`) |
| `scrollable-region-focusable` | Serious | 3 | `pages/reports/index.tsx:147` (`.overflow-x-auto` wrapper at `390x844` lacks `tabIndex={0}` & accessible label) |
| `target-size` | Serious | 3 | `EmailRow.tsx:123` (Star button renders at `22×22 px`, below WCAG 2.2 `24×24` AA and `44×44` mobile target) |

### Keyboard & Responsive Checks
- **Skip link:** Missing on every page (`hasSkipLink: false`).
- **Mobile drawer (`390x844`):** `Escape` key does **not** close the drawer (`mobileDrawerEscClosed: false`), and drawer lacks `role="dialog"`, `aria-modal="true"`, and focus return.
- **Tablists:** `Settings` (`pages/settings/index.tsx:93`), `EmailReadingPane` (`352` lines), and `Investigations/[tab]` (`192` route tabs) lack consistent `tablist`/`tab`/`aria-selected` or arrow-key navigation (only `Admin` uses `role="tablist"`).
- **Horizontal root scroll:** `0` views exceeded `window.innerWidth` (`scrollWidth <= innerWidth`), because flex tables crush internal columns instead of stacking or scrolling safely inside dedicated containers (`390x844/investigations.png` shows unusable 1-letter column widths).

---

## 7. Untrusted Data & Security Audit Summary

| Data / Input Vector | Current Rendering | Gap / Notes |
| --- | --- | --- |
| Email HTML body | `SafeEmailBody` -> `DOMPurify` (strips scripts, styles, imgs, forms, events, `href`, rewrites anchors to `data-defanged-href` + defanged text) inside `<iframe sandbox="">` with `<meta Content-Security-Policy default-src 'none'>` | Strong isolation; keep intact in all stages |
| Email plain text | `defangTextUrls` inside React JSX `<pre>` | Safe text rendering & defanging |
| Subject, sender, headers, findings, attachments | React JSX text interpolation (`{investigation.subject}`, `{h.value}`, etc.) | Safe text rendering; **no `mailto:`/`http:` links**, except sender display names / domains are not defanged if containing URLs |
| URL IOCs vs IP/Domain IOCs | `defangUrl()` applied to `URL` type in `Indicators`, `EmailReadingPane`, `IndicatorsTab`, `ThreatRelationshipGraph` | **Gap:** Domain, IP, and email observables are rendered raw (not defanged with `[.]` / `[at]`), no clean "Copy" vs explicit audited `"Show raw"` toggle (`Show raw` does not exist anywhere) |
| `/login?next=` | `router.query.next.startsWith('/')` (`pages/login/index.tsx:65,84,108`) | **Open redirect (`CWE-601`):** `//evil.com` passes `.startsWith('/')` |
| Auth session & storage | `HttpOnly` access/refresh cookies + non-HttpOnly `sentinel_csrf` header + `sessionStorage` `access_token` | **Gap:** Dual `sessionStorage` bearer storage undermines cookie-only XSS defense; `getStoredApiKey` still checks `localStorage` |
| RBAC & tenant UI gating | Server enforces RBAC/tenant isolation properly | **Gap:** Frontend exposes Admin/Settings/Retrain/New controls to unauthenticated & `viewer` users, causing avoidable `401`/`403` errors |

---

## 8. Ranked Top 10 Worst Problems

1. **Signed-out Dashboard Leaks Zeros, Upload Dropzone & Fails on Load** (`pages/index.tsx`, `AppShell.tsx`): Unauthenticated visits render `0` counts, `TRIAGE INBOX (0)`, a giant upload area, and background `401`/`500` queries instead of redirecting cleanly to `/login`.
2. **Broken Investigation Queue Layout at Desktop & Phone Widths** (`InvestigationTable.tsx`, `before/signed-in-data/1440x900/overview.png`, `before/signed-in-data/390x844/investigations.png`): Fixed column widths crush `Subject` to `Ur...` even at `1440px` and make the table unreadable on `390px` phones.
3. **Upload Area Dominates Overview Above the Work Queue** (`pages/index.tsx`, `UploadDropzone.tsx`): No "what needs my attention" strip; an oversized dropzone pushes Recent Investigations below the fold while mixing a CLI tip tile and cryptic `"Brain ML holdout —"` tile into KPIs.
4. **Critical & Serious WCAG 2.2 AA Failures Across Every Page** (`axe-core` hit `111/111` scans): Missing `<html lang>`, missing page `<title>`s, failing contrast on `StatusBadge` (`4.37–4.46:1`), `text-muted` alphas (`2.50–3.93:1`), and borders (`1.26–1.78:1`), critical `aria-required-children` & `select-name` on `/inbox`, nested interactive controls on `EmailRow` & `InvestigationTable`, `22px` star targets, missing skip link, and non-Esc-closable mobile drawer.
5. **No Role-Gated Navigation or Designed Forbidden State** (`AppShell.tsx`, `pages/admin`, `pages/brain`, `pages/investigations/new`): `viewer` and signed-out users see every Admin/Workspace nav item and hit raw inline permission errors; destructive admin mutations lack confirmation dialogs.
6. **Client-Side Data Waterfalls & List/Detail Contract Mismatches** (`pages/indicators/index.tsx`, `pages/inbox/index.tsx`, `src/lib/inbox/service.ts`): Indicators fires `1 + 20` requests and breaks clearing `?q=`; Inbox expects attachment/findings data omitted by the list API.
7. **Detail Page Lacks Verdict-First "Why" Hierarchy & Consistency** (`pages/investigations/[id]/[tab].tsx`, `BrainForensicCard.tsx`, `StatusBadge.tsx`, `ThreatBadge.tsx`): `56` risk shows `Medium` next to `MALICIOUS`, 6 of 9 breakdown tiles show `+0 pts`, rule sum (`+66`) mismatches total score (`56`) without explanation, two inconsistent badge systems exist without verdict symbols (`▲ ● ✓ ?`), and `[tab].tsx` eagerly ships `754 KB` JS (`@xyflow/react`).
8. **Open Redirect on `/login?next=` & Dual Browser Token Storage** (`pages/login/index.tsx`, `src/lib/api/client.ts`): `startsWith('/')` allows `//evil.com`, and `sessionStorage`/`localStorage` credential handling weakens strict `HttpOnly` session isolation.
9. **Clipped Top Bar & Pseudo-Hacker / Jargon-Heavy Chrome** (`AppShell.tsx`, `pages/index.tsx`, `pages/inbox/index.tsx`, `globals.css`): Invalid Tailwind `h-13` clips `OPS // SENTINEL / Overview` at the top edge; `"Threat Interceptor"`, `"01 // TRIAGE & QUEUE"`, `"Command Deck"`, `75` `<12px` micro-text classes, and infinite `.telemetry-beacon` pulse undermine calm clarity.
10. **Quick IOC Search Is a Dead Link & Placeholder-Only Forms** (`AppShell.tsx`, `Admin/*Panel.tsx`, `Settings`): No `Cmd/Ctrl+K` command palette or global keyboard shortcuts (`g o`, `g i`, `j/k`, `?`); admin creation forms omit `<label>` tags and `focus-visible` outlines (`18` `outline-none` inputs).

---

## 9. Captured Baseline Evidence Index

All `159` Playwright PNGs (captured before any UI code edits) are stored under [`docs/ui/web/before/`](./before/):
- `before/signed-out/{1440x900,1024x768,390x844}/` (`27` files: `overview`, `login`, `inbox`, `investigations`, `indicators`, `reports`, `brain`, `admin`, `settings`)
- `before/signed-in-empty/{1440x900,1024x768,390x844}/` (`27` files: empty DB state across 9 protected routes)
- `before/signed-in-data/{1440x900,1024x768,390x844}/` (`48` files: all 9 routes + all 7 investigation detail tabs seeded from the 5 `apps/api/app/tests/fixtures/*.eml` files)
- `before/loading/{1440x900,1024x768,390x844}/` (`21` files: `overview`, `investigations`, `inbox`, `indicators`, `reports`, `admin`, `detail-overview` under delayed API loading)
- `before/error/{1440x900,1024x768,390x844}/` (`24` files: backend terminated -> genuine `BAD_GATEWAY` / network outage UI)
- `before/forbidden/{1440x900,1024x768,390x844}/` (`12` files: authenticated `viewer` role opening `admin`, `settings`, `brain`, `investigations-new`)
