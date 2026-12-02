# SENTINEL Capability Status & Roadmap

This document tracks verified implementation status across SENTINEL's three delivery surfaces (**CLI**, **FastAPI Backend**, and **Web Console**). For historical scaffolding tasks, see [docs/history/implementation-tasks.md](history/implementation-tasks.md). For per-change uplift verification, see [docs/uplift/LEDGER.md](uplift/LEDGER.md) and [docs/uplift/BASELINE.md](uplift/BASELINE.md).

---

## Current Verification Snapshot (Observed)

- **Backend tests (`apps/api`):** `170 passed` (`0` failed, `0` skipped) via `pytest -v` (including unit, security hardening, ML integrity, auth/migrations, observability, hostile-input, and Hypothesis property-based fuzz tests).
- **Measured backend coverage:** **`79%` production code** (`4,078` statements, `850` missed excluding test suites; `85%` overall across `app/`). Note: `cli.py` is tested selectively via unit tests (`test_watch_cli.py`) rather than full end-to-end interactive TUI coverage.
- **Static & dependency gates (backend):** `ruff check` (`0` errors on hardened modules and security tests), `mypy` (`0` errors across 23 hardened source files), `pip-audit --strict` (`0` known vulnerabilities), hash-pinned `requirements.lock` verified.
- **Web console checks (`apps/web`):** `npm run lint`, `npm run type-check`, and `npm test` (`5` Jest suites, `24 passed`) pass locally. However, the web console retains mock/demo fallbacks and legacy Next.js 14 dependencies pending **Phase 8** (see below).

---

## Shipped (Hardened & Tested)

- **Deterministic Email Parsing (`apps/api/app/services/email_parser/`):** RFC 5322 / MIME parsing with pre-parse `MAX_UPLOAD_SIZE` checks, iterative MIME depth & `MAX_EMAIL_PARTS` caps, stdlib `RecursionError` protection, header length/count sanitization, ZIP/GZIP archive ratio & byte inspection without execution, `MAX_PARSE_SECONDS` budgets, allowlist HTML sanitization, and URL/IP/domain extraction.
- **Evidence-First Analyzers & Authoritative Scoring (`apps/api/app/services/analysis/`):** 7 independent analyzers (authentication, headers, URLs, domains, IPs, attachments, content), bounded category scoring, and evidence-linked findings. Deterministic verdicts (`benign`, `suspicious`, `phishing`, `malicious`) remain authoritative for persisted investigations.
- **Safe ML Advisory Brain (`apps/api/app/brain/`):** Compressed `skops==0.16.0` stacked ensemble (`model.skops`, `.joblib`/pickle rejected), SHA-256 manifest pin (`manifest.py`) + optional HMAC-SHA256 signature verification (`ML_MODEL_SIGNING_KEY`), strict `_ALLOWED_SKOPS_TYPES` load allowlist, `model_version` & `model_sha256` provenance logging, and runtime-isolated threat memory (`THREAT_MEMORY_PATH`).
- **Fail-Closed Auth, Secrets & API Hardening (`apps/api/app/core/`):** Default `AUTH_ENFORCE=true`, `DEMO_MODE=false`, `APP_HOST=127.0.0.1`; localhost-only demo mode guard; DB-backed salted SHA-256 `ApiKeyRecord` + `/api/v1/auth/keys` create/list/rotate/revoke endpoints; Redis/memory rate limiting with full hashed keys; `X-Request-ID` tracing; unified `{error, code, request_id}` API error schema; `STORE_RAW_EMAIL` enforcement.
- **CLI & Folder Watcher (`apps/api/cli.py`, `apps/api/app/watch.py`):** Local SQLite or API-backed CLI (`status`, `analyze`, `view`, `list`, `explain`, `watch`, `inbox`, `brain`, `serve`, `interactive`) with deterministic scoring and parse-before-store safeguards.
- **Container & CI Supply Chain:** Multi-stage non-root Dockerfiles, read-only rootfs configurations in Docker Compose and Kubernetes Helm charts (`secrets.yaml`, Redis `--requirepass`), GitHub Actions CI (`ruff`, `mypy`, `pytest --cov`, `pip-audit`, CycloneDX SBOMs, Gitleaks, Compose/Helm checks), and Dependabot.

---

## In Progress

- **Positioning, Naming & Governance (`Phase 1`):** Naming/trademark evaluation, license strategy memo, reconciled architecture/API/ML documentation, updated README, governance templates, changelog, and pre-commit hooks.
- **Web Console (`apps/web`, Prototype -> Target `Phase 8`):** Next.js 14 pages currently render investigation upload/detail/list views and read/save `X-API-Key` in Settings, but retain demo data fallbacks (`inbox`, `reports`, `brain`, `indicators`), legacy `error.detail` parsing in `lib/api.ts`, static `ThreatRelationshipGraph`, and 43 `npm audit` advisories (primarily Next 14 / Zod 3 / ESLint 8) scheduled for upgrade in Phase 8.

---

## Planned Roadmap

1. **Phase 3 — Multi-Tenancy, Identity & Audit Logging:** `organizations`, `users`, `memberships` tables, tenant isolation layer + PostgreSQL RLS, OIDC login, per-tenant retention (`STORE_RAW_EMAIL`), and append-only audit logs.
2. **Phase 4 — Asynchronous Pipeline & Scalability:** Durable Redis job queue and isolated analysis workers, state machine (`queued` -> `complete`/`partial`/`failed`), retries/DLQ, provider circuit breakers, SSE progress streams, and measured load benchmarks.
3. **Phase 5 — Mail Ingestion Integrations:** Phishing forward intake (`message/rfc822`), Microsoft 365 (Graph API), Google Workspace (Gmail API), and TLS IMAP connectors.
4. **Phase 6 — Response & Enterprise Integrations:** SOC actions (quarantine/retract with human approval), SIEM/SOAR syslog & webhooks, STIX 2.1 export, PDF dossiers, and scheduled reports.
5. **Phase 7 — Real-World Detection Benchmark & Tuning:** Curated real-world evaluation dataset (`--real` and public corpora), false-positive/false-negative calibration, deterministic analyzer improvements without synthetic overfitting.
6. **Phase 8 — Frontend Overhaul (`apps/web`):** Unified API client and `{error, code, request_id}` error handling, Next.js 16 / Zod 4 upgrade (`npm audit` clean), live data wiring (zero silent demo fallbacks), interactive `@xyflow/react` graph, Playwright E2E suite.
7. **Phase 9 & 10 — Packaging, Docs & Production Launch:** PyPI/Docker release pipeline, air-gapped offline bundle verification, production SLOs/runbooks, and launch readiness review.
