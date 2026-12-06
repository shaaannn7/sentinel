# SENTINEL Capability Status & Roadmap

This document tracks verified implementation status across SENTINEL's three delivery surfaces (**CLI**, **FastAPI Backend**, and **Web Console**). For historical scaffolding tasks, see [docs/history/implementation-tasks.md](history/implementation-tasks.md). For per-change uplift verification, see [docs/uplift/LEDGER.md](uplift/LEDGER.md) and [docs/uplift/BASELINE.md](uplift/BASELINE.md).

---

## Current Verification Snapshot (Observed)

- **Backend tests (`apps/api`):** `207 passed` (`0` failed, `0` skipped) via `pytest -v` (unit, security hardening, ML integrity, auth/migrations, tenant isolation, OIDC/identity, audit logging, data lifecycle, async state/queue/worker isolation, provider resilience/cache, SSE/ETag, mail connectors [5a/5b/5c/5d + envelope crypto], observability, hostile-input, and Hypothesis property-based fuzz tests).
- **Measured backend coverage:** **`82%` production code** (`7,858` statements, `1,397` missed excluding test suites; **`87.66%` overall** across `app/` with `11,768` statements). Note: `cli.py`, `worker.py` entrypoint, and offline training scripts are exercised selectively via smoke invocations rather than full interactive TUI coverage.
- **Static & dependency gates (backend):** `ruff check` (`All checks passed!`), `mypy` (`0` errors across `52` hardened source files), `pip-audit --strict` (`No known vulnerabilities found`), hash-pinned `requirements.lock` verified.
- **Load benchmark (`apps/api/scripts/load_bench.py`, `--count 25 --concurrency 4`):** Enqueue **`20.78 req/s`** (`p50=160.38 ms`, `p95=298.55 ms`, `p99=309.05 ms`), Worker drain **`8.82 msg/s`** (`warm p50=100.21 ms`, `p95=119.94 ms`, `p99=120.83 ms`, **`4.208 s`** total end-to-end, `25/25` completed).
- **Web console checks (`apps/web`):** `npm run lint`, `npm run type-check`, and `npm test -- --watchAll=false` (`5` Jest suites, `24 passed`) pass locally. However, the web console retains mock/demo fallbacks and legacy Next.js 14 dependencies pending **Phase 8** (see below).

---

## Shipped (Hardened & Tested)

- **Deterministic Email Parsing (`apps/api/app/services/email_parser/`):** RFC 5322 / MIME parsing with pre-parse `MAX_UPLOAD_SIZE` checks, iterative MIME depth & `MAX_EMAIL_PARTS` caps, stdlib `RecursionError` protection, header length/count sanitization, ZIP/GZIP archive ratio & byte inspection without execution, `MAX_PARSE_SECONDS` budgets, allowlist HTML sanitization, and URL/IP/domain extraction.
- **Evidence-First Analyzers & Authoritative Scoring (`apps/api/app/services/analysis/`):** 7 independent analyzers (authentication, headers, URLs, domains, IPs, attachments, content), bounded category scoring, and evidence-linked findings. Deterministic verdicts (`benign`, `suspicious`, `phishing`, `malicious`) remain authoritative for persisted investigations.
- **Safe ML Advisory Brain (`apps/api/app/brain/`):** Compressed `skops==0.16.0` stacked ensemble (`model.skops`, `.joblib`/pickle rejected), SHA-256 manifest pin (`manifest.py`) + optional HMAC-SHA256 signature verification (`ML_MODEL_SIGNING_KEY`), strict `_ALLOWED_SKOPS_TYPES` load allowlist, `model_version` & `model_sha256` provenance logging, and runtime-isolated threat memory (`THREAT_MEMORY_PATH`).
- **Fail-Closed Auth, Identity, RBAC & Multi-Tenancy (`apps/api/app/core/`, `app/db/tenant.py`, `app/services/{identity,audit}.py`):** Default `AUTH_ENFORCE=true`, `DEMO_MODE=false`, `APP_HOST=127.0.0.1`; localhost-only demo mode guard; `TenantRepository` single gateway across 13 tenant-owned tables + PostgreSQL RLS (`SET LOCAL app.current_tenant_id`) + reversible Alembic backfill migration (`20261202_multitenancy`); 4-tier RBAC matrix (`viewer`/`analyst`/`admin`/`owner`); tenant-scoped salted SHA-256 API keys; local `scrypt` passwords, brute-force lockout (`423`), RFC 6238 TOTP MFA, HS256 JWT + rotatable refresh tokens (`RefreshTokenRecord`), OIDC login/callback, tenant `/api/v1/users` management; append-only `AuditLog` + filtered JSONL/CSV export; per-tenant `store_raw_email`, `DELETE /investigations/{id}`, `POST /tenant/purge-expired`, and owner-only `DELETE /tenant` offboarding.
- **Asynchronous Pipeline & Resilience (`apps/api/app/services/{queue,worker_tasks,resilience}.py`, `app/worker.py`, `app/api/routes/{jobs,investigations}.py`):** State machine migration (`20261206_async_state`, `queued` -> `parsing` -> `analyzing` -> `enriching` -> `completed` | `partial` | `failed` with `?status=complete` alias), durable `rq==3.0.1` job queue (`JOB_QUEUE_MODE=auto|redis|inline`), atomic per-tenant queue/concurrency backpressure (`429 Retry-After`), isolated `app.worker` (`RLIMIT_CPU` caps, ContextVar offline parsing network guard, ML preload before fork, `finally:` cleanup of ephemeral `.staging` files), DLQ inspection (`/api/v1/jobs/dlq`) + safe requeue, per-provider `CircuitBreaker` (`closed`/`open`/`half_open`) + jittered backoff retries + LRU/TTL `IndicatorCache`, tenant-scoped SSE (`GET /api/v1/investigations/{id}/events`), conditional `ETag`/`304` polling, Compose & Helm `worker` deployments, and reproducible load benchmark (`scripts/load_bench.py`).
- **Mail Ingestion Connectors (`apps/api/app/services/connectors/`, `app/services/crypto.py`, `app/api/routes/connectors.py`):** AES-256-GCM envelope encryption (`CREDENTIALS_MASTER_KEY` wrapping per-tenant DEKs in `tenant_encryption_keys`, atomic `/api/v1/connectors/rotate-keys`), read-only enforcement (`read_only=true`), tenant isolation + PostgreSQL RLS (`20261206_connectors`), `CONNECTORS_ENABLED=false` feature flag, 5a "Report Phishing" intake (`message/rfc822` + inline forward extraction, dedup, HMAC/token auth, safe static acknowledgment), 5b Microsoft 365 Graph (`Mail.Read`, `@odata.deltaLink`, `429` backoff, webhook subscriptions/`clientState`), 5c Google Workspace Gmail (`RS256` DWD JWT/`gmail.readonly` & OAuth refresh, `historyId`, quota retries), and 5d Generic TLS IMAP (`TLSv1.2+` verified, connection pool, `EXAMINE`/`BODY.PEEK[]`, `IDLE`, UID cursor, `run_connector_sync_job`).
- **CLI & Folder Watcher (`apps/api/cli.py`, `apps/api/app/watch.py`):** Local SQLite or API-backed CLI (`status`, `analyze`, `view`, `list`, `explain`, `watch`, `inbox`, `brain`, `serve`, `interactive`) with deterministic scoring and parse-before-store safeguards.
- **Container & CI Supply Chain:** Multi-stage non-root Dockerfiles, read-only rootfs configurations in Docker Compose and Kubernetes Helm charts (`secrets.yaml`, Redis `--requirepass`), GitHub Actions CI (`ruff`, `mypy`, `pytest --cov`, `pip-audit`, CycloneDX SBOMs, Gitleaks, Compose/Helm checks), and Dependabot.

---

## In Progress

- **Positioning, Naming & Governance (`Phase 1`):** Naming/trademark evaluation, license strategy memo, reconciled architecture/API/ML documentation, updated README, governance templates, changelog, and pre-commit hooks.
- **Web Console (`apps/web`, Prototype -> Target `Phase 8`):** Next.js 14 pages currently render investigation upload/detail/list views and read/save `X-API-Key` in Settings, but retain demo data fallbacks (`inbox`, `reports`, `brain`, `indicators`), legacy `error.detail` parsing in `lib/api.ts`, static `ThreatRelationshipGraph`, and 43 `npm audit` advisories (primarily Next 14 / Zod 3 / ESLint 8) scheduled for upgrade in Phase 8.

---

## Planned Roadmap

1. **Phase 6 — Outbound Integrations & Workflow:** Slack/Teams alerts, HMAC outbound webhooks with delivery logs, Jira/ServiceNow ticketing, STIX 2.1 / CEF SIEM/SOAR export + playbook, encrypted outbound secrets, and analyst feedback loop (plus automated scheduled `retention_days` sweeps).
2. **Phase 7 — Real-World Detection Benchmark & Tuning:** Curated real-world evaluation dataset (`--real` and public corpora), false-positive/false-negative calibration, deterministic analyzer improvements without synthetic overfitting.
3. **Phase 8 — Frontend Overhaul (`apps/web`):** Unified API client and `{error, code, request_id}` error handling, Next.js 16 / Zod 4 upgrade (`npm audit` clean), live data wiring (`202` queued/SSE streams, zero silent demo fallbacks), interactive `@xyflow/react` graph, Playwright E2E suite.
4. **Phase 9 & 10 — Packaging, Docs & Production Launch:** PyPI/Docker release pipeline, air-gapped offline bundle verification, production SLOs/runbooks, and launch readiness review.
