# SENTINEL Phase 0 Baseline & Reconnaissance Report

**Date:** 2026-12-02  
**Branch / Commit at Baseline:** `main` (`f19c82b`, 2 commits ahead of `origin/main` `abd531c`)  
**Scope:** Read-only reconnaissance across repository structure, runtime behavior, `AUDIT_REPORT.md`, `README.md`, dependencies, and live CLI/API sample runs.

> **Workspace note:** At Phase 0 start, the working tree already contained uncommitted changes in `apps/web` (`package.json`, `pages/index.tsx`, `pages/indicators/index.tsx`, `pages/reports/index.tsx`, `src/components/AppShell.tsx`, `src/styles/globals.css`, `tailwind.config.js`), untracked `apps/web/pages/inbox/`, `apps/web/pages/settings/`, `apps/web/src/components/inbox/`, `apps/web/src/lib/inbox/`, `.agents/`, and `skills-lock.json`, plus local `sentinel.db` files at the repo root and `apps/api/sentinel.db`. Phase 0 left all of those untouched.

---

## 1. Repository Map & Architecture Summary (Code-Verified)

### Top-Level Structure & Entry Points

| Path | Observed Reality |
| --- | --- |
| `sentinel` | Bash launcher calling `PYTHONPATH=apps/api python3 apps/api/cli.py`. Supports `analyze`, `list`, `status`/`dashboard`, `view`, `themes`, `config`, `interactive`, `serve`, `inbox`, `brain`, `explain`, `watch`, and `cli` alias. |
| `apps/api/` | FastAPI 0.135.3 backend, Rich CLI (`cli.py`, 1,846 lines), folder watcher (`app/watch.py`), SQLAlchemy 2.0 ORM, Alembic migrations, deterministic analyzers, and Brain v2 ML/rule/memory layer. |
| `apps/web/` | Next.js 14.2.35 (Pages Router) TypeScript console with React Query, Tailwind CSS, Jest + RTL tests. Actively developed locally despite README calling it "not part of the released terminal workflow". |
| `apps/desktop/` | **Broken placeholder:** `package.json`, `main.js`, and `preload.js` contain markdown LLM prompt notes (`**Fact-Forcing Details**...`), not valid JSON or JavaScript. |
| `packages/` | `packages/shared-types` and `packages/ui` exist as **empty directories** (0 files). |
| `infrastructure/k8s/helm-chart/` | Helm chart deploying `api` (2 replicas), `web` (2 replicas), `postgres` (StatefulSet), and `redis` (Deployment). |
| `docker-compose.yml` | Defines `api`, `web`, `postgres` (`postgres:15-alpine`), and `redis` (`redis:7-alpine`), bound to `127.0.0.1` with resource limits and non-empty env checks (`:?must be set`). |
| `.github/workflows/ci.yml` | Runs `backend-test` (`pytest -v`), `frontend-test` (`lint`, `type-check`, `test`, `build`), and `infra-validation` (`docker compose config`, `helm lint`, `helm template`). |
| `docs/` | Architecture, API, ML validation, threat model, and `implementation-progress.md`. |

### FastAPI Route Table (`apps/api/app/main.py` & `app/api/routes/`)

| Method | Path | Auth Dependency | Rate Limit | Handler |
| --- | --- | --- | --- | --- |
| `GET` | `/health` | None | Default (`120/minute`) | `health.py:10` |
| `GET` | `/ready` | None | Default (`120/minute`) | `health.py:16` |
| `POST` | `/api/v1/investigations` | `require_analyst` | `RATE_LIMIT_UPLOAD` (`15/minute`) | `investigations.py:65` |
| `POST` | `/api/v1/investigations/{id}/analyze` | `require_analyst` | `RATE_LIMIT_EXPENSIVE` (`6/minute`) | `investigations.py:204` |
| `POST` | `/api/v1/investigations/{id}/ai-analysis` | `require_analyst` | `RATE_LIMIT_EXPENSIVE` (`6/minute`) | `investigations.py:234` |
| `GET` | `/api/v1/investigations/{id}/ai-reports` | `require_viewer` | Default | `investigations.py:250` |
| `POST` | `/api/v1/investigations/{id}/enrich` | `require_analyst` | `RATE_LIMIT_EXPENSIVE` (`6/minute`) | `investigations.py:270` |
| `GET` | `/api/v1/investigations` | `require_viewer` | Default | `investigations.py:305` |
| `GET` | `/api/v1/investigations/{id}` | `require_viewer` | Default | `investigations.py:325` |
| `GET` | `/api/v1/investigations/{id}/report` | `require_viewer` | Default | `investigations.py:335` |
| `GET` | `/api/v1/brain/status` | `require_viewer` | Default | `brain.py:37` |
| `GET` | `/api/v1/brain/explain/{id}` | `require_viewer` | Default | `brain.py:88` |
| `POST` | `/api/v1/brain/retrain` | `require_admin` | `RATE_LIMIT_EXPENSIVE` (`6/minute`) | `brain.py:157` |

### Database Models & Alembic History (`apps/api/app/models/` & `apps/api/alembic/`)

12 SQLAlchemy tables exist (`Base.metadata.create_all` is also called at startup in `main.py:30` and `cli.py:57`):
- `investigations` (`Investigation`)
- `email_artifacts` (`EmailArtifact`), `email_headers` (`EmailHeader`), `artifact_attachments` (`ArtifactAttachment`)
- `indicators` (`Indicator`), `authentication_results` (`AuthenticationResult`), `received_hops` (`ReceivedHop`)
- `evidence` (`Evidence`), `findings` (`Finding`), `timeline_events` (`TimelineEvent`), `analysis_stages` (`AnalysisStage`)
- `ai_audits` (`AIAudit`)
- Alembic revisions (2 total):
  1. `38907ae8a829` (`20260903_1050_38907ae8a829_initial_schema.py`) — creates all 12 tables.
  2. `20261004_score_version` (`20261004_1200_add_score_version.py`) — adds `investigations.score_version`.

### One-Page Architecture Summary (From Code)

SENTINEL is a synchronous, single-tenant modular monolith backed by SQLite (CLI/local default) or PostgreSQL (Docker/Helm). On upload (`POST /api/v1/investigations`), the API streams `.eml` bytes up to `MAX_UPLOAD_SIZE` (10 MiB), parses MIME/headers/bodies/attachments/URLs/IPs/domains via `app/services/email_parser/parser.py`, stores the raw artifact under `LocalArtifactStorage` (`UPLOAD_DIR/{sha256[:16]}_{sanitized_name}`), and runs the synchronous 7-analyzer deterministic pipeline (`app/services/analysis/orchestrator.py`), scoring engine (`app/services/scoring/engine.py`), and timeline builder (`app/services/timeline/builder.py`).

**Critical architectural discrepancy discovered:** Although `README.md` and `docs/architecture/` state that deterministic scoring is the source of truth and ML is optional enrichment, `app/services/analysis/orchestrator.py:66-74,125-134` unconditionally invokes `Brain.analyse()` (`app/brain/orchestrator.py`), which runs a stacked scikit-learn ensemble (`W_ML=0.55`), `AdvancedRuleEngine`, and `MemoryStore` (`W_MEMORY=0.10`), and **overwrites** `investigation.verdict`, `investigation.risk_score`, and `investigation.summary` with the Brain output while leaving the deterministic `score_breakdown` in place. Furthermore, `MemoryStore.record()` attempts to write directly into `apps/api/app/brain/memory/threat_memory.json` inside the source tree on every threat verdict. AI enrichment (`POST /api/v1/investigations/{id}/ai-analysis` or `--ai`) is separate, synchronous, evidence-projected (`evidence_for()`), and audited in `ai_audits`.

---

## 2. Clean-Environment Baseline Results

### Python Environment & README Install

- Host runtime: `Python 3.14.10` (`python3.11` binary referenced in `README.md` line 229 is not installed; Quick Start line 74 uses `python3`).
- Created clean virtual environment `/tmp/sentinel-venv` and ran `pip install -r apps/api/requirements.txt`:
  - **Exit code:** `0` (all 17 entries installed cleanly).
  - **Missing runtime dependency discovered:** `app/watch.py:80-81` imports `watchdog.observers` and `watchdog.events`, which is **not declared** in `apps/api/requirements.txt`. Running `./sentinel watch` fails with `ModuleNotFoundError: No module named 'watchdog'`.
  - **Missing test/dev tooling:** `pytest-cov`, `ruff`, `mypy`, and `pip-audit` are absent from `requirements.txt`.
  - **Unpinned ML dependencies:** `scikit-learn>=1.4.0`, `joblib>=1.3.0`, `numpy>=1.24.0`, `rich>=13.0.0` lack upper pins. Clean install pulled `scikit-learn==1.9.1` and `numpy==2.5.5`, while `model.joblib` was pickled under `scikit-learn 1.9.0`, emitting **15 `InconsistentVersionWarning`s** on every model load.

### Backend Test Suite & Measured Coverage

- Command (exact README clean venv): `pytest -v` in `apps/api/`
  - **Result:** `117 passed` in `5.02s` (`0` failed, `0` skipped, `18` warnings).
- Real coverage measurement (`COVERAGE_FILE=/tmp/sentinel*.coverage`, `pytest-cov 7.1.0`):
  - Across `app/` (including test files): **`79%`** (`4,536` statements, `949` missed; `cli.py` unimported = `0%`).
  - Production code only (`app/` excluding `app/tests/*` and `app/brain/tests/*`): **`74%`** (`3,609` statements, `945` missed).
  - Key under-tested modules: `cli.py` (`0%` of 1,846 lines), `app/watch.py` (`0%`), `app/brain/train.py` (`0%`), `app/brain/training/evaluate.py` (`0%`), `app/api/routes/health.py` (`36%`), `app/brain/explainer.py` (`37%`), `app/api/routes/brain.py` (`43%`), `app/db/session.py` (`48%`).
  - **Contradiction:** `docs/implementation-progress.md` claims `90%+` / `>90%` coverage; measured production coverage is `74%` (`app/`), and far lower once `cli.py` is counted.

### Web Package Checks (`apps/web`)

Host Node/npm: `v24.22.3` / `npm 11.19.1` (CI uses Node 20). Fresh `npm ci --dry-run` and `npm install --package-lock-only --dry-run` in `/tmp` both resolved cleanly with exit `0`.

| Check | Command | Result | Notes |
| --- | --- | --- | --- |
| Type check | `npm run type-check` | **PASS** (exit 0) | `apps/web/package.json` has uncommitted `--incremental false` edit. |
| Lint | `npm run lint` | **PASS** (exit 0) | `apps/web/package.json` has uncommitted `--no-cache` edit. |
| Unit tests | `npm test -- --watchAll=false` | **PASS** (exit 0) | `5` suites, `24` passed (`3.035s`). Jest `--coverage` covers only 8 files (`83.24%` stmts, `60.91%` branches, `62.5%` funcs, `86.41%` lines). |
| Production build | `npm run build` | **PASS** (exit 0)* | Generated `12/12` static pages. *Failed inside sandbox (`EROFS` on `.next/trace`), passed outside sandbox. |

### Infrastructure Validation

- `docker compose config`: **FAIL** (`error while interpolating services.api.environment.ADMIN_API_KEY: required variable ADMIN_API_KEY is missing a value`). Fails both for `cp .env.example .env && docker compose up --build` (because `.env.example` leaves secrets empty) and for `.github/workflows/ci.yml` (`infra-validation` runs `docker compose config` without setting env vars).
- `helm lint infrastructure/k8s/helm-chart`: **PASS** (`1 chart(s) linted, 0 chart(s) failed`, 1 info notice about missing `Chart.yaml` icon).

---

## 3. Verified `AUDIT_REPORT.md` Table + New Findings

### Original 15 Audit Findings

| ID | Finding | Status | Evidence (File & Line) | Notes |
| --- | --- | --- | --- | --- |
| C-001 | PostgreSQL trust authentication | **Fixed** (Compose) / **Weak** (Helm) | `docker-compose.yml:12,74`; `infrastructure/k8s/helm-chart/values.yaml:14,81` | Compose removed `trust` and requires `POSTGRES_PASSWORD`. Helm still ships hardcoded `change_me_in_prod`. |
| C-002 | Missing Python dependencies | **Partially fixed** | `apps/api/requirements.txt:14-17`; `apps/api/app/watch.py:80-81` | `scikit-learn`, `joblib`, `numpy`, `rich` added, but `watchdog` is still missing (crashes `./sentinel watch`), and ML packages lack upper pins. |
| H-001 | Redis without authentication | **Fixed** (Compose) / **Still open** (Helm) | `docker-compose.yml:13,96`; `infrastructure/k8s/helm-chart/values.yaml:15`; `redis-deployment.yaml:20-29` | Compose requires `REDIS_PASSWORD`; Helm Redis has no `--requirepass` and `REDIS_URL: redis://sentinel-redis:6379/0`. |
| H-002 | Optional API key authentication | **Partially fixed** | `apps/api/app/core/config.py:26,33`; `apps/api/app/core/auth.py:76-90` | `validate_runtime_security()` fails closed if `DEMO_MODE=false` without keys, and Compose/Helm set `AUTH_ENFORCE=true`. However, `Settings()` defaults to `DEMO_MODE=True` and `AUTH_ENFORCE=False`, and keys are plaintext env strings (not hashed/rotatable). |
| H-003 | No rate limiting | **Partially fixed** | `apps/api/app/core/limiter.py:17-38`; `investigations.py:66,205,235,271`; `brain.py:158` | `slowapi` limits added. However, `rate_limit_key_func` truncates `auth_header[:32]` (Bearer prefix collisions), defaults to `memory://` in demo mode, and `limiter.py` has no Redis connection failure fallback after init. |
| H-004 | ML model loaded without integrity check | **Partially fixed** | `apps/api/app/brain/ml/classifier.py:230-251` | Verifies `model_sha256` against co-located `model_meta.json` and schema/feature count before `joblib.load`. However, `model_meta.json` is unsigned in the same directory and `joblib` still uses `pickle` deserialization. |
| H-005 | No request ID / tracing | **Partially fixed** | `apps/api/app/main.py:67-76,91-92`; `apps/api/app/core/logging.py:54-55` | Middleware generates/echoes `X-Request-ID` and `JSONFormatter` supports `request_id`, but `main.py:22` uses plain formatter (`json_format=False`), normal request logs do not inject `request_id`, and `BackgroundTasks` do not propagate it. |
| M-001 | Incomplete email parsing limits | **Partially fixed** | `apps/api/app/services/email_parser/parser.py:38-62,110`; `attachments.py:64-88`; `body.py:44-54` | Caps added for MIME depth (`10`), headers (`100`), body (`5 MB`), parts (`500`/`1000`), attachments (`50`), URLs (`200`), indicators (`500`). Gaps: `_validate_mime_depth` recurses entire tree after `message_from_bytes` parses into RAM (can hit `RecursionError` >1000 depth); `get_payload(decode=True)` decodes full attachment before truncation; no parse timeout; `cli.py:418` omits `settings.MAX_MIME_DEPTH`. |
| M-002 | Error messages may leak info | **Fixed** (routes checked) | `apps/api/app/main.py:88-100`; `investigations.py:97-115,227-231`; `brain.py:54,154` | Exception handlers log internally and return generic client messages + `X-Request-ID`. Note `AIAudit.error` / `AnalysisStage.error` can still store internal exception strings. |
| M-003 | DB connection pool unconfigured | **Fixed** | `apps/api/app/db/session.py:16-27` | Non-SQLite engines configure `pool_pre_ping=True`, `pool_size=10`, `max_overflow=20`, `pool_timeout=30`, `pool_recycle=1800`. |
| M-004 | Frontend API client inconsistency | **Still open** | `apps/web/src/lib/api.ts`; `apps/web/src/lib/api/client.ts`; `apps/web/src/lib/api/types.ts`; `apps/web/pages/investigations/index.tsx:4` | Both `api.ts` and `api/client.ts` remain in use (`investigations/index.tsx` imports `lib/api`), and `types.ts` mismatches backend (`Verdict` lacks `phishing`/`inconclusive`; `ReadyResponse` expects `{ready, checks}` vs `{status, db, redis}`). |
| M-005 | No pagination maximum limit | **Fixed** | `apps/api/app/api/routes/investigations.py:307-308` | Enforces `skip >= 0` and `1 <= limit <= 100`. Note `order_by(Investigation.created_at.desc())` lacks an `.id` tie-breaker for deterministic pagination. |
| L-001 | No LICENSE file | **Fixed** | `LICENSE:1-21` | MIT License present. |
| L-002 | No Security Policy | **Partially fixed** | `SECURITY.md:1-37` | `SECURITY.md` exists, but specifies no direct private disclosure email (falls back to opening a public GitHub issue to ask for a channel). |
| L-003 | CORS overly permissive | **Fixed** | `apps/api/app/main.py:49-63` | Strips `*`, sets `allow_credentials=False`, restricts methods (`GET, POST, OPTIONS`) and headers. |

### Newly Discovered Findings in Phase 0

- **N-001 (High) — Brain v2 silently overrides deterministic verdict/score:** `app/services/analysis/orchestrator.py:125-134` overwrites deterministic `verdict`/`risk_score` with `Brain.analyse()` (`W_ML=0.55`), while leaving `score_breakdown` deterministic. `malformed_edge.eml` produced `score_breakdown` summing to `20.0` (`BENIGN`), ML `BENIGN (99.9%)`, and final verdict `phishing` / score `46.0` with no persisted finding for the extra 26 points.
- **N-002 (High) — `GET /api/v1/brain/explain/{id}` always returns 404:** `app/api/routes/brain.py:102-115` references non-existent `inv.artifact_id` and `storage.get_path()`, and falls back to `artifacts/{inv.id}.eml` instead of `inv.artifacts[0].file_path`. Verified 404 on every API test upload.
- **N-003 (High) — Duplicate `.eml` upload causes unhandled HTTP 500 `IntegrityError`:** `app/api/routes/investigations.py:119` sets `external_id = f"INV-{sha256[:8].upper()}"` on a `unique=True` column. Re-uploading `benign.eml` raised `sqlite3.IntegrityError` and returned `500`.
- **N-004 (High) — Helm chart defaults are insecure:** `infrastructure/k8s/helm-chart/values.yaml` embeds `change_me_in_prod` Postgres credentials and unauthenticated Redis (`redis://sentinel-redis:6379/0`) in plain `Deployment`/`StatefulSet` env blocks instead of Secrets.
- **N-005 (High) — Poisoned tracked `threat_memory.json` & runtime writes into source tree:** `apps/api/app/brain/memory/threat_memory.json` is tracked in git and already marks `example.com` (`count: 22`) and `paypal.com` (`count: 58`) as `MALICIOUS`. `MemoryStore.save()` writes to this source-tree path at runtime, failing with `Errno 30` in read-only filesystems.
- **N-006 (Medium) — CLI / API drift:** `cli.py:414` writes uploaded artifacts to disk *before* calling `parse_email()` (leaving orphans when `deep_mime.eml` fails), ignores `settings.MAX_MIME_DEPTH`, uses `INV-{uuid[:8]}` while API uses `INV-{sha256[:8]}`, and omits `ai_audits` in `--json` output.
- **N-007 (Medium) — Broken `apps/desktop` and empty `packages/`:** `apps/desktop/{package.json,main.js,preload.js}` contain markdown text; `packages/shared-types` and `packages/ui` are empty.
- **N-008 (Medium) — Non-unified API error schema & unused settings:** `HTTPException` returns `{"detail": ...}`, 422 returns FastAPI validation lists, while unhandled 500s and 429s return `{"error", "code", "request_id"}`. `STORE_RAW_EMAIL` (`config.py:24`) is never enforced anywhere.
- **N-009 (Medium) — Web console relies on hardcoded/mock data & placeholder graph:** `apps/web/pages/{index,indicators/index,reports/index,brain/index,inbox/index,settings/index}.tsx` fall back to `DEMO_INBOX_EMAILS`, `defaultIndicators`, or hardcoded figures (`99.4%`, `1,350 test samples`, `42.8%`, `312ms`, `1.4s`, `DEMO / WORKBENCH`). `ThreatRelationshipGraph.tsx` is a static 4-column card UI despite `react-flow-renderer` being in `package.json`.
- **N-010 (Low) — `.gitignore` and tracked DB hygiene:** `.gitignore` ignores `venv/` but not `.venv/` (README instructs `.venv`). Unignored/stale `sentinel.db` files sit at root and `apps/api/`.

---

## 4. Verification of README Claims

| Claim (`README.md`) | Status | Evidence |
| --- | --- | --- |
| Deterministic-first: parsing and scoring are source of truth; ML/AI optional enrichment | **False** | `analysis/orchestrator.py:66-74,125-134` always invokes `Brain.analyse()` (`W_ML=0.55`) and overwrites deterministic verdict/score. |
| If no AI provider is configured, reports AI unavailable rather than inventing verdict | **Verified** | `llm_provider.py:72-87`, `ai_investigation.py:123-135`, `test_ai_investigation.py`. |
| Terminal command center (`status`, `analyze`, `view`, `interactive`, `serve`, `watch`, `inbox`) | **Partially true** | `status`, `analyze`, `view`, `list`, `inbox` implemented in `cli.py`, but `watch` crashes (`watchdog` missing from `requirements.txt`). |
| Clean install via `pip install -r apps/api/requirements.txt` & `pytest` works | **Partially true** | `pytest` passes (`117 passed`), but `watchdog` is missing, `pytest-cov` missing, `python3.11` hardcoded in Development section, and `scikit-learn 1.9.1` warns on `1.9.0` pickle. |
| Docker Compose quick start (`cp .env.example .env && docker compose up --build`) | **False** | `.env.example` leaves 5 required secrets empty; `docker compose config` immediately errors. |
| Uploads bounded by size, extension, and MIME validation | **Verified** (with caveats) | Size (`MAX_UPLOAD_SIZE`), `.eml` suffix, and `MAX_MIME_DEPTH` enforced (`investigations.py:74-101`), though MIME depth is checked post-`message_from_bytes` and `cli.py` stores before parse. |
| HTML email sanitized before rendering | **Verified** | `email_parser/body.py:89-145` (`_SafeHTMLParser`), `investigations.py:412-446` (`sandbox` CSP), and `apps/web/src/components/SafeEmailBody.tsx`. |
| Attachments analyzed as data and never executed | **Verified** | `email_parser/attachments.py:64-107` reads bytes only for SHA-256, size, extension, magic bytes. |
| Private/reserved IPs not sent to external intel providers | **Verified** | `threat_intel.py:54-164` (`is_safe_ip`, `is_safe_domain`, `is_safe_url`) tested in `test_security_hardening.py`. |
| Extracted URLs are not automatically fetched | **Verified** | No HTTP fetch calls in `email_parser/urls.py` or `analyzers/urls/analyzer.py`. |
| AI receives allowlisted evidence projection; schema-validated; no tools | **Verified** | `ai_investigation.py:27-103`, `llm_provider.py:58` (`"tools": []`), verified in `test_ai_investigation.py`. |
| Web package "not part of the released terminal workflow" | **Contradictory / Stale** | `apps/web` has 12 built pages, Jest tests, Dockerfile, Helm Deployment, and active uncommitted development. |
| Kubernetes Helm chart ready for deployment | **Partially true** | `helm lint` passes, but `values.yaml` has hardcoded `change_me_in_prod`, unauthenticated Redis, and empty API keys. |

---

## 5. Dependency, License & Vulnerability Inventory

### Backend (`apps/api/requirements.txt`)

- **Declared packages (17):** `fastapi==0.135.3`, `uvicorn==0.38.0`, `sqlalchemy==2.0.48`, `psycopg2-binary==2.9.11`, `redis==6.4.0`, `pydantic==2.13.4`, `pydantic-settings==2.14.2`, `python-multipart==0.0.26`, `alembic==1.18.4`, `httpx==0.28.1`, `pytest==8.3.5`, `pytest-asyncio==1.2.0`, `slowapi==0.1.10`, `scikit-learn>=1.4.0`, `joblib>=1.3.0`, `numpy>=1.24.0`, `rich>=13.0.0`.
- **Missing from `requirements.txt`:** `watchdog` (imported by `app/watch.py:80-81`).
- **License scan (`importlib.metadata` across 49 installed distributions):**
  - Weak copyleft / notice: `psycopg2-binary` (`LGPL with exceptions`), `certifi` (`MPL-2.0`). No GPL/AGPL packages observed.
  - Permissive: MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0, PSF-2.0 (`fastapi`, `pydantic`, `sqlalchemy`, `scikit-learn`, `numpy`, `scipy`, `rich`, `uvicorn`, `redis`, `alembic`, `httpx`, `slowapi`, `joblib`).
- **Vulnerability scan (`pip-audit -r apps/api/requirements.txt`):**
  - `python-multipart==0.0.26`: **4 advisories** (`PYSEC-2026-3036` / `CVE-2026-53539`, `PYSEC-2026-3037` / `CVE-2026-53538`, `PYSEC-2026-3039` / `CVE-2026-42561`, `PYSEC-2026-3040` / `CVE-2026-53540`; fixed in `0.0.27`–`0.0.31`).
  - `pytest==8.3.5`: **1 advisory** (`PYSEC-2026-1845` / `CVE-2025-71176`; fixed in `9.0.3`).
- **Outdated declared packages (`pip list --outdated`):** `alembic` (1.18.4 -> 1.20.1), `fastapi` (0.135.3 -> 0.165.0), `httpx` (0.28.1 -> 0.29.0), `psycopg2-binary` (2.9.11 -> 2.9.13), `pydantic` (2.13.4 -> 2.14.4), `pydantic-settings` (2.14.2 -> 2.16.3), `pytest` (8.3.5 -> 9.2.0), `pytest-asyncio` (1.2.0 -> 1.5.0), `python-multipart` (0.0.26 -> 0.0.34), `redis` (6.4.0 -> 8.2.0), `sqlalchemy` (2.0.48 -> 2.1.9), `uvicorn` (0.38.0 -> 0.55.0).

### Frontend (`apps/web/package.json`)

- **Vulnerability scan (`npm audit`):**
  - Total (including devDependencies): **43 vulnerabilities** (`1` low, `8` moderate, `11` high, `23` critical).
  - Production only (`npm audit --omit=dev --json`): **6 vulnerabilities** (`1` critical `next`, `4` high `follow-redirects`, `postcss`, `source-map-js`, `zod`, `1` low `dompurify`; text summary lists `7` counting nested `next/node_modules/postcss`). Fixes for `next` (`16.4.6`) and `zod` (`4.6.7`) are major-version upgrades.
- **Note:** `react-flow-renderer@10.3.17` is installed in `dependencies` but unused; no lockfile hash/SBOM/secret scanning exists in CI.

---

## 6. Live Product Runs (CLI & API)

Tested with clean isolated SQLite databases (`/tmp/sentinel-cli-test.db`, `/tmp/sentinel-api-test.db`) and isolated upload directories so repository DBs remained unmodified.

### Sample Set

1. **Benign:** `apps/api/app/tests/fixtures/benign.eml` (SPF/DKIM/DMARC pass, plain text meeting notice)
2. **Clear phish:** `apps/api/app/tests/fixtures/phishing-like.eml` (`paypa1-example.test`, SPF/DKIM/DMARC fail, urgency + credential lure)
3. **Edge case 1 (malformed MIME):** `/tmp/malformed_edge.eml` (invalid sender, unknown MIME charset `x-bad-charset`, unclosed multipart boundary, invalid base64 `.exe` payload, `<script>` HTML body, traversal filename `../../evil.exe`)
4. **Edge case 2 (MIME depth limit):** `/tmp/deep_mime.eml` (12 nested multipart layers > `MAX_MIME_DEPTH=10`)

### Observed Results & Timings

| Sample | CLI (`./sentinel analyze --json`) | API (`POST /api/v1/investigations`) | Observations & Confusing UX |
| --- | --- | --- | --- |
| `benign.eml` | `2.706s` (exit 0) — `verdict=benign`, `risk_score=10.0`, `score_breakdown` all `0` | `1.301s` (cold ML load, HTTP `200`) — `verdict=benign`, `risk_score=10.0`; `report=200`; `brain/explain=404` | Clean email still receives `risk_score=10.0` (`14.3%` fused prob) partly because `threat_memory.json` pre-labels `example.com` as `MALICIOUS`. Mock TI also flags `example.net` as `suspicious` (`0.48`). |
| `phishing-like.eml` | `2.630s` (exit 0) — `verdict=malicious`, `risk_score=70.0`, `score_breakdown` sum `55.0`; `--ai` output identical | `0.126s` (HTTP `200`) — `verdict=malicious`, `risk_score=70.0`; `report=200`; `brain/explain=404` | `risk_score` (`70.0`) != `sum(score_breakdown)` (`55.0`); `threat_memory.json` write logged `Errno 30` in read-only tree; CLI `--ai --json` omits `ai_audits`. |
| `malformed_edge.eml` | `2.649s` (exit 0) — `verdict=phishing`, `risk_score=46.0`, `score_breakdown` `ATTACHMENT: 20.0`, `1` finding | `0.114s` (HTTP `200`) — `verdict=phishing`, `risk_score=46.0`; `report=200`; `brain/explain=404` | Path traversal `../../evil.exe` sanitized to `evil.exe`, `<script>` stripped. However, summary contradicts itself (`"No significant threat signals detected. Advanced rule engine elevated verdict to PHISHING."`) and `score_breakdown` (`20`) contradicts `risk_score` (`46`) with no finding explaining the extra `26` points. |
| `deep_mime.eml` | `0.914s` (exit 1) — `Analysis failed: MIME nesting exceeds the configured limit of 10` | `0.012s` (HTTP `400`) — `{"detail": "Unable to parse the email artifact"}` | API cleanly rejects before storing; CLI stored the artifact *before* parsing, leaving an orphan file on disk. |
| Duplicate `benign.eml` | Not tested in CLI (uses `uuid[:8]`) | HTTP `500` — unhandled `IntegrityError` on `investigations.external_id` (`INV-6BEC2DCB`) | Re-uploading identical `.eml` bytes crashes `POST /api/v1/investigations`. |

---

## 7. Top 10 Ranked Problems

1. **Deterministic-first invariant is inverted at runtime (`N-001`):** `Brain.analyse()` overwrites deterministic verdicts/scores and creates unexplainable gaps between `risk_score`, `score_breakdown`, and `findings`.
2. **Broken Helm secrets & default auth posture (`C-001`, `H-001`, `H-002`, `N-004`):** `Settings()` defaults to `DEMO_MODE=True` / `AUTH_ENFORCE=False`, API keys are unhashed env strings, and Helm ships `change_me_in_prod` + unauthenticated Redis.
3. **CI / Quick Start broken out of the box (`infra-validation`, `C-002`):** `.env.example` breaks `docker compose up --build`, `ci.yml` `docker compose config` lacks required env vars, `watchdog` is missing from `requirements.txt` (`./sentinel watch` crashes), and `apps/desktop` + `packages/` are non-functional placeholders.
4. **Duplicate `.eml` upload crashes with HTTP 500 & `/api/v1/brain/explain/{id}` always 404s (`N-002`, `N-003`):** Two core API endpoints fail on normal usage.
5. **Untrusted/mutable Brain runtime state in source tree (`H-004`, `N-005`):** `model.joblib` integrity relies on an unsigned co-located `model_meta.json` (`pickle` via `joblib` + `scikit-learn` version skew), and `threat_memory.json` ships poisoned test domains and writes into source code at runtime.
6. **Single-tenant architecture & absent mail/outbound pipelines (Phase 3/4/5/6):** No `organizations`/`users`/`memberships`/`audit_logs`, synchronous request-path analysis, no durable queue, and no real inbound/outbound enterprise integrations.
7. **Known vulnerable dependencies & missing CI security gates:** `python-multipart==0.0.26` (4 CVEs), `next` (critical CVE), `zod`/`postcss`/`follow-redirects` (high CVEs), no `ruff`/`mypy`/`pip-audit`/secret-scan/container-build in CI.
8. **Parser DoS gaps & inconsistent limits (`M-001`, `N-006`):** Recursive `_validate_mime_depth` runs post-parse, `get_payload(decode=True)` buffers full attachments before size truncation, no parse timeout, and CLI bypasses `MAX_MIME_DEPTH`.
9. **Frontend-backend drift & hardcoded demo data (`M-004`, `N-009`):** Two API clients, stale types, hardcoded dashboard/brain/report numbers, and static placeholder graph.
10. **No real-world detection benchmark & overstated docs (`README.md`, `implementation-progress.md`):** Measured backend production coverage is `74%` (`cli.py` `0%`), ML accuracy claims (`99.6%`) are synthetic-only, and docs conflict on CLI-first vs web console.
