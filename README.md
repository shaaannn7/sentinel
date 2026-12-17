# SENTINEL

**Evidence-first email threat detection across CLI, FastAPI, and Web Console.**

SENTINEL inspects raw RFC 822 / `.eml` messages and produces an explainable investigation backed by deterministic analyzer evidence, SPF/DKIM/DMARC authentication checks, delivery hop timelines, sanitized HTML previews, and an optional advisory ML layer.

> **Defensive-use notice:** Analyze only email artifacts you are authorized to investigate. SENTINEL is an analyst triage aid, not an autonomous containment or response appliance.

---

## The Problem SENTINEL Solves

Security analysts routinely inherit black-box "risk scores" from mail gateways without knowing which header failed, which URL triggered suspicion, or whether a score came from a real indicator versus opaque model drift.

SENTINEL keeps **deterministic evidence and rule scoring as the authoritative verdict**:
- Every persisted finding cites a concrete extracted evidence record (`evidence_refs`).
- Persisted `verdict` (`benign`, `suspicious`, `phishing`, `malicious`) and `risk_score` (`0–100`) come strictly from bounded deterministic analyzers and category caps (`score_breakdown`).
- Optional ML (`skops` ensemble) and schema-validated LLM analysis act as **advisory enrichment**, never silently overriding or hiding deterministic evidence.

---

## 60-Second Terminal Demo (Observed Output)

Run directly against the included phishing fixture using local SQLite storage:

```bash
./sentinel --no-banner analyze apps/api/app/tests/fixtures/phishing-like.eml
```

```text
+----------------------- 🛡️  INVESTIGATION INV-6948788E -----------------------+
|                                                                              |
|        Subject:  Urgent verification                                         |
|         Sender:  notice@paypa1-example.test                                  |
|        Verdict:   🚨 MALICIOUS                                               |
|     Risk Score:  [HIGH RISK] █████████████░░░░░░░░░░░ 56/100                 |
|     Confidence:  66.7% (MEDIUM)                                              |
|         Status:  COMPLETED                                                   |
|        Summary:  Malicious assessment (56/100, medium confidence). 6         |
|                  evidence-backed finding(s); evidence completeness 67%.      |
|                  Advisory Brain v2: malicious (70/100, high confidence).     |
+------------------------------------------------------------------------------+
+------------------- 📊 Score Breakdown --------------------+
| Category       |   Points | Weight                    |
| AUTHENTICATION |   25 pts | ■■■■■■■■■■■■■■■■■■■■■■■■■ |
| DOMAIN         | 16.0 pts | ■■■■■■■■■■■■■■■■           |
| CONTENT        | 15.0 pts | ■■■■■■■■■■■■■■■           |
+-----------------------------------------------------------+
```

Drill into the advisory Brain ML features and rule signals on the persisted investigation:

```bash
./sentinel --no-banner explain --inv INV-6948788E --top 5
```

---

## Quick Start (3 Commands)

**Prerequisites:** Python `3.12+` (`numpy==2.5.5` and `scipy==1.18.1` require Python `>=3.12`).

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install --no-deps --require-hashes -r apps/api/requirements.lock
./sentinel --no-banner analyze apps/api/app/tests/fixtures/phishing-like.eml
./sentinel list -n 10
```

Launch the interactive TUI or watch a dropbox directory for `.eml` files:

```bash
./sentinel interactive
./sentinel watch ./inbox-drop
```

---

## Who This Is For

**Good fit today:**
- **SOC analysts & incident responders** triaging user-reported `.eml` artifacts locally or behind a single-organization API gateway.
- **Security engineers** needing reproducible, evidence-backed phishing forensics via CLI (`./sentinel`) or REST API (`/api/v1/investigations`).
- **Detection engineers** benchmarking deterministic header/URL/attachment rules alongside integrity-verified `.skops` ML models.

**Shipped today (see [docs/implementation-progress.md](docs/implementation-progress.md) and [docs/index.md](docs/index.md)):**
- Multi-tenant organization isolation (`TenantRepository` + PostgreSQL RLS), 4-tier RBAC, OIDC SSO, TOTP MFA, HttpOnly/CSRF cookies, and immutable audit log exports.
- Durable Redis + RQ asynchronous worker pool with per-tenant backpressure, DLQ/requeue, SSE progress streams, and external provider circuit breakers.
- Read-only Microsoft 365 Graph, Google Workspace Gmail, TLS IMAP, and phishing intake connectors backed by AES-256-GCM envelope encryption, plus Slack/Teams/Webhook/Jira/ServiceNow/STIX/CEF/JSONL integrations.
- Transparent deterministic rule catalog (`rule_id` + rationale), per-tenant opt-in third-party AI toggle (`allow_third_party_ai=false` default), Prometheus `/metrics`, OpenTelemetry tracing, and Next.js 16 Analyst & Admin Console.

---

## Surfaces at a Glance

SENTINEL is built around **three surfaces** over one deterministic engine:

| Surface | Path | Current Status | Purpose |
| --- | --- | --- | --- |
| **Terminal CLI** | [sentinel](sentinel), [cli.py](apps/api/cli.py), [app/cli.py](apps/api/app/cli.py) | **Shipped** | Rich investigations dashboard, local SQLite analysis, folder watcher, `explain`, operational `purge-expired`, JSON/HTML export |
| **FastAPI Backend & RQ Worker** | [apps/api](apps/api) | **Shipped (Hardened)** | Role-authenticated REST API, bounded MIME parser, Postgres/SQLite store, RQ async worker, advisory `.skops` ML & opt-in AI |
| **Web Console** | [apps/web](apps/web) | **Shipped (Next.js 16)** | Tokenized dark/light console (`Triage`, `Investigate`, `Govern`) with cookie/OIDC/TOTP sessions, command palette, URL-filtered queue, 9-tab investigation detail, interactive graph, sandboxed HTML iframe, Brain drift charts, and Admin Console |

### Web Console Showcase

Real Playwright captures (`1440×900`) — see [Web Console Architecture & Benchmarks](docs/architecture/web-console.md), [Design System & Shortcuts](docs/ui/web/DESIGN.md), and [Frontend Security Review](docs/ui/web/SECURITY_REVIEW.md):

| Triage Overview (Dark) | Triage Overview (Light) |
| --- | --- |
| ![SENTINEL Overview Dark](docs/images/web/overview-dark.png) | ![SENTINEL Overview Light](docs/images/web/overview-light.png) |

| Investigations Queue | Investigation Detail (Overview & Findings) | Brain & Drift Charts |
| --- | --- | --- |
| ![SENTINEL Investigations Queue](docs/images/web/investigations-dark.png) | ![SENTINEL Investigation Detail](docs/images/web/detail-overview-dark.png) | ![SENTINEL Brain & Drift Charts](docs/images/web/brain-charts-dark.png) |

Key shortcuts: `/` or `Ctrl+K` (Command Palette search), `g o` (Overview), `g i` (Investigations), `u` (Upload email), `f` (Queue search), `j`/`k` + `Enter` (Queue navigation), `?` (Shortcuts dialog).

---

## Docker Compose & Kubernetes

Both Docker Compose and the Helm chart **fail closed** when database, Redis, or role API credentials are missing or use weak placeholders.

```bash
cp .env.example .env
# Populate POSTGRES_PASSWORD, REDIS_PASSWORD, ADMIN_API_KEY, ANALYST_API_KEY,
# and VIEWER_API_KEY in .env (for example: openssl rand -hex 24)
docker compose up --build
```

- FastAPI & OpenAPI docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- Web UI (when running `apps/web` or Compose): [http://127.0.0.1:3000](http://127.0.0.1:3000)

For Kubernetes deployments, supply an external `Secret` via `--set secrets.existingSecret=...` or explicit values to [infrastructure/k8s/helm-chart](infrastructure/k8s/helm-chart). Both API and web containers run as non-root users with `readOnlyRootFilesystem: true` and bounded `/tmp` mounts.

---

## Architecture & Repository Layout

```text
sentinel/
├── apps/
│   ├── api/                      # FastAPI service, CLI engine, analyzers, Brain ML
│   │   ├── app/api/routes/       # investigations, brain, auth keys, health/ready
│   │   ├── app/core/             # config validation, SHA-256 RBAC auth, limiter, logging
│   │   ├── app/services/         # bounded email_parser, deterministic analyzers, scoring, AI
│   │   ├── app/brain/            # skops ML ensemble, manifest pin, isolated threat memory
│   │   └── app/tests/            # unit, security, ML integrity, hostile-input & fuzz tests
│   └── web/                      # Next.js 16 analyst & admin console
├── infrastructure/
│   ├── k8s/helm-chart/           # Hardened Kubernetes Helm chart
│   └── monitoring/               # Grafana dashboard & Prometheus alerts
├── docs/                         # MkDocs documentation, ADRs, API contract, runbooks, eval
├── docker-compose.yml            # Local stack (+ monitoring profile & migrate hook)
├── docker-compose.prod.yml       # Hardened production Docker Compose overlay
├── mkdocs.yml                    # Documentation site configuration (`mkdocs build --strict`)
└── sentinel                      # CLI launcher
```

See [System Architecture](docs/architecture/overview.md), [Analysis Pipeline](docs/architecture/system.md), [Data Flow](docs/architecture/data-flow.md), and [API Contract](docs/api/api.md).

---

## Configuration & Security Model

Key defaults follow **fail-closed production posture** ([config.py](apps/api/app/core/config.py)):

| Variable | Purpose | Default |
| --- | --- | --- |
| `AUTH_ENFORCE` | Require role API keys (`viewer`, `analyst`, `admin`) | `true` |
| `DEMO_MODE` | Opt-in local dev bypass (restricted strictly to `127.0.0.1`/`localhost`/`::1`) | `false` |
| `APP_HOST` | API bind address | `127.0.0.1` |
| `ADMIN_API_KEY` / `ANALYST_API_KEY` / `VIEWER_API_KEY` | Role credentials (or pre-hashed `*_API_KEY_HASH`) | empty (required when `DEMO_MODE=false`) |
| `DATABASE_URL` | PostgreSQL URL in production; SQLite for local dev | `sqlite:///./sentinel.db` |
| `REDIS_URL` | Optional authenticated Redis URL (`redis://:pass@host:6379/0`) for shared rate limits & `/ready` | empty |
| `STORE_RAW_EMAIL` | Persist raw `.eml` bytes to `UPLOAD_DIR` (`false` keeps SHA-256 only) | `true` |
| `MAX_UPLOAD_SIZE` | Pre-parse byte cap | `10485760` (10 MiB) |
| `MAX_MIME_DEPTH` / `MAX_EMAIL_PARTS` | Iterative MIME depth & total part bounds | `10` / `500` |
| `MAX_DECOMPRESSION_BYTES` / `MAX_DECOMPRESSION_RATIO` | In-memory ZIP/GZIP archive bomb inspection caps | `26214400` / `100.0` |
| `MAX_PARSE_SECONDS` | Per-message parse budget | `5.0` |
| `ML_MODEL_SHA256` / `ML_MODEL_SIGNING_KEY` | Optional runtime SHA-256 override & HMAC metadata signature verification | uses `manifest.py` pin |
| `THREAT_MEMORY_PATH` | Isolated runtime path for `MemoryStore` JSON | `${UPLOAD_DIR}/threat_memory.json` |

### Core Security Controls

- **API Key Lifecycle:** Keys passed via `X-API-Key` or `Authorization: Bearer` are validated against salted SHA-256 records (`api_keys` table via `/api/v1/auth/keys`) or `*_API_KEY_HASH` env variables.
- **Hostile-Input & SSRF Hardening:** Iterative MIME depth/part guards + `RecursionError` protection, header bounds & CR/LF/NUL neutralization, safe ZIP/GZIP decompression ratio inspection without extraction or execution, allowlist HTML sanitization, and strict IP/domain/URL filtering (`is_safe_ip`, `is_safe_url`) blocking loopback, metadata (`169.254.169.254`), credentials (`user:pass@`), and POSIX `inet_aton` variants (`127.1`, `0177.0.0.1`, `0x7f.0.0.1`).
- **ML Artifact Integrity:** `BrainClassifier` rejects `pickle`/`joblib` files, verifies `model.skops` against `BUNDLED_MODEL_SHA256` (and optional HMAC-SHA256 signature), enforces an explicit `_ALLOWED_SKOPS_TYPES` load allowlist, and logs `model_version` and `model_sha256`.

Review [docs/security/threat-model.md](docs/security/threat-model.md) and [SECURITY.md](SECURITY.md) before production deployment.

---

## Development & Verification

```bash
cd apps/api
python3 -m venv .venv && source .venv/bin/activate
pip install --no-deps --require-hashes -r requirements.lock
pip install -r requirements-dev.txt

pytest -v --cov=app --cov-report=term-missing
ruff check app/core app/brain/ml app/services/email_parser app/services/threat_intel.py app/services/analysis app/api/routes/auth.py app/models/api_key.py app/schemas/auth.py
mypy app/core app/brain/ml app/services/email_parser app/services/threat_intel.py app/services/analysis app/api/routes/auth.py app/models/api_key.py app/schemas/auth.py
pip-audit -r requirements.txt --strict
```

Web frontend checks (Node 20+):

```bash
cd apps/web
npm ci --legacy-peer-deps
npm run lint && npm run type-check && npm test && npm run build
```

Full-stack browser E2E, inline `axe-core` WCAG checks, and visual snapshot regression (isolated local FastAPI + Next.js loopback server; requires Playwright Chromium + Python `apps/api` deps):

```bash
python3 apps/web/e2e/run_e2e.py
```

Running local API against SQLite in explicit opt-in demo mode (localhost only):

```bash
PYTHONPATH=apps/api APP_HOST=127.0.0.1 DEMO_MODE=true AUTH_ENFORCE=false \
  python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Uploading an `.eml` via API (with role key):

```bash
curl -X POST http://127.0.0.1:8000/api/v1/investigations \
  -H "X-API-Key: $ANALYST_API_KEY" \
  -F "file=@apps/api/app/tests/fixtures/phishing-like.eml;type=message/rfc822"
```

---

## Governance, Naming & License

- **Roadmap & Status:** [docs/implementation-progress.md](docs/implementation-progress.md) and [docs/uplift/LEDGER.md](docs/uplift/LEDGER.md)
- **Pending Owner Decisions:** [Naming & Trademark Memo](docs/decisions/naming-trademark-memo.md) and [Licensing Decision Memo](docs/decisions/license-memo.md)
- **License:** [MIT License](LICENSE) · **Vulnerability Disclosure:** [SECURITY.md](SECURITY.md)
