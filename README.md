<div align="center">

# SENTINEL

**Evidence-first email threat detection across CLI, FastAPI, and Web Console.**

[![CI](https://github.com/shaaannn7/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/shaaannn7/sentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.135-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-16.5-000000?logo=next.js&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-0F6CBD)

[Why SENTINEL](#why-sentinel) · [Web Console](#web-console) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Security](#configuration-and-security) · [Docs](#documentation)

</div>

---

SENTINEL inspects raw RFC 822 / `.eml` messages and produces explainable, reproducible investigations backed by deterministic analyzer evidence, SPF/DKIM/DMARC authentication checks, delivery hop timelines, sanitized HTML previews, and an optional advisory ML layer.

> [!IMPORTANT]
> Analyze only email artifacts you are authorized to investigate. SENTINEL is an analyst triage aid, not an autonomous containment or response appliance.

---

## Why SENTINEL

Security teams often inherit black-box risk scores from mail gateways without knowing which header failed, which URL triggered suspicion, or whether an alert came from a real indicator versus opaque model drift.

SENTINEL keeps **deterministic evidence and rule scoring as the authoritative verdict**:

- Every persisted finding cites a concrete extracted evidence record (`evidence_refs`) and registered `rule_id`.
- Persisted `verdict` (`benign`, `suspicious`, `phishing`, `malicious`) and `risk_score` (`0–100`) come strictly from bounded deterministic analyzers and category caps (`score_breakdown`).
- Optional ML (integrity-verified `.skops` ensemble) and schema-validated LLM analysis operate strictly as **advisory enrichment** and never override or conceal deterministic evidence.

---

## Web Console

The Next.js 16 console (`apps/web`) uses a dark-default **Microsoft Fluent 2** design system with full light/system themes, keyboard-first navigation, URL-synced filtering, RBAC-gated governance, and WCAG 2.1 AA automated verification (`axe-core` + Playwright).

| Triage Overview (Dark) | Triage Overview (Light) |
| --- | --- |
| ![SENTINEL Overview Dark](docs/images/web/overview-dark.png) | ![SENTINEL Overview Light](docs/images/web/overview-light.png) |

| Investigations Queue | Investigation Detail |
| --- | --- |
| ![SENTINEL Investigations Queue](docs/images/web/investigations-dark.png) | ![SENTINEL Investigation Detail](docs/images/web/detail-overview-dark.png) |

| Tenant Admin & Governance | Brain & Drift Monitoring* |
| --- | --- |
| ![SENTINEL Admin Console](docs/images/web/admin-dark.png) | ![SENTINEL Brain and Drift Charts](docs/images/web/brain-charts-dark.png) |

<sub>*`brain-charts-dark.png` is rendered with the sample fixture payload from `BrainPage.test.tsx`; all other captures (`1440×900`) come from a live isolated FastAPI + Next.js stack seeded with repository `.eml` fixtures. See [Web Console Architecture](docs/architecture/web-console.md), [Design System](docs/ui/web/DESIGN.md), and [Frontend Security Review](docs/ui/web/SECURITY_REVIEW.md).</sub>

**Keyboard shortcuts:** `/` or `Ctrl+K` (Command Palette) · `g o` (Overview) · `g i` (Investigations) · `u` (Upload email) · `f` (Focus queue search) · `j`/`k` + `Enter` (Navigate & open rows) · `?` (Shortcuts dialog).

---

## 60-Second CLI Demo

Observed output against the bundled phishing fixture using local SQLite storage with `TRUSTED_AUTHSERV_IDS=mx.example` (without trusted `authserv-id` entries, authentication headers are marked `unverified` and the fixture scores `31/100` `SUSPICIOUS`):

```bash
TRUSTED_AUTHSERV_IDS=mx.example ./sentinel analyze apps/api/app/tests/fixtures/phishing-like.eml
```

```text
 INV-9350A06B ● phishing-like.eml ● 361 B   analyzed in 5.27 s
 notice@paypa1-example.test › Urgent verification

 ▲ PHISHING    56/100  ███████▉░░░░░░   confidence: medium (67%)

 Why
   ! Potential lookalike domain                             +16
   ✗ DMARC authentication failed                            +15
   ! SPF authentication failed                              +10
   +3 more, see --full
────────────────────────────────────────────────────────────────────────────────
 Authentication   SPF ✗ fail   DKIM ✗ fail   DMARC ✗ fail
 Delivery         none
 Indicators (4)   hxxps://paypa1-example[.]test/login  ●  +3 more

 ▸ sentinel view INV-9350A06B --full    ▸ sentinel explain --inv INV-9350A06B
```

Check real database posture, provider state, and system diagnostics (`status` / `doctor`):

```bash
./sentinel status
./sentinel doctor
```

SVG captures and design system specs live in [docs/ui/after/](docs/ui/after) ([status.svg](docs/ui/after/status.svg), [analyze_phishing-like.svg](docs/ui/after/analyze_phishing-like.svg)) and [docs/ui/DESIGN.md](docs/ui/DESIGN.md). Demo recording commands: [docs/ui/demo.sh](docs/ui/demo.sh).

CLI environment & display flags: `NO_COLOR`, `FORCE_COLOR`, `--color auto|always|never`, `--no-banner`, `--no-animation` / `--reduced-motion`, `--no-pager`, `--raw` / `--no-defang`, `--full`, `--output table|json|plain`, `--exit-code`.

Drill into the advisory Brain ML features and rule signals (requires optional ML packages from `apps/api/requirements.lock`):

```bash
./sentinel explain --inv INV-9350A06B --top 5
```

---

## Surfaces & Capabilities

| Surface | Location | Status | Highlights |
| --- | --- | --- | --- |
| **Terminal CLI** | [`sentinel`](sentinel), [`apps/api/cli.py`](apps/api/cli.py) | Shipped | Rich dashboard, local SQLite analysis, folder watcher (`watch`), `explain`, `purge-expired`, JSON/HTML export |
| **FastAPI & RQ Worker** | [`apps/api`](apps/api) | Shipped | Role-authenticated REST API, bounded MIME parser, PostgreSQL (RLS) / SQLite store, Redis + RQ queue, SSE progress streams, `.skops` ML & opt-in AI |
| **Web Console** | [`apps/web`](apps/web) | Shipped | Next.js 16 console (`Triage`, `Investigate`, `Govern`), cookie/OIDC/TOTP auth, 9-tab case detail, attack graph, sandboxed HTML iframe, Brain drift charts, Admin Console |

### Platform Highlights

- **Multi-tenancy & Identity:** `TenantRepository` with PostgreSQL Row-Level Security, 4-tier RBAC (`viewer`, `analyst`, `admin`, `owner`), local scrypt/TOTP auth, OIDC SSO, HttpOnly/CSRF cookies, rotatable SHA-256 API keys, and append-only audit log exports.
- **Async Pipeline & Resilience:** Durable Redis + RQ worker pool with per-tenant backpressure, DLQ/requeue, SSE progress streams, conditional ETag polling, and provider circuit breakers.
- **Ingestion & Outbound Integrations:** Read-only Microsoft 365 Graph, Google Workspace Gmail, TLS IMAP, and phishing intake connectors using AES-256-GCM envelope encryption, plus Slack, Teams, HMAC webhooks, Jira, ServiceNow, STIX, CEF, and JSONL exports.
- **Observability:** Prometheus `/metrics`, OpenTelemetry tracing, structured redaction logging, and Kubernetes readiness probes.
- **Honest Detection Benchmarks:** In the leakage-free held-out synthetic benchmark (`n = 26` test split, `score_version: 2026.10`; see [`docs/evaluation/README.md`](docs/evaluation/README.md)), the authoritative **deterministic engine** achieves Precision `1.0000`, Recall `0.9412`, F1 `0.9697`, and FPR `0.0000`. The standalone synthetic-trained `.skops` classifier exhibits elevated FPR (`0.6667`) and is intentionally kept subordinate to deterministic rules.

---

## Architecture

```mermaid
flowchart LR
  subgraph Surfaces["Analyst & Ingestion Surfaces"]
    CLI["CLI (./sentinel)"]
    Web["Web Console (Next.js 16)"]
    Conn["Mail Connectors (M365 / Gmail / IMAP / Intake)"]
  end

  subgraph Backend["FastAPI Backend & RQ Worker"]
    API["REST API + RBAC / OIDC / RLS"]
    Queue["Redis + RQ Queue"]
    Parser["Bounded MIME Parser & SSRF Guards"]
    Det["Deterministic Analyzers & Rule Catalog"]
    ML["Advisory Brain ML (.skops, pinned SHA-256)"]
    LLM["Opt-in LLM Enrichment (default off)"]
  end

  subgraph Data["Storage & Integrations"]
    DB[("PostgreSQL (RLS) / SQLite")]
    Out["Webhooks / Jira / ServiceNow / SIEM"]
    Obs["Prometheus + OpenTelemetry"]
  end

  CLI --> Parser
  Web --> API
  Conn --> API
  API --> Queue --> Parser
  Parser --> Det
  Parser -. advisory .-> ML
  Det -. opt-in policy .-> LLM
  Det --> DB
  API --> DB
  DB --> Out
  API --> Obs
```

### Repository Layout

```text
sentinel/
├── apps/
│   ├── api/                      # FastAPI service, CLI engine, analyzers, Brain ML
│   │   ├── app/api/routes/       # investigations, brain, auth, connectors, outbound, audit, jobs, health
│   │   ├── app/core/             # fail-closed config, auth/RBAC, rate limits, logging
│   │   ├── app/services/         # bounded email_parser, analyzers, scoring, connectors, outbound, LLM
│   │   ├── app/brain/            # skops ML ensemble, explainer, manifest pin, isolated threat memory
│   │   └── app/tests/            # unit, security, ML integrity, hostile-input, and evaluation tests
│   └── web/                      # Next.js 16 analyst & admin console + Playwright E2E suite
├── infrastructure/
│   ├── k8s/helm-chart/           # Hardened Kubernetes Helm chart
│   └── monitoring/               # Grafana dashboard & Prometheus alert rules
├── docs/                         # MkDocs Material documentation, ADRs, API contract, runbooks, eval
├── docker-compose.yml            # Local stack (+ monitoring profile & migrate hook)
├── docker-compose.prod.yml       # Hardened production Compose overlay
├── mkdocs.yml                    # Documentation site config (mkdocs build --strict)
└── sentinel                      # CLI launcher
```

---

## Quick Start

### Local CLI (3 Commands)

**Prerequisites:** Python `3.12+` (`numpy==2.5.5` and `scipy==1.18.1` require Python `>=3.12`).

```bash
python3 -m venv .venv && source .venv/bin/activate && pip install --no-deps --require-hashes -r apps/api/requirements.lock
./sentinel analyze apps/api/app/tests/fixtures/phishing-like.eml --full
./sentinel list -n 10
```

Launch the interactive command center, scan a connected Gmail inbox read-only, or monitor an `.eml` drop folder:

```bash
./sentinel
./sentinel gmail connect && ./sentinel gmail scan --only-threats
./sentinel watch ./inbox-drop
```

> See [docs/integrations/gmail.md](docs/integrations/gmail.md) for Google Cloud Desktop OAuth setup, query recipes, and read-only guarantees.

### Docker Compose

Both Compose and Helm **fail closed** if database, Redis, or role API credentials are missing or use weak placeholders.

```bash
cp .env.example .env
# Populate POSTGRES_PASSWORD, REDIS_PASSWORD, ADMIN_API_KEY, ANALYST_API_KEY,
# and VIEWER_API_KEY in .env (e.g., openssl rand -hex 24)
docker compose up --build
```

- FastAPI & OpenAPI docs: `http://127.0.0.1:8000/docs`
- Web Console: `http://127.0.0.1:3000`

### Local API Demo Mode & Upload

For local loopback testing against SQLite without configuring API keys:

```bash
PYTHONPATH=apps/api APP_HOST=127.0.0.1 DEMO_MODE=true AUTH_ENFORCE=false \
  python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Upload an `.eml` artifact with a role API key (production mode):

```bash
curl -X POST http://127.0.0.1:8000/api/v1/investigations \
  -H "X-API-Key: $ANALYST_API_KEY" \
  -F "file=@apps/api/app/tests/fixtures/phishing-like.eml;type=message/rfc822"
```

### Kubernetes (Helm)

Deploy [`infrastructure/k8s/helm-chart`](infrastructure/k8s/helm-chart) with an external `Secret` via `--set secrets.existingSecret=...`. Both API and web containers run as non-root users with `readOnlyRootFilesystem: true` and bounded `/tmp` mounts.

---

## Configuration and Security

Defaults enforce a **fail-closed production posture** ([`apps/api/app/core/config.py`](apps/api/app/core/config.py)):

| Variable | Purpose | Default |
| --- | --- | --- |
| `AUTH_ENFORCE` | Require role credentials (`viewer`, `analyst`, `admin`) | `true` |
| `DEMO_MODE` | Local dev bypass (strictly restricted to loopback hosts) | `false` |
| `APP_HOST` | API bind address | `127.0.0.1` |
| `ADMIN_API_KEY` / `ANALYST_API_KEY` / `VIEWER_API_KEY` | Role keys (or pre-hashed `*_API_KEY_HASH`) | empty (required unless `DEMO_MODE=true`) |
| `DATABASE_URL` | PostgreSQL URL in production; SQLite for local dev | `sqlite:///./sentinel.db` |
| `REDIS_URL` | Optional authenticated Redis URL for queues, shared rate limits, and `/ready` | empty |
| `STORE_RAW_EMAIL` | Persist raw `.eml` bytes to `UPLOAD_DIR` (`false` retains SHA-256 only) | `true` |
| `MAX_UPLOAD_SIZE` | Pre-parse byte cap | `10485760` (10 MiB) |
| `MAX_MIME_DEPTH` / `MAX_EMAIL_PARTS` | Iterative MIME nesting & total part limits | `10` / `500` |
| `MAX_DECOMPRESSION_BYTES` / `MAX_DECOMPRESSION_RATIO` | In-memory ZIP/GZIP bomb inspection caps | `26214400` / `100.0` |
| `MAX_PARSE_SECONDS` | Per-message parsing budget | `5.0` |
| `ML_MODEL_SHA256` / `ML_MODEL_SIGNING_KEY` | Optional hash override & HMAC metadata signature verification | uses `manifest.py` pin |
| `THREAT_MEMORY_PATH` | Isolated runtime path for `MemoryStore` JSON | `${UPLOAD_DIR}/threat_memory.json` |
| `GMAIL_CLIENT_ID` / `GMAIL_CLIENT_SECRET` | Optional Google Desktop OAuth 2.0 credentials for `sentinel gmail` CLI (PKCE) | unset (or `~/.config/sentinel/gmail_client.json`) |

### Core Security Controls

- **API Key & Session Security:** Keys supplied via `X-API-Key` or `Authorization: Bearer` are validated against salted SHA-256 records (`/api/v1/auth/keys`) or `*_API_KEY_HASH` env vars.
- **Hostile-Input & SSRF Hardening:** Iterative MIME guards, CR/LF/NUL neutralization, safe ZIP/GZIP ratio inspection without extraction or execution, DOMPurify/allowlist HTML sanitization inside a sandboxed iframe, and strict IP/URL validation (`is_safe_ip`, `is_safe_url`) blocking loopback, link-local metadata (`169.254.169.254`), embedded credentials, and POSIX `inet_aton` variants.
- **ML Artifact Integrity:** `BrainClassifier` rejects `pickle`/`joblib` artifacts, verifies `model.skops` against `BUNDLED_MODEL_SHA256` (and optional HMAC-SHA256 signature), enforces an explicit `_ALLOWED_SKOPS_TYPES` allowlist, and logs `model_version` and `model_sha256`.
- **Per-Tenant AI Egress Gate:** External LLM narration defaults to disabled (`allow_third_party_ai=false`) and requires explicit tenant admin opt-in.

> [!WARNING]
> Review [`docs/security/threat-model.md`](docs/security/threat-model.md) and [`SECURITY.md`](SECURITY.md) before deploying outside a trusted loopback environment.

---

## Development & Verification

### Backend (`apps/api`)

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

### Frontend (`apps/web`, Node 22 recommended / Node 20+)

```bash
cd apps/web
npm ci
npm run lint && npm run type-check && npm test && npm run build
```

Full-stack browser E2E, inline `axe-core` WCAG 2.1 AA audits, and visual snapshot regression (isolated local FastAPI + Next.js loopback server; requires Playwright Chromium and `apps/api` Python dependencies):

```bash
python3 apps/web/e2e/run_e2e.py
```

---

## Documentation

| Area | Links |
| --- | --- |
| **Overview & Status** | [Docs Home](docs/index.md) · [Capability Status](docs/implementation-progress.md) · [FAQ](docs/faq.md) |
| **Architecture** | [System Overview](docs/architecture/overview.md) · [Analysis Pipeline](docs/architecture/system.md) · [Data Flow](docs/architecture/data-flow.md) · [Async Queue](docs/architecture/async-pipeline.md) · [Web Console](docs/architecture/web-console.md) |
| **API & Integrations** | [API Contract](docs/api/api.md) · [Microsoft 365](docs/connectors/microsoft-365.md) · [Gmail](docs/connectors/google-workspace.md) · [IMAP](docs/connectors/imap.md) · [Webhooks](docs/integrations/webhooks.md) · [Ticketing](docs/integrations/ticketing.md) |
| **Deployment & Ops** | [Docker Compose](docs/deployment/docker-compose.md) · [Kubernetes (Helm)](docs/deployment/kubernetes-production.md) · [Metrics & Tracing](docs/operations/metrics-and-tracing.md) · [Queue Backlog Runbook](docs/operations/runbooks/queue-backlog.md) |
| **Security & Evaluation** | [Threat Model](docs/security/threat-model.md) · [Security Overview](docs/compliance/security-overview.md) · [Held-Out Benchmark](docs/evaluation/README.md) · [Uplift Ledger](docs/uplift/LEDGER.md) |
| **Decisions & Governance** | [Naming & Trademark Memo](docs/decisions/naming-trademark-memo.md) · [Licensing Memo](docs/decisions/license-memo.md) · [Vulnerability Disclosure](SECURITY.md) |
