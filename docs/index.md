# SENTINEL Documentation

**Evidence-first, open-source email threat detection and forensic investigation platform.**

SENTINEL inspects RFC 5322 / `.eml` (and `.msg` container) artifacts across a **Terminal CLI**, **FastAPI Backend**, **RQ Worker Pipeline**, and **Next.js 16 Analyst Console**, while keeping deterministic analyzers and bounded scoring as the authoritative verdict.

> **Defensive & Read-Only Posture:** SENTINEL never modifies, deletes, or auto-quarantines mailbox mail, never executes attachments, and never fetches extracted email URLs.

---

## Core Design Principles

1. **Deterministic Evidence Authoritative:** Every persisted finding references extracted evidence records (`evidence_refs`), a transparent `rule_id`, severity, points, and rationale (`apps/api/app/services/scoring/rules.py`).
2. **Advisory ML & Opt-In AI:** The integrity-verified `.skops` ML model (`model.skops`, SHA-256 pinned + optional HMAC) and evidence-only LLM enrichment cannot silently alter the persisted deterministic verdict. Per-tenant third-party AI egress (`Organization.allow_third_party_ai`) defaults to `false`.
3. **Fail-Closed Operations:** Authentication defaults to `AUTH_ENFORCE=true` and `DEMO_MODE=false`. Secrets are never logged (`app/core/logging.py`), mail connectors enforce `read_only=true` with AES-256-GCM envelope encryption, and `/ready` verifies database connectivity, Alembic revision alignment, and Redis queue health.

---

## Quick Start (Verified Commands)

### 1. Offline CLI Triage (Local SQLite)

Requires Python `3.12+`:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install --no-deps --require-hashes -r apps/api/requirements.lock

./sentinel --no-banner analyze apps/api/app/tests/fixtures/phishing-like.eml
```

Or run the headless JSON container CLI (included inside `apps/api/Dockerfile`):

```bash
PYTHONPATH=apps/api python3 -m app.cli analyze apps/api/app/tests/fixtures/phishing-like.eml
```

Observed output for `phishing-like.eml`: `verdict: "MALICIOUS"`, `risk_score: 56.0`, `6` evidence-backed findings (`AUTH-SPF-FAIL`, `AUTH-DKIM-FAIL`, `AUTH-DMARC-FAIL`, `DOM-LOOKALIKE`, `CNT-URGENCY`, `CNT-CREDENTIALS`).

### 2. Full Stack via Docker Compose

```bash
cp .env.example .env
# Populate POSTGRES_PASSWORD, REDIS_PASSWORD, ADMIN_API_KEY, ANALYST_API_KEY,
# VIEWER_API_KEY, and JWT_SECRET (e.g., openssl rand -hex 32)
docker compose up -d --build
```

- **Web Console:** `http://127.0.0.1:3000` (proxies `/api/*` at runtime via `BACKEND_INTERNAL_URL`)
- **API & Swagger Docs:** `http://127.0.0.1:8000/docs`
- **Health, Readiness & Prometheus Metrics:** `GET /health`, `GET /ready`, `GET /metrics`

For single-host production behind TLS, see [Docker Compose Production Guide](deployment/docker-compose.md) or [Kubernetes Helm Production Guide](deployment/kubernetes-production.md).

---

## Navigation Map

| Section | Key Documents |
| --- | --- |
| **Architecture** | [System Overview](architecture/overview.md), [Analysis Pipeline](architecture/system.md), [Async Workers](architecture/async-pipeline.md), [Web Console](architecture/web-console.md) |
| **Deployment** | [Docker Compose](deployment/docker-compose.md), [Kubernetes Helm](deployment/kubernetes-production.md) |
| **Operations** | [Logging & Redaction](operations/logging-and-redaction.md), [Metrics & Tracing](operations/metrics-and-tracing.md), [Operational Runbooks](operations/runbooks/queue-backlog.md) |
| **Connectors** | [Microsoft 365 Graph](connectors/microsoft-365.md), [Google Workspace Gmail](connectors/google-workspace.md), [IMAP](connectors/imap.md), [Report Phishing Intake](connectors/report-phishing.md) |
| **Integrations & API** | [API Reference](api/api.md), [Webhooks](integrations/webhooks.md), [Ticketing](integrations/ticketing.md), [SOAR Playbook](integrations/soar-playbook.md) |
| **Evaluation** | [Held-Out Detection Benchmark](evaluation/README.md) |
| **Governance** | [Threat Model](security/threat-model.md), [FAQ](faq.md) |
