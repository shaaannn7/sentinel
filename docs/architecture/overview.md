# SENTINEL Architecture Overview

SENTINEL delivers email threat detection and forensics through **three integrated surfaces** over one shared deterministic engine:

1. **Terminal CLI (`./sentinel` -> `apps/api/cli.py`):** Local/SOC command center (`status`, `analyze`, `view`, `list`, `explain`, `watch`, `inbox`, `brain`, `serve`, `interactive`) with Rich dashboards and SQLite or PostgreSQL storage.
2. **FastAPI Service (`apps/api`):** Role-authenticated REST API, bounded MIME parser, deterministic analyzer pipeline, SQLAlchemy/Alembic persistence, optional advisory ML (`skops`), threat-intel safety gates, and evidence-projected AI reasoning.
3. **Web Console (`apps/web`):** Next.js analyst UI backed by the FastAPI API *(currently functional for local inspection/upload workflows, with hardcoded demo fallbacks and legacy client cleanup scheduled in Phase 8)*.

## Trust Boundaries & Core Invariants

1. **Untrusted Email Payloads:** Raw `.eml` uploads, MIME trees, headers, HTML bodies, URLs, and attachments are treated strictly as hostile data. Pre-parse size checks, iterative MIME depth/part caps, archive decompression ratio caps, and parse deadlines reject malformed inputs before persistence.
2. **Deterministic Authority:** Deterministic parsers, analyzers, and evidence-linked category scoring own `verdict` and `risk_score`. Neither optional Brain ML predictions (`skops`) nor external AI agents may downgrade or overwrite deterministic findings.
3. **Safe ML Loading:** ML artifacts use compressed `skops` (`.joblib`/pickle rejected), verified against `manifest.py` SHA-256 pins, optional HMAC-SHA256 signatures, schema checks, and a strict `_ALLOWED_SKOPS_TYPES` load allowlist.
4. **No Autonomous Tools / No Outbound SSRF:** Extracted URLs are never fetched automatically; private, loopback, link-local, credential, and `inet_aton`-encoded IP/URL variants are blocked before external enrichment; AI agents receive allowlisted evidence JSON with zero tool access.

## Request & Analysis Flow

```text
Authorized .eml (API multipart / CLI file / folder watch)
  -> bounded read & extension check
  -> deterministic RFC 822 / MIME parse (iterative depth/part/header/archive-ratio/timeout guards)
  -> optional ArtifactStorage (if STORE_RAW_EMAIL=true)
  -> deterministic analyzers (auth -> headers -> urls -> domains -> ips -> attachments -> content)
  -> Evidence + Finding + AnalysisStage + TimelineEvent rows
  -> authoritative deterministic score & verdict (plus optional Brain v2 advisory enrichment)
  -> REST API / CLI / Web Console output
```

## Module Layout

- `apps/api/app/core/`: Runtime settings validation (`validate_runtime_security()`), salted SHA-256 RBAC auth, Redis/memory rate limiter, sanitized `RequestIDFilter` logging.
- `apps/api/app/services/email_parser/`: Bounded MIME parsing, allowlist HTML sanitizer, archive bomb inspection.
- `apps/api/app/services/analyzers/` & `apps/api/app/services/scoring/`: Pure deterministic rule analyzers and bounded scoring engine.
- `apps/api/app/brain/`: Advisory ML (`skops` ensemble, manifest pin, feature explainer) and isolated runtime threat memory (`THREAT_MEMORY_PATH`).
- `apps/api/app/services/ai_investigation.py`: Evidence-only prompt builder, JSON schema validation, and `ai_audits` logging.
- `apps/api/app/services/threat_intel.py`: Enrichment boundary with SSRF validation (`is_safe_ip`, `is_safe_domain`, `is_safe_url`).
- `apps/web/`: Next.js frontend UI (prototype state; Phase 8 overhaul target).
