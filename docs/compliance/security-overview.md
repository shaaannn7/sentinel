# SENTINEL Security Architecture Overview

This overview summarizes the technical security controls implemented and verified inside the SENTINEL codebase (`apps/api`, `apps/web`, and `infrastructure/`).

---

## 1. Non-Destructive & Read-Only Analysis Posture

- **Mail Connectors (`apps/api/app/services/connectors/`):** Microsoft 365 Graph (`Mail.Read`), Google Workspace Gmail (`gmail.readonly`), TLS IMAP (`EXAMINE`/`BODY.PEEK[]`), and phishing intake endpoints enforce `read_only=true`. SENTINEL never deletes, moves, or quarantines end-user mailbox mail.
- **No Active Detonation (`apps/api/app/services/worker_tasks.py`):** MIME parsing and deterministic analyzers execute inside `offline_parsing_sandbox`, blocking outbound socket connections while parsing message headers, text, HTML, and attachments.
- **SSRF & URL Guardrails (`apps/api/app/services/threat_intel.py`):** Indicator enrichment restricts lookups to public IP/domain/URL targets (`is_safe_ip`, `is_safe_domain`, `is_safe_url`), rejecting RFC 1918, loopback (`127.0.0.1`, `::1`), cloud metadata (`169.254.169.254`, `100.100.100.200`), embedded credentials, and non-HTTP/HTTPS schemes.

## 2. Hostile-Input & Rendering Protections

- **Bounded Parsing (`apps/api/app/services/email_parser/`):** Enforces `MAX_UPLOAD_SIZE` (default 10 MiB), `MAX_MIME_DEPTH` (`10`), `MAX_EMAIL_PARTS` (`500`), header sanitization, `MAX_PARSE_SECONDS`, and in-memory archive compression ratio checks (`MAX_DECOMPRESSION_BYTES`, `MAX_DECOMPRESSION_RATIO`) without writing extracted attachment payloads to disk.
- **Browser UI Defense in Depth (`apps/web/`):**
  - Security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) configured in `next.config.js` and FastAPI middleware (`app/main.py`).
  - Untrusted email HTML bodies render exclusively inside an isolated `<iframe sandbox="" srcDoc>` with scripts stripped, external image sources removed, and links defanged (`hxxp(s)://...`) (`SafeEmailBody.tsx`, `src/lib/utils/security.ts`).

## 3. Authentication, Sessions & Tenant Isolation

- **Fail-Closed Defaults (`apps/api/app/core/config.py`):** `AUTH_ENFORCE=true`, `DEMO_MODE=false`, `APP_HOST=127.0.0.1`; demo mode raises on non-localhost bind addresses.
- **Authentication Mechanisms:** Local `scrypt` password hashing with lockout protection (`423`), RFC 6238 TOTP MFA (`apps/api/app/services/identity.py`), OIDC SSO callback flow, salted SHA-256 tenant-scoped API keys (`snt_*`), and HttpOnly JWT/refresh session cookies paired with double-submit `sentinel_csrf` CSRF protection on mutating browser requests.
- **Multi-Tenant Data Isolation (`apps/api/app/db/tenant.py`):** Tenant-owned models pass through `TenantRepository` plus PostgreSQL Row-Level Security (`SET LOCAL app.current_tenant_id`).

## 4. Cryptography, AI Governance & Auditability

- **Envelope Secret Sealing (`apps/api/app/services/crypto.py`):** Connector OAuth tokens and outbound integration secrets are encrypted with per-tenant 256-bit DEKs (`tenant_encryption_keys`) wrapped via `CREDENTIALS_MASTER_KEY` using AES-256-GCM.
- **ML Artifact Integrity (`apps/api/app/brain/ml/`):** Accepts `.skops` artifacts only, verified against `BUNDLED_MODEL_SHA256` (and optional `ML_MODEL_SIGNING_KEY` HMAC-SHA256 signature) with explicit `_ALLOWED_SKOPS_TYPES` deserialization allowlists.
- **Opt-In Third-Party AI (`Organization.allow_third_party_ai`):** Defaults to `false` per tenant, blocking external LLM API calls (`403` / `blocked_by_policy`) unless explicitly enabled. Deterministic rule verdicts remain authoritative.
- **Telemetry & Redaction:** Structured JSON logs (`app/core/logging.py`) redact bearer headers, JWTs, `snt_*` keys, DEKs, cookies, URL credentials, and raw email bodies. Append-only `AuditLog` records support filtered JSONL/CSV export (`GET /api/v1/audit-logs`).

## 5. Software Supply Chain & Infrastructure Hardening

- SHA-256 hash-locked Python dependencies (`apps/api/requirements.lock`) audited via `pip-audit --strict` alongside `npm audit --audit-level=high` (`0` high/critical vulnerabilities).
- Multi-stage non-root Docker images (`apps/api/Dockerfile`, `apps/web/Dockerfile`), read-only Compose root filesystems, and hardened Helm templates with non-root `securityContext`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `NetworkPolicy` isolation, and pre-upgrade Alembic checks.
