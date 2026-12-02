# Verified Backend API Contract

SENTINEL exposes a role-key protected FastAPI HTTP service (`apps/api`) alongside its CLI (`./sentinel`). It accepts authorized `.eml` uploads, runs deterministic, evidence-backed analysis, and persists investigations cleanly. Native verdicts are `benign`, `suspicious`, `phishing`, and `malicious`.

## Authentication, Defaults & Error Schema

- **Fail-closed defaults:** `AUTH_ENFORCE=true`, `DEMO_MODE=false`, `APP_HOST=127.0.0.1`. `DEMO_MODE=true` is restricted strictly to loopback bind addresses (`127.0.0.1`, `localhost`, `::1`) and emits a startup warning.
- **Auth credentials:** Protected routes accept `X-API-Key: <key>` or `Authorization: Bearer <key>`. Credentials can come from environment keys (`ADMIN_API_KEY`, `ANALYST_API_KEY`, `VIEWER_API_KEY`), pre-hashed env values (`*_API_KEY_HASH` with `sha256:<hex>` or `scrypt:...`), or database-backed salted SHA-256 keys (`api_keys` table managed via `/api/v1/auth/keys`).
- **Roles:** `viewer` (read investigations/reports/brain status), `analyst` (upload/analyze/enrich/ai-analysis), `admin` (key management and `/api/v1/brain/retrain`).
- **Unified error envelope:** HTTP exceptions, validation errors (`422`), rate-limit rejections (`429`, with `Retry-After`), and unexpected internal errors (`500`) all return the unified envelope with `X-Request-ID` header correlation:

```json
{
  "error": "Human-readable safe error summary",
  "code": "ERROR_CODE",
  "request_id": "req-or-client-uuid"
}
```

## Endpoints

| Method | Path | Role | Notes |
| --- | --- | --- | --- |
| `GET` | `/health` | none | Liveness probe returning `{"status": "ok"}`. |
| `GET` | `/ready` | none | Readiness probe returning `{"status": "ok"\|"degraded", "db": "ok"\|"unavailable", "redis": "ok"\|"not_configured"\|"unavailable"}` (`503` if DB down). |
| `POST` | `/api/v1/investigations` | analyst | Multipart `.eml` upload, bounded parse-before-store, deterministic analysis, and UUID-scoped `INV-{id[:8]}` identifier. |
| `GET` | `/api/v1/investigations` | viewer | Paginated list (`skip >= 0`, `1 <= limit <= 100`), deterministic `created_at DESC, id DESC` ordering, optional `verdict`/`status` filters. |
| `GET` | `/api/v1/investigations/{id}` | viewer | Full `InvestigationDetailResponse` (UUID or `external_id`). |
| `POST` | `/api/v1/investigations/{id}/analyze` | analyst | Synchronous deterministic rerun on stored `.eml` artifact. |
| `POST` | `/api/v1/investigations/{id}/ai-analysis` | analyst | Explicit schema-validated, evidence-referenced AI enrichment (returns explicit unavailable state if unconfigured). |
| `GET` | `/api/v1/investigations/{id}/ai-reports` | viewer | Public validated AI audit outputs (excludes raw provider prompt/response payloads). |
| `POST` | `/api/v1/investigations/{id}/enrich` | analyst | Threat-intel enrichment with private/internal SSRF safety gates (`mock` provider by default). |
| `GET` | `/api/v1/investigations/{id}/report?format=json\|html` | viewer | Explainable report in JSON or CSP-sandboxed sanitized HTML. |
| `GET` | `/api/v1/brain/status` | viewer | Verified `skops` model metadata (`model_version`, `model_sha256`), ensemble weights, and runtime threat memory stats. |
| `GET` | `/api/v1/brain/explain/{id}` | viewer | Top feature attributions and rule signals for stored investigation artifact (`404` if `STORE_RAW_EMAIL=false` skipped disk retention). |
| `POST` | `/api/v1/brain/retrain` | admin | Schedules background model training job carrying caller `request_id`. |
| `POST` | `/api/v1/auth/keys` | admin | Create a database-backed salted SHA-256 API key (`viewer`/`analyst`/`admin`); plaintext secret returned once. |
| `GET` | `/api/v1/auth/keys` | admin | List paginated API key metadata (never returns raw keys or hashes). |
| `POST` | `/api/v1/auth/keys/{key_id}/rotate` | admin | Rotate secret and issue a replacement key. |
| `POST` | `/api/v1/auth/keys/{key_id}/revoke` | admin | Revoke key immediately. |

### `POST /api/v1/investigations` Notes

- Validates `.eml` extension and streams body up to `MAX_UPLOAD_SIZE` (default 10 MiB; returns `413` if exceeded).
- Parses deterministically **before** writing artifacts to disk so malformed emails, deep MIME bombs, excessive part counts, parse timeouts, or zip/gzip decompression bombs fail cleanly (`400`) without orphaned files.
- When `STORE_RAW_EMAIL=false`, computes SHA-256 and parses without persisting raw `.eml` bytes to disk (`file_path=""`).
- Deterministic scoring sets `Investigation.verdict`, `Investigation.risk_score`, `Investigation.score_breakdown`, and `score_version`. Brain v2 (`model.skops` + rule signals + runtime memory) appends advisory summary metadata without overriding deterministic verdict/risk score.

## Current Limitations (Tracked for Phases 3–8)

- Single-tenant database schema (multi-organization tenant isolation, OIDC login, and append-only audit log land in **Phase 3**).
- Synchronous request-path analysis on upload/rerun (Redis durable job queue & worker isolation land in **Phase 4**).
- Manual `.eml` / CLI upload & folder watcher only (M365, Gmail, and IMAP ingestion connectors land in **Phase 5**).
- Frontend client (`apps/web/src/lib/api.ts`) is partially misaligned with unified `{error, code, request_id}` envelopes and `/ready` schema until **Phase 8**.

## Verification Commands

```bash
cd apps/api
pytest -v
ruff check app/core app/brain/ml app/services/email_parser app/services/threat_intel.py app/services/analysis app/api/routes/auth.py app/models/api_key.py app/schemas/auth.py
mypy app/core app/brain/ml app/services/email_parser app/services/threat_intel.py app/services/analysis app/api/routes/auth.py app/models/api_key.py app/schemas/auth.py
```
