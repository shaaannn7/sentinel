# Verified Backend API Contract

SENTINEL exposes a role-key protected FastAPI HTTP service (`apps/api`) alongside its CLI (`./sentinel`). It accepts authorized `.eml` uploads, runs deterministic, evidence-backed analysis, and persists investigations cleanly. Native verdicts are `benign`, `suspicious`, `phishing`, and `malicious`.

## Authentication, Defaults & Error Schema

- **Fail-closed defaults:** `AUTH_ENFORCE=true`, `DEMO_MODE=false`, `APP_HOST=127.0.0.1`. `DEMO_MODE=true` is restricted strictly to loopback bind addresses (`127.0.0.1`, `localhost`, `::1`) and emits a startup warning.
- **Auth credentials:** Protected routes accept `X-API-Key: <key>`, `Authorization: Bearer <key-or-jwt>`, or HttpOnly cookie sessions (`sentinel_access` / `sentinel_refresh` + double-submit `X-CSRF-Token == sentinel_csrf` cookie on mutating browser requests). Machine credentials map to environment keys (`ADMIN_API_KEY`, `ANALYST_API_KEY`, `VIEWER_API_KEY`), pre-hashed env values (`*_API_KEY_HASH`), or tenant-scoped salted SHA-256 `api_keys` managed via `/api/v1/auth/keys`. Human users authenticate via `POST /api/v1/auth/login` (`scrypt` password, lockout, optional RFC 6238 TOTP MFA) or `/api/v1/auth/oidc/*`, receiving short-lived HS256 JWT access tokens (`JWT_SECRET >= 32` chars) and rotatable refresh tokens (`/api/v1/auth/refresh`, `/api/v1/auth/logout`).
- **Roles (`app/core/permissions.py`):** `viewer` (read investigations/reports/SIEM exports/feedback/brain status), `analyst` (`viewer` + upload/analyze/enrich/ai-analysis/record feedback), `admin` (`analyst` + delete investigations, key/user management, `/api/v1/brain/retrain`, `/api/v1/audit-logs*`, `/api/v1/connectors*`, `/api/v1/integrations*`, `/api/v1/tenant/settings`, `/api/v1/tenant/purge-expired`), and `owner` (`admin` + `DELETE /api/v1/tenant` org offboarding). Every tenant-owned query/write is isolated via `TenantRepository(db, user.tenant_id)` and PostgreSQL RLS.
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
| `POST` | `/api/v1/investigations` | analyst | Multipart `.eml` upload (`413` over `MAX_UPLOAD_SIZE`). In `JOB_QUEUE_MODE=redis` (or `auto` with Redis configured), stages bytes, creates `queued` row, enqueues RQ job, and returns **`202 Accepted`** (`429 Retry-After` if tenant queue full). Inline mode parses/analyzes synchronously and returns **`200 OK`**. |
| `GET` | `/api/v1/investigations` | viewer | Paginated list (`skip >= 0`, `1 <= limit <= 100`), server-side filtering (`verdict`, `status`, `min_score`, `max_score`, `mailbox` across sender/subject/external_id/email headers, `start_date`, `end_date`) and sorting (`sort_by=created_at\|risk_score\|verdict\|status`, `sort_order=asc\|desc`). Supports `ETag` / `If-None-Match` (`304 Not Modified`). |
| `GET` | `/api/v1/investigations/{id}` | viewer | Full `InvestigationDetailResponse` (UUID or `external_id`). Supports `ETag` / `If-None-Match` (`304 Not Modified`). |
| `GET` | `/api/v1/investigations/{id}/events` | viewer | Authenticated, tenant-scoped SSE (`text/event-stream`) emitting compact progress/status JSON until terminal state (`completed`/`partial`/`failed`) with bounded heartbeats and stream timeout. |
| `POST` | `/api/v1/investigations/{id}/requeue` | analyst | Safely requeue a `failed` or `partial` investigation into Redis/RQ (`409` if already active/completed). |
| `POST` | `/api/v1/investigations/{id}/analyze` | analyst | Deterministic rerun on stored `.eml` artifact (`202` queued in Redis mode or `200` inline). |
| `POST` | `/api/v1/investigations/{id}/ai-analysis` | analyst | Explicit schema-validated, evidence-referenced AI enrichment; returns `403` if external LLM transfer is requested while tenant `allow_third_party_ai=false` (default). |
| `GET` | `/api/v1/investigations/{id}/ai-reports` | viewer | Public validated AI audit outputs (excludes raw provider prompt/response payloads). |
| `POST` | `/api/v1/investigations/{id}/enrich` | analyst | Threat-intel enrichment with private/internal SSRF safety gates, TTL cache, jittered backoff, and circuit breaker (`503 Retry-After` when open). |
| `GET` | `/api/v1/investigations/{id}/report?format=json\|html` | viewer | Explainable report in JSON (`findings[].rule_id`, `rationale`, `rule_breakdown`, `needs_review`) or CSP-sandboxed sanitized HTML (audited). |
| `DELETE` | `/api/v1/investigations/{id}` | admin | Delete investigation, cascaded child rows, and stored `.eml` bytes on disk (audited). |
| `GET` | `/api/v1/jobs/status` | viewer | Tenant queue depth, inflight count, per-provider (`threat_intel`, `llm`) circuit breaker states, and indicator cache stats. |
| `GET` | `/api/v1/jobs/dlq` | admin | Tenant-scoped list of failed/DLQ investigations (`error_class`, `error_message`, `attempt_count`, `dlq_at`). |
| `GET` | `/api/v1/brain/status` | viewer | Verified `skops` model metadata (`model_version`, `model_sha256`), calibrated ensemble weights (`0.25/0.65/0.10`), and runtime threat memory stats. |
| `GET` | `/api/v1/brain/drift` | viewer | Tenant-scoped score distribution shift (`mean`, `p50`, `p90`, `window_mean_shift`) and `AnalystFeedback` disagreement drift alerts. |
| `GET` | `/api/v1/brain/explain/{id}` | viewer | Top feature attributions and rule signals for stored investigation artifact (`404` if `STORE_RAW_EMAIL=false` skipped disk retention). |
| `POST` | `/api/v1/brain/retrain` | admin | Schedules background model training job carrying caller `request_id` (audited). |
| `POST` | `/api/v1/auth/keys` | admin | Create a tenant-scoped salted SHA-256 API key (`role <= caller role`); plaintext secret returned once (audited). |
| `GET` | `/api/v1/auth/keys` | admin | List paginated tenant API key metadata (never returns raw keys or hashes). |
| `POST` | `/api/v1/auth/keys/{key_id}/rotate` | admin | Rotate secret inside caller's tenant and issue replacement key (audited). |
| `POST` | `/api/v1/auth/keys/{key_id}/revoke` | admin | Revoke key immediately inside caller's tenant (audited). |
| `POST` | `/api/v1/auth/login` | none | Local `scrypt` password + optional TOTP login (`423` lockout after `MAX_LOGIN_ATTEMPTS`). |
| `POST` | `/api/v1/auth/refresh` | none | Rotate refresh token and revoke session family on reuse detection. |
| `POST` | `/api/v1/auth/logout` | viewer+ | Revoke presented refresh token or active org sessions for caller. |
| `GET` | `/api/v1/auth/me` | viewer+ | Inspect caller identity (`actor_type`, `tenant_id`, `role`, granted permissions). |
| `POST` | `/api/v1/auth/totp/enroll` | viewer+ | Generate pending RFC 6238 TOTP secret & `otpauth://` URI (user sessions). |
| `POST` | `/api/v1/auth/totp/verify` | viewer+ | Verify TOTP code and enable MFA on user account. |
| `GET` | `/api/v1/auth/oidc/login` | none | Generate IdP authorization redirect URL with HMAC-signed state and nonce (`OIDC_ENABLED=true`). |
| `GET` | `/api/v1/auth/oidc/callback` | none | Verify signed state/nonce, exchange authorization code, enforce allowed domains, and issue SENTINEL tokens. |
| `GET` | `/api/v1/users` | admin | List paginated members in caller's organization. |
| `POST` | `/api/v1/users` | admin | Create user or link existing email into caller's organization (`role <= caller role`). |
| `PATCH` | `/api/v1/users/{user_id}/role` | admin | Update member role (non-escalating, sole-owner protected). |
| `DELETE` | `/api/v1/users/{user_id}` | admin | Remove membership from organization (sole-owner protected). |
| `GET` | `/api/v1/audit-logs` | admin | Paginated append-only tenant audit logs (`action`, `actor_id`, `resource_type`, `start_date`, `end_date`). |
| `GET` | `/api/v1/audit-logs/export?format=jsonl\|csv` | admin | Export filtered tenant audit logs as JSONL or formula-safe CSV. |
| `GET` | `/api/v1/tenant/settings` | admin | View tenant `store_raw_email`, `retention_days`, `allow_third_party_ai` (default `false`), and effective storage policy. |
| `PATCH` | `/api/v1/tenant/settings` | admin | Update per-tenant `store_raw_email`, `retention_days`, and `allow_third_party_ai` opt-in switch (audited). |
| `POST` | `/api/v1/tenant/purge-expired` | admin | Purge investigations older than `retention_days` plus stored `.eml` artifacts. |
| `DELETE` | `/api/v1/tenant` | owner | Permanently offboard organization, all DB rows, and stored artifacts (`?confirm_default=true` required for default org). |
| `POST` | `/api/v1/connectors` | admin | Create read-only tenant mail connector (`phishing_intake`, `m365`, `gmail`, `imap`) with AES-256-GCM envelope-encrypted secrets (`CONNECTORS_ENABLED=true`). |
| `GET` | `/api/v1/connectors` | admin | Paginated list of tenant-scoped connectors showing masked secrets (`credentials_masked`) and health status (`connectors:read`). |
| `GET` | `/api/v1/connectors/{id}` | admin | Retrieve tenant-scoped connector detail (`404` across tenants, `credentials_masked` only). |
| `PATCH` | `/api/v1/connectors/{id}` | admin | Update connector configuration/enabled status or re-seal credentials (read-only invariant enforced). |
| `DELETE` | `/api/v1/connectors/{id}` | admin | Delete tenant-scoped connector and ingested message provenance ledger (audited). |
| `POST` | `/api/v1/connectors/{id}/test` | admin | Test read-only connector credentials & connectivity without modifying mailbox state. |
| `POST` | `/api/v1/connectors/{id}/sync` | admin | Trigger incremental read-only pull sync (M365 delta, Gmail `historyId`, or TLS IMAP UID cursor). |
| `POST` | `/api/v1/connectors/{id}/subscription` | admin | Create or renew read-only M365 Graph change-notification webhook subscription. |
| `POST` | `/api/v1/connectors/rotate-keys` | admin | Atomically rotate active tenant DEK under `CREDENTIALS_MASTER_KEY` and re-encrypt connector credentials. |
| `POST` | `/api/v1/ingestion/report-phishing` | analyst / webhook | Ingest forwarded phishing submissions (`message/rfc822` or inline forwards), deduplicate (`Message-ID`/`sha256`), and return fixed non-reflecting acknowledgment. |
| `POST` | `/api/v1/ingestion/m365/webhook` | webhook (`clientState`) | Microsoft Graph validation handshake (`?validationToken`) and `clientState`-verified delta sync trigger. |
| `POST` | `/api/v1/integrations` | admin | Create outbound integration (`slack`, `teams`, `webhook`, `jira`, `servicenow`) with AES-256-GCM encrypted credentials (`OUTBOUND_INTEGRATIONS_ENABLED=true`). |
| `GET` | `/api/v1/integrations` | admin | Paginated list of tenant-scoped outbound integrations showing masked secrets (`credentials_masked`) and health (`integrations:read`). |
| `GET` | `/api/v1/integrations/{id}` | admin | Retrieve tenant-scoped outbound integration detail (`404` across tenants, masked secrets only). |
| `PATCH` | `/api/v1/integrations/{id}` | admin | Update routing rules (`verdicts`, `min_risk_score`, `connector_ids`, `mailboxes`), `field_mapping`, config, or credentials. |
| `DELETE` | `/api/v1/integrations/{id}` | admin | Delete tenant-scoped outbound integration and delivery logs (audited). |
| `POST` | `/api/v1/integrations/{id}/test` | admin | Dispatch synthetic defanged connectivity probe and record `OutboundDeliveryLog`. |
| `GET` | `/api/v1/integrations/{id}/deliveries` | admin | List tenant-scoped delivery attempts (`attempt_count`, `http_status`, `external_reference`, `payload_digest`). |
| `POST` | `/api/v1/investigations/{id}/dispatch` | admin | Manually dispatch investigation alerts/webhooks/tickets (`slack`, `teams`, `webhook`, idempotent `jira`/`servicenow`). |
| `GET` | `/api/v1/investigations/{id}/export` | viewer | Read-only export (`?format=stix\|cef\|jsonl`) emitting STIX 2.1 bundle, escaped CEF, or Splunk/Sentinel JSONL without raw bodies. |
| `GET` | `/api/v1/siem/events` | viewer | Incremental SIEM collector feed (`?format=stix\|cef\|jsonl&since=<ISO-8601>&limit<=200`). |
| `POST` | `/api/v1/investigations/{id}/feedback` | analyst | Record or upsert ground-truth label (`correct`, `false_positive`, `false_negative`) + reason alongside `model_version` & `score_version` (audited). |
| `GET` | `/api/v1/investigations/{id}/feedback` | viewer | List feedback entries & summary counts for one investigation. |
| `GET` | `/api/v1/feedback` | viewer | Query tenant ground-truth feedback dataset filtered by `label`, `model_version`, `score_version`, or `verdict`. |

### `POST /api/v1/investigations` Notes

- Validates `.eml` extension and streams body up to `MAX_UPLOAD_SIZE` (default 10 MiB; returns `413` if exceeded).
- In **inline mode**, parses deterministically **before** writing artifacts to disk so malformed emails, MIME bombs, excessive parts, timeouts, or zip/gzip decompression bombs fail cleanly (`400`) without orphaned files.
- In **async queue mode (`JOB_QUEUE_MODE=redis` / `auto` with Redis)**, checks per-tenant queue depth first (`429 Retry-After` when full), stores either persistent (`tenants/{id}`) or ephemeral `.staging` bytes, creates a `queued` investigation (`202 Accepted`), and dispatches to an isolated RQ worker (`app.worker`). If `store_raw_email=false` globally or per-tenant, the worker deletes the ephemeral `.staging` file inside `finally:` right after parsing.
- Deterministic scoring sets `Investigation.verdict`, `Investigation.risk_score`, `Investigation.score_breakdown`, and `score_version`. Optional external enrichment degrades to `partial` without losing deterministic findings. Brain v2 (`model.skops` + rule signals + runtime memory) appends advisory metadata without overriding deterministic verdict/risk score.

## Current Limitations (Tracked for Phases 7–8)

- Automated cron/worker sweeps over `retention_days` (`POST /api/v1/tenant/purge-expired` currently manual/admin-triggered) and curated Phase 7 detection calibration against `analyst_feedback` are slated for **Phases 7–9**.
- Frontend client (`apps/web/src/lib/api.ts`) is partially misaligned with `202` queued status/SSE streams, unified `{error, code, request_id}` envelopes, multi-tenant login, and `/ready` schema until **Phase 8**.

## Verification Commands

```bash
cd apps/api
pytest -v
ruff check app/core app/brain/ml app/services/email_parser app/services/threat_intel.py app/services/resilience.py app/services/llm_provider.py app/services/analysis app/services/artifact_storage.py app/services/identity.py app/services/audit.py app/services/queue.py app/services/worker_tasks.py app/worker.py app/api/routes/auth.py app/api/routes/users.py app/api/routes/tenant.py app/api/routes/audit.py app/api/routes/jobs.py app/api/routes/investigations.py app/api/routes/brain.py app/api/routes/connectors.py app/api/routes/outbound.py app/models/api_key.py app/models/tenant.py app/models/email_artifact.py app/models/investigation.py app/models/connector.py app/models/outbound.py app/db/tenant.py app/schemas/auth.py app/schemas/audit.py app/schemas/tenant.py app/schemas/connector.py app/schemas/outbound.py app/services/crypto.py app/services/connectors app/services/outbound scripts/load_bench.py
mypy app/core app/brain/ml app/services/email_parser app/services/threat_intel.py app/services/resilience.py app/services/llm_provider.py app/services/analysis app/services/artifact_storage.py app/services/identity.py app/services/audit.py app/services/queue.py app/services/worker_tasks.py app/worker.py app/api/routes/auth.py app/api/routes/users.py app/api/routes/tenant.py app/api/routes/audit.py app/api/routes/jobs.py app/api/routes/investigations.py app/api/routes/brain.py app/api/routes/connectors.py app/api/routes/outbound.py app/models/api_key.py app/models/tenant.py app/models/email_artifact.py app/models/connector.py app/models/outbound.py app/db/tenant.py app/schemas/auth.py app/schemas/audit.py app/schemas/tenant.py app/schemas/connector.py app/schemas/outbound.py app/services/crypto.py app/services/connectors app/services/outbound
```
