# Phase 6 Architecture: Outbound Integrations & Analyst Feedback Workflow

## 1. Design Principles & Security Invariants

1. **Feature-flagged external delivery (`OUTBOUND_INTEGRATIONS_ENABLED=false`):** External Slack, Microsoft Teams, HMAC webhook, Jira, and ServiceNow delivery endpoints fail closed (`503`) unless explicitly enabled alongside a valid `CREDENTIALS_MASTER_KEY`.
2. **Envelope encryption reuse (`app/services/crypto.py`):** All outbound integration secrets (`webhook_url`, `signing_secret`, `api_token`, `client_secret`, `password`) are encrypted under the tenant AES-256-GCM DEK (`TenantEncryptionKey`, AAD bound to `tenant_id`+`integration_id`), never returned in API responses (`credentials_masked` only), and rotated atomically alongside connector keys via `rotate_tenant_keys`.
3. **Never reflect raw bodies or live clickable malicious URLs:** Chat alerts and ticket descriptions include only verdict, bounded score, top 3 evidence summaries, investigation link (`{UI_BASE_URL}/investigations/{id}`), and defanged indicators (`hxxps://paypa1-example[.]test/login`).
4. **Tenant isolation & RBAC:** `outbound_integrations`, `outbound_delivery_logs`, and `analyst_feedback` are tenant-owned (`tenant_id`), accessed strictly via `TenantRepository`, protected by PostgreSQL RLS (`20261207_outbound`), and gated on `integrations:read` / `integrations:manage` (`admin`/`owner`) or `investigations:analyze` (analyst feedback) / `investigations:read` (SIEM exports).

---

## 2. Outbound Channels & Exports

- **Notifications (`slack`, `teams`):** Configurable rules filtering by `verdicts`, `min_risk_score`, and optional `connector_ids`/`mailboxes`; dispatches defanged Block Kit / Adaptive Card alerts with verdict, risk score, top 3 evidence items, and link to investigation.
- **Signed Webhooks (`webhook`):** Versioned JSON (`schema_version: "1.0"`) signed with HMAC-SHA256 (`X-Sentinel-Signature: t=<unix>,v1=<hex>`), retried with jittered backoff (`PROVIDER_RETRY_ATTEMPTS`), and recorded in `outbound_delivery_logs`.
- **Ticketing (`jira`, `servicenow`):** Creates or idempotently updates issues/incidents (tracked via `OutboundDeliveryLog.external_reference`) using tenant-configurable `field_mapping` and encrypted tokens/basic auth.
- **SIEM / SOAR Exports:** Read-only `GET /api/v1/investigations/{id}/export?format=stix|cef|jsonl` and `GET /api/v1/siem/events` emitting valid STIX 2.1 bundles, ArcSight-escaped CEF lines, and Splunk/Sentinel JSON-Lines.
- **Analyst Feedback Loop:** `POST /api/v1/investigations/{id}/feedback` captures `correct` | `false_positive` | `false_negative`, optional reason, `model_version`, and `score_version` as ground truth for Phase 7 evaluation.
