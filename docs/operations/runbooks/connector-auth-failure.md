# Runbook: Mail Connector Authentication or Ingestion Failure

## Trigger & Alerts
- Alert: `SentinelConnectorSyncErrors` (`sentinel_connector_sync_total{outcome="error"} > 0.05`).
- Symptom: Connectors page reports `health_status: degraded` or `error`; `GET /api/v1/connectors` shows incrementing `consecutive_failures` and redacted `last_error`.

## Triage Steps

1. **Inspect connector health and error summary (secrets automatically redacted):**
   ```bash
   curl -fsS -H "X-API-Key: $ADMIN_API_KEY" http://127.0.0.1:8000/api/v1/connectors | jq '.[] | {id, connector_type, health_status, consecutive_failures, last_error, sync_cursor}'
   ```
2. **Search JSON logs by `tenant_id` and logger `app.services.connectors`:**
   Common failures: expired M365 client secret / Gmail refresh token, revoked read-only OAuth scope (`Mail.Read` / `gmail.readonly`), wrong `CREDENTIALS_MASTER_KEY` during key rotation, or transient upstream rate limit (`429`).
3. **Verify `sync_cursor` integrity:**
   SENTINEL preserves `sync_cursor` on errors so polling resumes without duplicate ingestion (`IngestedMessage` deduplication) or skipped messages.

## Mitigation & Recovery

- **Rotated OAuth/IMAP secret:** Re-submit updated read-only credentials via Admin Console (`/admin` -> Connectors tab) or `PATCH /api/v1/connectors/{id}` and run `POST /api/v1/connectors/{id}/test` and `POST /api/v1/connectors/{id}/sync`.
- **KEK rotation recovery (`CREDENTIALS_MASTER_KEY` changed):** Ensure the old key is temporarily set in `CREDENTIALS_MASTER_KEY_PREVIOUS` so envelope DEKs can be unwrapped cleanly and re-wrapped under the active key.
- **Invariant reminder:** All mail connectors (`m365`, `gmail`, `imap`) MUST remain strictly read-only. Never request write/delete mailbox scopes to work around ingestion errors.
