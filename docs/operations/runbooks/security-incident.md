# Runbook: Security Incident Response (Credential Compromise, Key Rotation, Forensics)

## Scope
Applies to suspected compromise of an API key (`snt_*`), user session JWT/refresh token, TOTP factor, connector OAuth secret, webhook signing secret, or `CREDENTIALS_MASTER_KEY`.

## Containment (First 15 Minutes)

1. **Revoke compromised API keys and user sessions immediately:**
   - API keys: `DELETE /api/v1/auth/keys/{key_id}` (or Admin Console -> Users & Keys).
   - User account & refresh tokens: disable user (`PATCH /api/v1/users/{user_id}` with `is_active: false`), triggering immediate rejection on JWT verification and refresh token validation.
   - Rotating `JWT_SECRET` invalidates all active browser sessions cluster-wide cleanly (rolling restart required).
2. **Preserve forensic trail via immutable `audit_logs` & redacted JSON logs:**
   ```bash
   curl -fsS -H "X-API-Key: $OWNER_API_KEY" \
     "http://127.0.0.1:8000/api/v1/audit-logs?limit=200" | jq .
   ```
   Correlate `request_id`, `tenant_id`, and `actor` IDs across JSON stdout logs and Prometheus `sentinel_http_requests_total`.

## Cryptographic Key Rotation (`CREDENTIALS_MASTER_KEY`)

1. Generate a new URL-safe 32-byte base64 key:
   ```bash
   python3 -c "import os, base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
   ```
2. Deploy with `CREDENTIALS_MASTER_KEY=<NEW_KEY>` and `CREDENTIALS_MASTER_KEY_PREVIOUS=<OLD_KEY>` across API and worker deployments.
3. Rotate encrypted per-tenant DEKs / connector credentials (`POST /api/v1/connectors/{id}` re-seal or tenant key rotation), verify sync tests pass, then remove `CREDENTIALS_MASTER_KEY_PREVIOUS`.

## Post-Incident Hardening

- Verify `STORE_RAW_EMAIL` and `retention_days` match tenant data-minimization agreements.
- Verify no raw URLs extracted from malicious emails were fetched by any egress proxy (SENTINEL's SSRF guard & offline parser block private/loopback lookups and active URL detonation).
- Rotate compromised third-party webhook `signing_secret` or M365/Gmail app secrets upstream and update integration records.
