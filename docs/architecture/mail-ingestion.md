# Phase 5 Architecture: Mail Ingestion Integrations

## 1. Design Principles & Safety Constraints

1. **Read-only by default:** Every mail connector defaults to `read_only=true`. Phase 5 performs **zero** mailbox mutations (no message delete, move, quarantine, mark-read, or rule edits).
2. **Envelope encryption at rest:** Connector secrets (`OAuth` client secrets, refresh tokens, GCP service-account private keys, IMAP passwords, intake HMAC secrets) are encrypted at rest with AES-256-GCM envelope encryption, masked in API responses (`credentials_masked`), never written to logs, and never returned in plaintext.
3. **Tenant isolation:** Every `tenant_encryption_keys`, `mail_connectors`, and `ingested_messages` row is tenant-owned (`tenant_id`), accessed solely via `TenantRepository(db, user.tenant_id)`, and covered by PostgreSQL Row-Level Security (`20261206_connectors`).
4. **Reuse Phase 2/4 defenses:** Extracted RFC 5322 payloads flow directly into `parse_email()` (MIME depth, part count, archive bomb, parse timeout limits), per-tenant deduplication (`ingested_messages`), and async RQ worker queuing (`create_queued_investigation_records` + `enqueue_analysis_job`).
5. **Safe acknowledgments:** Phishing-forward replies never reflect untrusted email bodies, headers, HTML, or URLs; they send fixed-template acknowledgments referencing only `external_id` / UUID.

---

## 2. Envelope Encryption & Key Rotation (`app/services/crypto.py`)

```text
CREDENTIALS_MASTER_KEY (env / KMS-mounted secret, 32-byte KEK)
       │
       ├── AES-256-GCM wrap (AAD: "sentinel:dek:v1:{tenant_id}:{key_id}")
       ▼
TenantEncryptionKey (per-tenant 256-bit DEK stored wrapped in DB)
       │
       ├── AES-256-GCM encrypt (AAD: "sentinel:cred:v1:{tenant_id}:{connector_id}")
       ▼
MailConnector.encrypted_credentials (ciphertext JSON envelope)
```

- **Master Key Configuration:** `CREDENTIALS_MASTER_KEY` accepts 32 bytes encoded as base64url (with or without `=`) or 64-char hex. When `CONNECTORS_ENABLED=true` outside `DEMO_MODE=true`, `validate_runtime_security()` fails closed at startup unless `CREDENTIALS_MASTER_KEY` is valid and non-weak.
- **Rotation (`POST /api/v1/connectors/rotate-keys`):**
  1. Stage `CREDENTIALS_MASTER_KEY_PREVIOUS=<old_kek>` and `CREDENTIALS_MASTER_KEY=<new_kek>`.
  2. Call `POST /api/v1/connectors/rotate-keys` (admin/owner RBAC `connectors:manage`), which unwraps the existing tenant DEK (trying current then previous KEK), mints a fresh per-tenant DEK (`key_version + 1`), wraps it under current `CREDENTIALS_MASTER_KEY`, re-encrypts every connector secret in that tenant atomically, marks prior DEKs `is_active=false`, and logs `connector.keys_rotated` to `audit_logs`.
  3. Remove `CREDENTIALS_MASTER_KEY_PREVIOUS` once all tenants are rotated.

---

## 3. Connector Types & Ingestion Flows

### 5a. "Report Phishing" Intake (`connector_type="phishing_intake"`)
- Endpoint: `POST /api/v1/ingestion/report-phishing` (authenticated by `X-API-Key` / JWT with `investigations:create` OR connector-specific constant-time `X-Sentinel-Intake-Token` / `X-Sentinel-Signature` HMAC-SHA256 matching decrypted connector secret).
- Payload handling:
  - Accepts `multipart/form-data` (`.eml`) or raw `message/rfc822` / JSON payload.
  - Detects wrapped forwarded messages:
    1. **Attached RFC 5322 part (`Content-Type: message/rfc822`):** Extracts the original forwarded message payload cleanly with original `From`, `Received`, `Authentication-Results`, and `Message-ID` headers intact.
    2. **Inline forwarded email (`----- Forwarded message -----` / `From:` / `Subject:` block):** Reconstructs a normalized bounded RFC 5322 `.eml` with `X-Sentinel-Source: inline-forward` and original extracted header metadata cleanly so downstream analyzers evaluate sender/subject/links accurately.
  - Deduplicates by `(tenant_id, connector_id, external_message_id)` and `(tenant_id, content_sha256)`.
  - Produces a safe static acknowledgment object (`investigation_id`, `external_id`, sanitized `ack_subject`, static `ack_body`) with zero untrusted reflection.

### 5b. Microsoft 365 Graph API (`connector_type="m365"`)
- Authenticates via OAuth 2.0 `client_credentials` against `https://login.microsoftonline.com/{azure_tenant_id}/oauth2/v2.0/token` requesting minimal read-only `https://graph.microsoft.com/.default` application permissions (`Mail.Read` scoped via Entra Application Access Policy / RBAC to a dedicated shared mailbox or "Reported Phishing" folder).
- Polls `/v1.0/users/{mailbox}/mailFolders/{folder}/messages/delta`, persisting `@odata.deltaLink` in `MailConnector.sync_cursor`.
- Downloads raw RFC 5322 bytes via `GET /v1.0/users/{mailbox}/messages/{id}/$value`, handles HTTP `429 Retry-After` and token refresh transparently, and supports webhook subscriptions (`/v1.0/subscriptions`) + `POST /api/v1/ingestion/m365/webhook` (`validationToken` handshake + constant-time `clientState` check).

### 5c. Google Workspace Gmail API (`connector_type="gmail"`)
- Supports Google Cloud Service Account with Domain-Wide Delegation (RS256 JWT assertion signed with `cryptography`, `scope="https://www.googleapis.com/auth/gmail.readonly"`, `sub=mailbox_email`) OR per-mailbox OAuth refresh tokens.
- Uses Gmail History API (`GET /gmail/v1/users/{mailbox}/history?startHistoryId=...`) seeded cleanly from initial label-scoped message listing (`labelIds`), storing `historyId` in `MailConnector.sync_cursor`.
- Downloads RFC 5322 MIME via `/messages/{id}?format=raw` (`urlsafe_b64decode`), handles HTTP `429` / `403` quota errors safely, and records health telemetry.

### 5d. Generic TLS IMAP (`connector_type="imap"`)
- Connects strictly over `imaplib.IMAP4_SSL` with `ssl.create_default_context()` (`TLSv1.2+` minimum, certificate & hostname verification mandatory; plaintext IMAP port `143` or TLS opt-out is refused).
- Supports explicit certificate verification, bounded socket timeouts, incremental `UID SEARCH` above `last_uid` cursor (`sync_cursor`), optional bounded `IDLE` wait polling, and sanitized classification of authentication/TLS errors into `MailConnector.last_error`.
