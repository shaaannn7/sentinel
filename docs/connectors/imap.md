# Setup Guide: 5d Generic TLS IMAP Connector

SENTINEL supports any RFC 3501 IMAP mailbox (Fastmail, Proton Bridge/TLS, Dovecot, Cyrus, Exchange IMAP, self-hosted relays) with **mandatory TLSv1.2+ certificate verification**, **read-only `EXAMINE` + `BODY.PEEK[]` fetching** (never marking messages `\Seen` or deleting mail), **connection pooling**, and incremental **UID cursor tracking**.

## Security Requirements

- **TLS required:** Implicit TLS (`use_tls=true`, default port `993`) with strict hostname & CA verification (`CERT_REQUIRED`) is mandatory. Plaintext IMAP (`use_tls=false` or port `143`) is explicitly rejected.
- **Sealed credentials:** IMAP passwords / app-specific passwords are encrypted under the tenant AES-256-GCM DEK (`CREDENTIALS_MASTER_KEY`), never logged, and never returned in API responses.
- **Clear auth errors:** Invalid credentials report an explicit `ImapAuthError` into `health_status` / `last_error` without exposing secrets.

## Configuration Example

```bash
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors" \
  -H "X-API-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "SOC Dedicated IMAP Phish Box",
    "connector_type": "imap",
    "read_only": true,
    "config": {
      "host": "imap.example.com",
      "port": 993,
      "use_tls": true,
      "folder": "INBOX",
      "idle_wait_seconds": 0
    },
    "credentials": {
      "username": "phish@example.com",
      "password": "<app-specific-imap-password>"
    }
  }'
```

## Verification & Sync

```bash
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors/$CONNECTOR_ID/test" \
  -H "X-API-Key: $ADMIN_API_KEY"

curl -sS -X POST "https://sentinel.example.com/api/v1/connectors/$CONNECTOR_ID/sync" \
  -H "X-API-Key: $ADMIN_API_KEY"
```

Setting `config.idle_wait_seconds` (bounded `0`–`5` seconds) optionally issues an RFC 2177 `IDLE`/`DONE` probe prior to `UID SEARCH` so newly arrived mail is picked up cleanly while remaining bounded per worker sync run.
