# Setup Guide: 5c Google Workspace Gmail API Connector

SENTINEL integrates with Google Workspace via the Gmail REST API using **strictly read-only access** (`https://www.googleapis.com/auth/gmail.readonly`), `historyId` incremental syncing, label filtering, and bounded quota/rate-limit handling (`429` / `403 rateLimitExceeded`).

## Option 1: Service Account with Domain-Wide Delegation (Recommended for Orgs)

1. In Google Cloud Console, enable the **Gmail API** for your project.
2. Create a **Service Account** (for example `sentinel-phish-reader@project.iam.gserviceaccount.com`) and generate its JSON key (`client_email`, `private_key`). Store this key strictly in your secret manager or enter it directly via TLS into SENTINEL's connector API.
3. In Google Workspace Admin Console (**Security -> Access and data control -> API controls -> Domain-wide Delegation**), add the Service Account's **Unique ID (Client ID)** with **only** the read-only scope:
   - `https://www.googleapis.com/auth/gmail.readonly`
4. Configure a dedicated phishing reporting alias/mailbox (for example `phish@example.com`) or specific label IDs (`config.label_ids: ["INBOX"]` or custom phishing label ID) so access is scoped cleanly to reported mail.

```bash
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors" \
  -H "X-API-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Google Workspace Phish Mailbox",
    "connector_type": "gmail",
    "read_only": true,
    "config": {
      "mailbox": "phish@example.com",
      "label_ids": ["INBOX"]
    },
    "credentials": {
      "service_account_json": {
        "client_email": "sentinel-phish-reader@project.iam.gserviceaccount.com",
        "private_key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
      }
    }
  }'
```

## Option 2: Per-Mailbox OAuth Refresh Token (Small Teams)

If Domain-Wide Delegation is unavailable, obtain an OAuth 2.0 `refresh_token` restricted to `https://www.googleapis.com/auth/gmail.readonly` and pass `client_id`, `client_secret`, and `refresh_token` in `credentials`.

## Verification & Incremental Sync

```bash
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors/$CONNECTOR_ID/test" \
  -H "X-API-Key: $ADMIN_API_KEY"

curl -sS -X POST "https://sentinel.example.com/api/v1/connectors/$CONNECTOR_ID/sync" \
  -H "X-API-Key: $ADMIN_API_KEY"
```

SENTINEL stores the Gmail `historyId` cursor after each successful sync so subsequent runs fetch only `historyTypes=messageAdded` records, and automatically recovers if Google expires an old `historyId` (`HTTP 404`) without duplicating already-ingested investigations.
