# Setup Guide: 5b Microsoft 365 Graph API Connector

SENTINEL integrates with Microsoft 365 via the Microsoft Graph API using **least-privilege, read-only application permissions** (`Mail.Read`) scoped to a dedicated shared mailbox or "Reported Phishing" folder, delta queries (`@odata.deltaLink`), automatic `429 Retry-After` backoff, and change-notification webhook subscriptions.

## 1. Register an Entra ID (Azure AD) Application

1. In the Microsoft Entra admin center, open **App registrations -> New registration** (`SENTINEL Mail Ingestion`).
2. Record the **Application (client) ID** (`client_id`) and **Directory (tenant) ID** (`azure_tenant_id`).
3. Under **Certificates & secrets**, create a client secret (`client_secret`) or use certificate credentials managed outside source control.
4. Under **API permissions -> Add a permission -> Microsoft Graph -> Application permissions**, add **only** `Mail.Read`. Do **not** grant `Mail.ReadWrite` or `Mail.Send`; SENTINEL Phase 5 connectors are strictly read-only.
5. Grant admin consent cleanly for the tenant.

## 2. Scope Access to a Single Shared Phishing Mailbox (Recommended)

Do not allow tenant-wide mailbox reads when only a phishing reporting mailbox is needed. Scope the Entra app via Exchange Online RBAC for Applications (or `New-ApplicationAccessPolicy`):

```powershell
Connect-ExchangeOnline
New-ServicePrincipal -AppId "<CLIENT_ID>" -ObjectId "<ENTERPRISE_APP_OBJECT_ID>"
New-ManagementScope -Name "SENTINEL-Phish-Mailbox" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'phish@example.com'"
New-ApplicationAccessPolicy -AppId "<CLIENT_ID>" -PolicyScopeGroupId "phish@example.com" -AccessRight RestrictAccess -Description "Restrict SENTINEL to dedicated phishing mailbox"
```

## 3. Configure & Test in SENTINEL

```bash
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors" \
  -H "X-API-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "M365 Shared Phish Mailbox",
    "connector_type": "m365",
    "read_only": true,
    "config": {
      "azure_tenant_id": "<AZURE_TENANT_ID>",
      "mailbox": "phish@example.com",
      "folder": "inbox"
    },
    "credentials": {
      "client_id": "<CLIENT_ID>",
      "client_secret": "<CLIENT_SECRET>"
    }
  }'

# Verify read-only folder probe cleanly:
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors/$CONNECTOR_ID/test" \
  -H "X-API-Key: $ADMIN_API_KEY"

# Trigger incremental delta poll:
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors/$CONNECTOR_ID/sync" \
  -H "X-API-Key: $ADMIN_API_KEY"
```

## 4. Webhook Subscriptions & Renewal

To trigger immediate delta sync on newly reported mail, call:

```bash
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors/$CONNECTOR_ID/subscription" \
  -H "X-API-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"notification_url": "https://sentinel.example.com/api/v1/ingestion/m365/webhook", "ttl_minutes": 1440}'
```

Microsoft Graph performs an HTTPS handshake (`?validationToken=...`) against `POST /api/v1/ingestion/m365/webhook` and includes a per-connector envelope-encrypted `clientState` verified in constant time on every webhook delivery. Re-run `POST /api/v1/connectors/$CONNECTOR_ID/subscription` on your scheduler before the 3-day Graph mailbox subscription limit expires.
