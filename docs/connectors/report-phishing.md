# Setup Guide: 5a "Report Phishing" Intake Connector

SENTINEL provides a dedicated "Report Phishing" HTTP intake endpoint (`POST /api/v1/ingestion/report-phishing`) that accepts forwarded messages (`.eml` / `message/rfc822` wrappers, inline forwards, or direct `.eml` uploads), deduplicates by `Message-ID` and SHA-256 content hash, queues forensic analysis, and returns a fixed, injection-safe acknowledgment reply.

## 1. Prerequisites

1. Generate and configure a 32-byte envelope master key (`CREDENTIALS_MASTER_KEY`):
   ```bash
   openssl rand -hex 32
   ```
2. Set environment variables cleanly outside source control:
   ```bash
   export CONNECTORS_ENABLED=true
   export CREDENTIALS_MASTER_KEY=<64-char-hex-or-base64url-32-byte-key>
   ```

## 2. Create a Phishing Intake Connector

```bash
curl -sS -X POST "https://sentinel.example.com/api/v1/connectors" \
  -H "X-API-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "SOC Phish Intake",
    "connector_type": "phishing_intake",
    "read_only": true,
    "config": {"intake_address": "phish@example.com"},
    "credentials": {
      "intake_token": "<random-shared-intake-token>",
      "webhook_secret": "<random-hmac-sha256-secret>"
    }
  }'
```

Store the returned connector `id` cleanly; SENTINEL encrypts secrets with your tenant AES-256-GCM DEK and exposes only masked tails (`credentials_masked`).

## 3. Connect Your Mail Relay or Client Button

### Option A: Mail Relay / SMTP Pipe (Postfix, SendGrid, Mailgun, SES)
Pipe the inbound RFC 5322 message for `phish@example.com` directly to `POST /api/v1/ingestion/report-phishing`:
```bash
SIG="sha256=$(openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex reported.eml | awk '{print $NF}')"
curl -sS -X POST "https://sentinel.example.com/api/v1/ingestion/report-phishing" \
  -H "Content-Type: message/rfc822" \
  -H "X-Sentinel-Connector-Id: $CONNECTOR_ID" \
  -H "X-Sentinel-Signature: $SIG" \
  --data-binary @reported.eml
```

### Option B: Microsoft Outlook / Thunderbird / Custom Report Button
- Configure an add-in or client macro to export the selected message as **Forward as Attachment (`message/rfc822`)** or `raw .eml` and POST it either via your user/service `X-API-Key` (`analyst` role) or through an internal relay signing requests with `X-Sentinel-Signature`.
- **Important:** When forwarding from Outlook/Gmail manually, forwarding **As Attachment (`.eml` / `message/rfc822`)** preserves `Authentication-Results`, `Received`, and `DKIM-Signature` headers completely. Inline text forwards are still extracted and analyzed cleanly with original sender/subject/URL metadata intact.

## 4. Safe Reporter Acknowledgment

The endpoint returns an injection-safe `acknowledgment` block (`recipient`, `subject`, `body`) citing only SENTINEL's external ID and current status/verdict—never untrusted message subjects, bodies, or URLs—so automated auto-replies cannot bounce attacker HTML or phishing links back to reporters.
