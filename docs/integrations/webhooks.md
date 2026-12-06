# Outbound Webhooks, Slack, and Microsoft Teams Notifications

SENTINEL dispatches real-time, defanged security alerts and HMAC-SHA256 signed JSON webhooks for completed investigations. All integrations are feature-flagged (`OUTBOUND_INTEGRATIONS_ENABLED=false` by default) and store destination credentials encrypted at rest using the tenant AES-256-GCM envelope key (`CREDENTIALS_MASTER_KEY`).

---

## 1. Security Invariants

1. **No raw email bodies:** Slack Block Kit alerts, Teams Adaptive Cards, and webhook payloads never include `plain_body` or `html_body`.
2. **Defanged indicators and URLs:** Malicious/untrusted URLs (`https://` -> `hxxps://`), domains (`paypa1-example[.]test`), IPs (`192[.]0[.]2[.]10`), and email addresses (`alice[@]paypa1-example[.]test`) are defanged before rendering so chat and ticketing clients never create live clickable phishing links.
3. **Clickable deep link limited to SENTINEL UI:** Only `{UI_BASE_URL}/investigations/{investigation_id}` is rendered as a clickable link.
4. **Routing rules (`rules` JSON):** Filter alerts per integration using:
   - `verdicts`: e.g. `["malicious", "suspicious"]`
   - `min_risk_score`: e.g. `60.0`
   - `connector_ids`: optional list of mail connector IDs (`ingested_messages.connector_id`)
   - `mailboxes`: optional list of protected mailbox addresses matched case-insensitively against connector configs and message `To`/`Delivered-To` headers

---

## 2. Signed Webhook Schema (`schema_version: "1.0"`)

Every webhook request includes:

- `Content-Type: application/json`
- `X-Sentinel-Schema-Version: 1.0`
- `X-Sentinel-Event`: `investigation.completed` | `investigation.manual_dispatch` | `outbound.test`
- `X-Sentinel-Delivery-Id`: UUID matching `outbound_delivery_logs.id`
- `X-Sentinel-Signature`: `t=<unix_timestamp>,v1=<hex_hmac_sha256>`

### Published JSON Schema (`schema_version = "1.0"`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "SentinelWebhookPayloadV1",
  "type": "object",
  "required": ["schema_version", "event_type", "delivery_id", "sent_at", "tenant_id", "investigation"],
  "properties": {
    "schema_version": { "const": "1.0" },
    "event_type": { "type": "string" },
    "delivery_id": { "type": "string", "format": "uuid" },
    "sent_at": { "type": "string", "format": "date-time" },
    "tenant_id": { "type": "string" },
    "investigation": {
      "type": "object",
      "required": [
        "id", "external_id", "status", "verdict", "risk_score", "confidence",
        "confidence_level", "score_version", "subject_defanged", "sender_defanged",
        "investigation_url", "evidence_top3", "indicators_defanged"
      ],
      "properties": {
        "id": { "type": "string" },
        "external_id": { "type": "string" },
        "status": { "type": "string" },
        "verdict": { "type": "string" },
        "risk_score": { "type": "number", "minimum": 0, "maximum": 100 },
        "confidence": { "type": "number", "minimum": 0, "maximum": 100 },
        "confidence_level": { "type": "string" },
        "score_version": { "type": "string" },
        "model_version": { "type": ["string", "null"] },
        "subject_defanged": { "type": "string" },
        "sender_defanged": { "type": "string" },
        "investigation_url": { "type": "string" },
        "evidence_top3": {
          "type": "array",
          "maxItems": 3,
          "items": {
            "type": "object",
            "required": ["type", "source", "value", "description"],
            "properties": {
              "type": { "type": "string" },
              "source": { "type": "string" },
              "value": { "type": "string" },
              "description": { "type": "string" }
            }
          }
        },
        "indicators_defanged": {
          "type": "array",
          "items": {
            "type": "object",
            "required": ["type", "value", "threat_verdict", "reputation_score"]
          }
        }
      }
    }
  }
}
```

---

## 3. Verifying Webhook Signatures (Python Example)

SENTINEL computes the HMAC-SHA256 signature over `f"{timestamp}.{raw_body}"` encoded as UTF-8 bytes:

```python
import hashlib
import hmac
import time


def verify_sentinel_signature(
    signing_secret: str,
    raw_body: bytes,
    signature_header: str,
    *,
    max_skew_seconds: int = 300,
) -> bool:
    parts = dict(item.split("=", 1) for item in signature_header.split(",") if "=" in item)
    ts_str = parts.get("t", "")
    provided_sig = parts.get("v1", "")
    if not ts_str.isdigit() or not provided_sig:
        return False

    ts = int(ts_str)
    if abs(int(time.time()) - ts) > max_skew_seconds:
        return False

    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected_sig = hmac.new(
        signing_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected_sig, provided_sig)
```

---

## 4. API Endpoints

- `POST /api/v1/integrations` (`integrations:manage`) — create Slack, Teams, Webhook, Jira, or ServiceNow integration (`credentials` sealed with AES-256-GCM; response exposes `credentials_masked` only).
- `GET /api/v1/integrations` (`integrations:read`) — list tenant integrations.
- `GET /api/v1/integrations/{id}` (`integrations:read`) — fetch integration details.
- `PATCH /api/v1/integrations/{id}` (`integrations:manage`) — update rules, config, or credentials.
- `DELETE /api/v1/integrations/{id}` (`integrations:manage`) — remove integration.
- `POST /api/v1/integrations/{id}/test` (`integrations:manage`) — send synthetic defanged probe and record delivery log.
- `GET /api/v1/integrations/{id}/deliveries` (`integrations:read`) — inspect delivery logs (`attempt_count`, `http_status`, `payload_digest`, `error_summary`).
- `POST /api/v1/investigations/{id}/dispatch` (`integrations:manage`) — trigger rule-evaluated (or `ignore_rules=true`) delivery for an investigation.
