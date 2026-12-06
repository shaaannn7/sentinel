# SIEM Ingestion & SOAR Playbook Guide

SENTINEL exposes read-only SIEM export feeds (`STIX 2.1`, `ArcSight CEF`, and `Splunk / Microsoft Sentinel JSON-Lines`) and signed HMAC-SHA256 webhooks to orchestrate automated SOC response playbooks.

---

## 1. SIEM Collector Endpoints

Both endpoints enforce tenant isolation (`TenantRepository`) and require `investigations:read` (`viewer` or higher):

| Endpoint | Formats (`?format=`) | Content-Type | Use Case |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/investigations/{id}/export` | `stix`, `cef`, `jsonl` | `application/stix+json`, `text/plain`, `application/x-ndjson` | Single-incident indicator extraction and deep forensics |
| `GET /api/v1/siem/events?since=<ISO-8601>&limit=100` | `stix`, `cef`, `jsonl` | `application/stix+json`, `text/plain`, `application/x-ndjson` | Incremental SIEM polling (Splunk scripted input, Sentinel Logic App, TAXII bridge) |

### Data Hygiene

- Raw email bodies (`plain_body` / `html_body`) are **never** emitted in STIX 2.1, CEF, or JSONL exports.
- CEF headers (`\`, `|`) and extensions (`\`, `=`, newlines) are strictly escaped so hostile email headers cannot inject forged fields or split log events.
- JSONL emits `TimeGenerated`, `sourcetype` (`sentinel:investigation` / `sentinel:indicator`), `verdict`, `risk_score`, `model_version`, `score_version`, and defanged IOCs directly consumable by Splunk HEC and Azure Monitor Data Collection Rules.

---

## 2. Reference SOAR Playbook: Phishing Triage & Containment (Shuffle / Splunk SOAR / Sentinel)

```
SENTINEL Webhook (POST investigation.completed)
   │
   ▼
[1. Verify X-Sentinel-Signature HMAC-SHA256 + timestamp <= 300s]
   │
   ├── verdict == "benign" OR risk_score < 50
   │      └──▶ Log telemetry to SIEM (JSONL) & close quietly
   │
   ├── verdict == "suspicious" (50 <= risk_score < 75)
   │      ├──▶ Fetch IOCs via GET /api/v1/investigations/{id}/export?format=stix
   │      ├──▶ Open Tier-1 triage Jira / ServiceNow ticket
   │      └──▶ Post defanged alert card to SOC Slack / Teams channel
   │
   └── verdict == "malicious" AND risk_score >= 75
          ├──▶ Fetch STIX 2.1 bundle -> push defanged URL/domain/hash watchlists to SIEM & firewall
          ├──▶ Create Priority-1 Jira / ServiceNow incident with top-3 defanged evidence + UI link
          ├──▶ Request human SOC analyst approval before mailbox soft-delete / user session revoke
          └──▶ Record final disposition back to SENTINEL:
               POST /api/v1/investigations/{id}/feedback {"label": "correct" | "false_positive"}
```

### Example Playbook Workflow Configuration (Shuffle / Webhook Trigger)

1. **Trigger:** HTTP Webhook listener configured in SENTINEL via `POST /api/v1/integrations` (`integration_type: "webhook"`, `rules: {"verdicts": ["suspicious", "malicious"], "min_risk_score": 50}`).
2. **Signature Check Step (Python action):** Verify `X-Sentinel-Signature` using `verify_sentinel_signature` from [webhooks.md](file:///home/shan/Downloads/Projects/sentinel/docs/integrations/webhooks.md) before parsing `investigation`.
3. **STIX Enrichment Step:**
   ```bash
   curl -fsS -H "X-API-Key: $SENTINEL_READ_KEY" \
     "$SENTINEL_BASE_URL/api/v1/investigations/$INV_ID/export?format=stix"
   ```
4. **Watchlist / Firewall Sync:** Iterate `objects[]` where `type == "indicator"`, extract `pattern` and `x_sentinel_defanged_value`, and push approved IOCs (`x_sentinel_verdict == "malicious"`) into your SIEM watchlist / EDR blocklist.
5. **Human-in-the-Loop Mailbox Quarantine & Feedback Closeout:** Require explicit analyst confirmation before quarantining recipient mailboxes in M365/Gmail, then send disposition (`correct`, `false_positive`, or `false_negative`) to `POST /api/v1/investigations/{id}/feedback` to build ground-truth retraining labels.
