# Ticketing Integrations (Jira & ServiceNow)

SENTINEL integrates with **Jira** (`/rest/api/3/issue`) and **ServiceNow** (`/api/now/table/{table}`) to create and idempotently update security incidents from email investigations.

---

## 1. Security & Data-Minimization Guarantees

- **Encrypted credentials:** `api_token`, `password`, or `access_token` are stored encrypted via AES-256-GCM under the tenant DEK and masked in API responses.
- **No raw email bodies:** Ticket descriptions include verdict, bounded risk score (`0..100`), confidence, defanged sender/subject, top 3 defanged evidence items, defanged IOCs, and the SENTINEL investigation URL.
- **SSRF protection:** `config.base_url` requires HTTPS and blocks private/metadata IP ranges (unless local HTTP test mode is explicitly enabled).
- **Idempotent updates:** SENTINEL records the remote issue key (`SEC-42`) or ServiceNow `sys_id` in `outbound_delivery_logs.external_reference`. Re-dispatching the same investigation calls `PUT /rest/api/3/issue/{key}` or `PATCH /api/now/table/{table}/{sys_id}` instead of creating duplicate tickets.

---

## 2. Jira Configuration Example

```json
{
  "name": "SOC Jira Cloud",
  "integration_type": "jira",
  "rules": {
    "verdicts": ["malicious", "suspicious"],
    "min_risk_score": 60
  },
  "config": {
    "base_url": "https://company.atlassian.net",
    "project_key": "SEC",
    "issue_type": "Security",
    "description_format": "adf",
    "field_mapping": {
      "verdict": "customfield_10042",
      "risk_score": "customfield_10043",
      "investigation_url": "customfield_10044",
      "priority_map": {
        "malicious": "Highest",
        "suspicious": "High",
        "benign": "Low"
      },
      "static_fields": {
        "components": [{ "name": "Phishing Response" }]
      }
    }
  },
  "credentials": {
    "email": "soc-bot@company.example",
    "api_token": "jira-api-token-value"
  }
}
```

---

## 3. ServiceNow Configuration Example

```json
{
  "name": "Enterprise ServiceNow SOC",
  "integration_type": "servicenow",
  "rules": {
    "verdicts": ["malicious"]
  },
  "config": {
    "base_url": "https://instance.service-now.com",
    "table": "incident",
    "field_mapping": {
      "verdict": "u_sentinel_verdict",
      "risk_score": "u_risk_score",
      "investigation_url": "u_investigation_link",
      "urgency_map": {
        "malicious": "1",
        "suspicious": "2",
        "benign": "3"
      },
      "static_fields": {
        "assignment_group": "SOC Tier 1",
        "category": "Security"
      }
    }
  },
  "credentials": {
    "username": "sentinel_api",
    "password": "servicenow-password-value"
  }
}
```
