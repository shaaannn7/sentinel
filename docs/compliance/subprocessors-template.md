# Subprocessors Registry (Template)

> **DRAFT — FOR LEGAL COUNSEL REVIEW.** SENTINEL is open-source software that transmits zero telemetry home. Actual subprocessors depend entirely on how an operator chooses to host and configure integrations.

## Customer-Selected Infrastructure & Optional Integrations

| Component / Vendor | Role | Default Status in SENTINEL | Data Egress Control |
| --- | --- | --- | --- |
| **Customer Cloud / Kubernetes / Docker Host** | Compute, PostgreSQL storage, Redis broker, encrypted object storage | Operator-managed | Self-hosted within Customer VPC/cluster |
| **Customer Identity Provider (OIDC)** | Federated single sign-on (`/api/v1/auth/oidc/*`) | Disabled unless configured | Standard OIDC auth claims only |
| **Microsoft 365 Graph (`graph.microsoft.com`)** | Read-only inbound mail connector (`Mail.Read`) | Disabled (`CONNECTORS_ENABLED=false`) | Polls authorized tenant mailboxes when enabled |
| **Google Workspace Gmail (`gmail.googleapis.com`)** | Read-only inbound mail connector (`gmail.readonly`) | Disabled (`CONNECTORS_ENABLED=false`) | Polls authorized mailboxes when enabled |
| **Customer Threat Intel / Geolocation APIs** | Optional external reputation lookups | `THREAT_INTEL_PROVIDER=mock` / `GEOLOCATION_PROVIDER=mock` | Filtered by SSRF guards; sends indicator strings on request |
| **Customer OpenAI-Compatible LLM Provider** | Optional evidence-only AI enrichment | Disabled (`allow_third_party_ai=false`) | Requires tenant admin opt-in; prompts contain sanitized evidence summaries |
| **Customer Outbound Endpoints (Slack, Teams, Jira, ServiceNow, Webhook)** | Incident alerts and ticket creation | Disabled (`OUTBOUND_INTEGRATIONS_ENABLED=false`) | Controlled by routing rules; defanged IOCs without raw email bodies |
