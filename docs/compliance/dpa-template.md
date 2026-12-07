# Data Processing Addendum (Template)

> **DRAFT — FOR LEGAL COUNSEL REVIEW.** This template provides initial technical and structural terms for SENTINEL deployments and must be reviewed, customized, and executed by qualified legal counsel before customer adoption.

## 1. Scope & Deployment Model

- **Self-Hosted Deployments:** When Customer deploys SENTINEL inside Customer's own AWS, GCP, Azure, or on-premises infrastructure, Customer retains sole control over infrastructure, storage, encryption keys (`CREDENTIALS_MASTER_KEY`), and data residency. Project maintainers do not host, access, or process Customer email artifacts unless a separate support engagement is agreed in writing.
- **Purpose of Processing:** Automated phishing/threat inspection, header/indicator extraction, and analyst triage workflows configured strictly by Customer administrators.

## 2. Categories of Data Processed

| Category | Fields / Artifacts | Minimization Controls |
| --- | --- | --- |
| **Email Metadata & Content** | Subject, sender/recipient headers, MIME structure, extracted IOCs, and optionally raw `.eml` bytes | Controlled via `STORE_RAW_EMAIL` and `Organization.store_raw_email` (can be disabled to persist SHA-256 hashes & structured findings only) |
| **Account & Session Metadata** | User email, display name, RBAC role, hashed passwords/API keys, TOTP factor state, OIDC subject identifiers | Passwords salted/`scrypt`, API keys salted SHA-256, logs redact secrets & raw email bodies |
| **Operational Audit Logs** | Request IDs, tenant IDs, actor identifiers, action types, resource IDs, sanitized detail summaries | Retention and tenant offboarding supported via `POST /api/v1/tenant/purge-expired`, `python -m app.cli purge-expired`, and `DELETE /api/v1/tenant` |

## 3. Security Measures

Processor / Operator shall maintain technical safeguards aligned with [Security Architecture Overview](security-overview.md), including:
- Tenant-isolated access control (`TenantRepository`, RBAC, PostgreSQL RLS)
- Encryption at rest for connector/webhook secrets (`AES-256-GCM` per-tenant DEKs) and TLS in transit
- Read-only mail ingestion scopes and explicit per-tenant opt-in (`allow_third_party_ai=false` default) before any external LLM transmission

## 4. Data Retention, Deletion & Breach Notification

- **Retention:** Customer configures per-tenant retention windows (`retention_days`), enforced manually or via scheduled `run_retention_purge_job` sweeps.
- **Offboarding:** Full tenant deletion (`DELETE /api/v1/tenant`) deletes investigation rows, artifacts, keys, users, connectors, and stored object files.
- **Incident Notification:** Follow the escalation and evidence-preservation process documented in [Security Incident Runbook](../operations/runbooks/security-incident.md) without unreasonable delay upon confirming a security incident affecting covered personal data.
