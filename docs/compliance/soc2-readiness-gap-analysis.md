# SOC 2 Readiness Gap Analysis

> **Important Disclosure:** SENTINEL has **not** undergone a third-party SOC 2 Type I or Type II examination and holds **no** AICPA SOC 2 certification or attestation. This document maps technical controls currently present in the codebase against Trust Services Criteria and candidly lists organizational and operational gaps an adopting organization must close before an audit.

---

## Summary Control Alignment Matrix

| Trust Services Criterion | Implemented Codebase Controls | Remaining Audit / Operational Gaps |
| --- | --- | --- |
| **CC6.1–CC6.3 Logical Access & Auth** | Fail-closed `AUTH_ENFORCE=true`, 4-tier RBAC (`viewer`/`analyst`/`admin`/`owner`), salted SHA-256 API keys, `scrypt` passwords, brute-force lockout, RFC 6238 TOTP MFA, OIDC SSO, HttpOnly/CSRF cookies, PostgreSQL RLS + `TenantRepository` | Enterprise IdP SCIM auto-deprovisioning upon employee offboarding; formal quarterly access-review sign-offs and evidence retention workflows in compliance tooling |
| **CC6.6–CC6.7 Transmission & Boundary Security** | CSP/frame headers, `<iframe sandbox="">` email preview, SSRF private/metadata IP blocklists, `offline_parsing_sandbox`, Kubernetes `NetworkPolicy` isolation, internal-only DB/Redis in Compose prod | Automated WAF/DDoS edge policies, mTLS / service mesh enforcement between internal pods, and external Ingress TLS certificate automation (cert-manager) documented per cluster |
| **CC6.8 Malware & Input Protection** | Pre-parse byte/MIME/part bounds, ZIP/GZIP bomb ratio guards without payload extraction, `.skops` SHA-256 + optional HMAC verification (no pickle), dependency hash locking & `pip-audit`/`npm audit` | Signed Sigstore/cosign image verification admission policy (Kyverno/OPA) in cluster; formal vulnerability SLA tracking & remediation ticketing workflow |
| **CC7.1–CC7.3 Monitoring, Logging & Incident Response** | Redacted JSON logs with `request_id`/`tenant_id`/`job_id`/`trace_id`, Prometheus `/metrics`, OTel tracing, Grafana dashboard & alert rules, append-only `AuditLog`, Top-5 incident & operational runbooks | External immutable WORM log forwarding (e.g., S3 Object Lock / SIEM retention pipeline), live PagerDuty/Opsgenie on-call escalation testing, tabletop incident exercises |
| **CC8.1 Change Management** | Git branch protections (configured per repository settings), CI gates (`ruff`, `mypy`, `pytest`, `npm lint/type-check/vitest`, Playwright E2E, OpenAPI check, `helm lint`), Alembic pre-upgrade Job, backup/restore script | Formal peer-review & CAB approval evidence export, automated staging smoke promotions before production Helm upgrades |
| **C1 Confidentiality & Data Disposal** | AES-256-GCM per-tenant DEKs (`CREDENTIALS_MASTER_KEY`), `store_raw_email` toggle, `retention_days` purge (`POST /tenant/purge-expired` & `run_retention_purge_job`), owner-only `DELETE /tenant`, secret redaction filter | Hardware HSM / cloud KMS automatic KEK rotation schedule instead of manual env `CREDENTIALS_MASTER_KEY` rotation; customer-verified media sanitization attestations |

## Recommended Pre-Audit Roadmap (If Pursuing Managed Hosting)

1. Ship container JSON logs and `AuditLog` exports to immutable centralized storage with documented retention (typically 12+ months for SOC 2 Type II observation).
2. Engage an accredited penetration testing firm using [Penetration Test Preparation Pack](pentest-prep-pack.md) and remediate Critical/High findings.
3. Adopt formal written Information Security Policies, Vendor Management reviews, Personnel Onboarding/Offboarding checklists, and Business Continuity / Disaster Recovery tabletop exercises using `scripts/backup_restore.sh`.
