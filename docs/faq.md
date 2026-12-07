# Frequently Asked Questions

## Does SENTINEL quarantine, move, or delete messages in user mailboxes?
No. All mail ingestion paths (Microsoft 365 Graph, Google Workspace Gmail, IMAP, and phishing intake forwarding) operate strictly read-only (`read_only=true`). Remediation actions belong in external mail gateways or SOAR playbooks after analyst review.

## Does SENTINEL visit extracted URLs or execute email attachments?
No. SENTINEL performs bounded static/structural inspection (`parse_email` inside `offline_parsing_sandbox`, ZIP/GZIP ratio inspection without writing or executing payloads, and SSRF-filtered indicator enrichment on public hosts only when enrichment is requested).

## Is external AI/LLM enrichment enabled by default?
No. Third-party AI egress is governed by `Organization.allow_third_party_ai`, which defaults to `false` across tenants and returns `403` (`blocked_by_policy`) unless an admin explicitly opts in via `/admin` or `PATCH /api/v1/tenant/settings`. Deterministic verdicts never require an LLM.

## Can I run SENTINEL on SQLite vs PostgreSQL?
Yes. Local single-user evaluation (`./sentinel` or FastAPI dev) supports SQLite out of the box. Production multi-replica deployments require PostgreSQL (with Alembic migrations and row-level tenant isolation) plus Redis for durable RQ background workers.

## How are connector and webhook credentials stored?
Secrets are encrypted before database persistence using AES-256-GCM envelope encryption (`CREDENTIALS_MASTER_KEY` wrapping per-tenant DEKs in `tenant_encryption_keys`) and are masked/redacted in API responses and JSON logs.

## How does retention cleanup work?
Organizations can configure `retention_days` in tenant settings. Retention cleanup is triggered on demand (`POST /api/v1/tenant/purge-expired`), via worker task (`run_retention_purge_job`), or via CLI (`python -m app.cli purge-expired`), deleting expired investigation rows and stored artifacts and recording audit logs.

## What license is SENTINEL released under?
SENTINEL is licensed under the MIT License (`LICENSE`). Review [docs/evaluation/README.md](evaluation/README.md) and [docs/security/threat-model.md](security/threat-model.md) before production deployment.
