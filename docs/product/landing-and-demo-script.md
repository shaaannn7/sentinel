# Landing Page Messaging & 90-Second Product Demo Script

> Every statement in this copy maps directly to code-verified capabilities in `SENTINEL` (`README.md`, `docs/implementation-progress.md`, `docs/evaluation/README.md`).

---

## Landing Page Copy

### Hero
- **Headline:** *Explainable phishing forensics—with deterministic evidence in charge.*
- **Subheadline:** Inspect `.eml` and `.msg` threats across CLI, FastAPI, RQ workers, and Next.js Web Console. Every verdict traces to concrete evidence records, transparent rules, and read-only connectors—self-hosted on MIT-licensed open source.
- **Primary CTAs:** `Run 60-Second CLI Quick Start` · `Deploy with Docker Compose` · `Read Security & Eval Benchmarks`

### Value Pillars (Verified Only)
1. **Authoritative Deterministic Scoring, Advisory AI:** Every finding cites an extracted evidence record (`evidence_refs`), rule ID, weight, and rationale (`apps/api/app/services/scoring/rules.py`). Integrity-pinned `.skops` ML and opt-in LLM enrichment advise analysts without overriding deterministic verdicts (`Organization.allow_third_party_ai=false` by default).
2. **Read-Only & Non-Destructive by Design:** Microsoft 365 Graph (`Mail.Read`), Gmail (`gmail.readonly`), TLS IMAP (`BODY.PEEK[]`), and phishing intake connectors enforce `read_only=true`. SENTINEL never deletes, moves, or auto-quarantines mailbox mail, and parses messages inside an offline network-blocked context.
3. **Enterprise Plumbing Included Under MIT:** Multi-tenant `TenantRepository` + PostgreSQL RLS, 4-tier RBAC, OIDC SSO, TOTP MFA, HttpOnly/CSRF cookies, AES-256-GCM envelope secrets, Slack/Teams/HMAC Webhooks, Jira/ServiceNow ticketing, STIX/CEF/JSONL export, Prometheus `/metrics`, and OpenTelemetry tracing.

### Explicit What SENTINEL Is Not
- Not an inline SMTP mail transfer agent (MTA) or pre-delivery blocking appliance.
- Not a dynamic binary/sandbox detonation farm for executables.

---

## 90-Second Demo Script (Storyboard & Observed Commands)

| Window | Action on Screen | Narration & Evidence Shown |
| --- | --- | --- |
| **0:00 – 0:15** | Terminal: run `./sentinel --no-banner analyze apps/api/app/tests/fixtures/phishing-like.eml` | Show immediate offline analysis (`MALICIOUS`, `56/100`, `6` findings including `AUTH-SPF-FAIL`, `AUTH-DMARC-FAIL`, `DOM-LOOKALIKE`, `CNT-CREDENTIALS`) in local SQLite without sending mail anywhere. |
| **0:15 – 0:40** | Switch to Next.js Web Console (`/login` -> `/inbox` & `/investigations`), upload `.eml` | Highlight HttpOnly session auth, live SSE status progression (`queued -> parsing -> analyzing -> completed`), and defanged `<iframe sandbox="">` email preview preventing script execution or link clicks. |
| **0:40 – 1:05** | Open investigation detail tabs (`Breakdown`, `Graph`, `AI`) | Show interactive `@xyflow/react` relationship graph (`<=60` nodes), deterministic `rule_breakdown` points vs advisory Brain ML score, and explicit tenant `allow_third_party_ai=false` egress guard (`403` unless opted in). |
| **1:05 – 1:30** | Trigger analyst feedback, export STIX/CEF/JSONL bundle, open `/admin` & `/metrics` | Show analyst `false_positive`/`correct` label captured for drift monitoring (`/brain`), audit log entry with `request_id`/`tenant_id`, webhook/ticket delivery history, and Prometheus `/metrics` series. |
