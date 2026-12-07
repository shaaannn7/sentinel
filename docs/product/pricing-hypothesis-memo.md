# Pricing Hypothesis Memo

> **HYPOTHESIS ONLY — UNVALIDATED PRICING CONCEPTS FOR CUSTOMER DISCOVERY.** No commercial tiers, SLAs, or prices documented here have been validated with paying customers or offered for sale. Use this memo strictly to frame pricing hypotheses during discovery interviews (`customer-discovery-guide.md`).

---

## Strategic Anchor

SENTINEL's core engine, FastAPI backend, RQ workers, read-only connectors, Next.js console, and Helm chart are released under the **MIT License** (`LICENSE`). Any sustainable monetization must come from operational value **above** the open-source self-hosted codebase—never from removing basic security hygiene controls (RBAC, audit logs, TLS/CSP, or rate limiting already shipped in open source).

## Candidate Commercial Hypotheses to Test

| Concept Tier | Packaging Hypothesis | Target Buyer Value Hypothesis | Open Risk to Validate |
| --- | --- | --- | --- |
| **Self-Hosted Open Core (`MIT`)** | Free self-hosted CLI, FastAPI, Worker, Web Console, Helm chart | Zero procurement friction for small security teams and detection researchers | Does MIT completeness cannibalize paid tiers unless managed ops/integrations justify cost? |
| **Enterprise Support & Compliance Pack** | Annual per-deployment support hypothesis (SLA engineering guidance, curated deterministic rule feeds, signed release artifacts, compliance evidence automation) | Teams bound by internal vendor-support mandates or enterprise compliance questionnaires | Will security teams pay purely for SLAs + rule feed curation vs managed hosting? |
| **Managed Single-Tenant Cloud / Hybrid** | Usage- or mailbox-band hypothesis hosted in dedicated cloud tenant VPC (Zero-touch DB/Redis/KMS/SOC 2 operations once audited) | Lean SOCs lacking Kubernetes engineers to operate Postgres, Redis, and KMS rotation | Requires completed SOC 2 Type II audit, HA multi-region ops, and subprocessor execution first |

## Key Questions to Resolve Before Publishing Pricing
1. Does buyer willingness to pay track **investigation volume**, **monitored mailboxes**, or **flat per-organization support**?
2. Which compliance milestone (SOC 2 Type II, Cloud KMS integration, SCIM auto-deprovisioning) is a hard prerequisite for budget approval?
