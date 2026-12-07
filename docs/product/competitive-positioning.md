# Competitive Positioning (Candid Technical Trade-Offs)

This document compares SENTINEL (`main`) honestly against three common alternatives in enterprise email security operations.

---

## Side-by-Side Comparison

| Dimension | SENTINEL (Self-Hosted MIT) | Hosted SEGs (e.g., Proofpoint, Mimecast) | API ICES Platforms (e.g., Abnormal, Material) | Custom SOAR Playbooks (e.g., Tines, Splunk SOAR) |
| --- | --- | --- | --- | --- |
| **Deployment Point** | Sidecar forensic API, worker & console (`read_only=true`) | Inline SMTP gateway / MX rewrite | M365 / Google Workspace OAuth API (often read+remediate) | Workflow glue orchestrating external scanners |
| **Verdict Transparency** | Full source code + `rule_id` + `evidence_refs` on every finding | Proprietary black-box scores & threat feeds | Proprietary ML behavioral graph & risk scores | Depends on underlying scanner plugins |
| **Data Residency & AI Egress** | Customer VPC/on-prem; `allow_third_party_ai=false` by default | Vendor SaaS cloud retention | Vendor SaaS cloud graph processing | Operator-managed host, sends indicators/bodies to SaaS APIs |
| **Pre-Delivery Mail Blocking** | **No** (out of scope by design) | **Yes** (core strength) | **Yes** (post-delivery / inline auto-quarantine) | Only if wired to mailbox remediation APIs |
| **Dynamic Malware Detonation** | **No** (bounded static & zip-ratio inspection only) | Optional commercial sandbox attachment detonation | Vendor attachment analysis | Requires external Cuckoo/VirusTotal/sandbox integration |
| **Vendor Lock-In & Licensing** | Zero lock-in (`MIT`), STIX 2.1 / CEF / JSONL open exports | Multi-year enterprise contracts | Annual per-mailbox SaaS contracts | Per-workflow / seat SOAR licensing |

## Where SENTINEL Is Stronger
1. **Explainable Auditability:** Regulated SOC teams, DFIR analysts, and detection engineers get line-level attribution (`rule_id`, `evidence_refs`, exact weights, and `score_breakdown`) across CLI, API, and UI rather than opaque vendor verdicts.
2. **Zero-Egress Sidecar Safety:** Works behind strict air-gapped or private-VPC mandates where uploading sensitive internal emails to external AI/cloud SEGs is prohibited (`allow_third_party_ai=false`, local `.skops` ML, deterministic engine).
3. **Structured Forensic Console Included:** Unlike blank-canvas SOAR builders requiring weeks of custom parser scripts, SENTINEL ships MIME bomb hardening, `<iframe sandbox="">` defanged preview, relationship graphs, multi-tenant RBAC, and STIX/CEF/Jira/Slack connectors out of the box.

## Where SENTINEL Is Weaker Today
1. **No Inline Quarantine or Remediation:** Organizations seeking zero-touch mailbox deletion/retraction must keep an inline SEG/ICES or wire SENTINEL webhooks into an authorized SOAR remediation playbook.
2. **No Dynamic Sandbox Execution:** Encrypted macro execution traces and OS-level behavior detonation still require dedicated sandboxes.
3. **ML Generalization & Compliance Maturity:** As documented in [docs/evaluation/README.md](../evaluation/README.md), SENTINEL's synthetic-trained `.skops` classifier exhibits elevated standalone false positives (`ml_only` test FPR `0.6667`, deliberately subordinate to deterministic authority), and SENTINEL does not yet carry a third-party SOC 2 Type II attestation ([SOC 2 Readiness Gap Analysis](../compliance/soc2-readiness-gap-analysis.md)).
