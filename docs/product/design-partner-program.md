# SENTINEL Design Partner Program (1-Page Overview)

## Objective
Validate SENTINEL's self-hosted email triage accuracy, connector ergonomics, and SIEM/SOAR integration workflows alongside real security operations teams before finalizing commercial support offerings.

## Target Design Partner Profile (ICP)
- Security engineering or SOC teams handling **user-reported phishing (`report-phish@`) volumes** (50–5,000+ investigations/week) who require strict data residency, deterministic explainability, and zero third-party AI egress by default.
- Organizations comfortable running Docker Compose or Kubernetes Helm inside their own AWS/GCP/Azure/on-prem VPCs.

## 4-Week Structured Pilot Milestones (Non-Binding)

| Week | Scope & Activity | Success Signal |
| --- | --- | --- |
| **Week 1: Deploy & Isolate** | Stand up Compose prod or Helm release with `AUTH_ENFORCE=true`, PostgreSQL, Redis, and Prometheus `/metrics` scraping. | `/ready` returning `200`, SSO/API key auth active, zero plaintext secrets in logs. |
| **Week 2: Read-Only Intake** | Wire phishing intake alias or one read-only test mailbox (M365 `Mail.Read` / Gmail / IMAP) plus synthetic backlog `.eml` replay. | Deduplicated ingestion without mailbox mutation; baseline score calibration measured. |
| **Week 3: Triage & Downstream Handoff** | Analysts review queue via Next.js Console, record `correct` / `false_positive` feedback, and wire STIX/CEF export or Jira/Slack routing rules. | Feedback loop active on `/brain` drift panel; outbound alerts delivered cleanly. |
| **Week 4: Review & Roadmap Feedback** | Review rule FP/FN precision gaps, UI ergonomics, and operational runbooks via a 45-minute structured debrief. | Documented rule improvements and clear go/no-go feedback for future hosted/support plans. |

## What SENTINEL Commits During Pilot
- MIT-licensed core code with full inspection rights, weekly engineering triage call, reproducible bugfixes scoped via pull request, and transparent disclosure of current limitations ([SOC 2 Readiness Gap Analysis](../compliance/soc2-readiness-gap-analysis.md), [Evaluation Benchmark](../evaluation/README.md)).
