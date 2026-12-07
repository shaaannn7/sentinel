# Customer Discovery Interview Guide

> Structured, non-leading discovery script for CISOs, SOC Managers, and Detection Engineers. Capture concrete workflows and exact quotes—avoid pitching features until discovery questions conclude.

---

## 14 Core Discovery Questions

### Current Workflow & Pain (Questions 1–5)
1. Walk me through the last suspicious user-reported email your team handled—from the moment the user clicked "Report Phishing" to ticket closure.
2. Roughly how many reported `.eml` investigations hit your queue each week, and what fraction turn out to be benign marketing or forwarded legitimate mail?
3. When your existing SEG/ICES marks a message as high risk, how often do analysts trust the score vs manually inspecting headers and URLs themselves? Why?
4. How long does a tier-1 analyst currently spend building timelines, checking SPF/DKIM/DMARC alignment, and exporting indicators into Jira, ServiceNow, or your SIEM?
5. Where do false positives hurt most today—missed escalations due to alert fatigue, or broken business workflows from aggressive auto-quarantine?

### Security, Privacy & AI Governance (Questions 6–9)
6. What data-residency or privacy rules govern sending raw internal email bodies and attachments to third-party SaaS SEGs or external LLM APIs?
7. If you inspect emails offline or inside your own VPC using deterministic rules + a local classifier first, would turning off third-party LLM egress by default pass legal/Infosec review faster?
8. What permissions model does your mail team enforce—are third-party triage tools allowed `Mail.ReadWrite` quarantine scopes, or strictly read-only scopes?
9. What compliance artifacts or identity integrations (OIDC, SCIM, WORM audit export, SOC 2 Type II report) are strict procurement blockers vs nice-to-have?

### Deployment, Build-vs-Buy & Budget (Questions 10–14)
10. What would convince your team to self-host an open-source triage console alongside your existing SEG rather than relying only on your SEG vendor's portal?
11. If you ran SENTINEL via Helm or Docker Compose, who owns Postgres backups, secret rotation, and upgrades—SecOps, DevSecOps, or Platform Engineering?
12. Which downstream system integration matters most on day one: Slack/Teams triage alerts, Jira/ServiceNow case sync, STIX/CEF SIEM feeds, or HMAC SOAR webhooks?
13. Suppose an internal tool saved analysts ~5 minutes per reported email without vendor lock-in: how does your team budget for open-source support vs per-mailbox SaaS pricing?
14. If we offered a 4-week read-only pilot next month, what single obstacle would stop you from deploying it inside a test namespace?

---

## Post-Interview Evidence Scorecard

Capture after every call (do not extrapolate across respondents without >=5 consistent signals):
- **Role / Org Size:**
- **Primary Pain Triggered (0–3):**
- **Inline MTA vs Sidecar Read-Only Triage Preference:**
- **Hard Procurement Blockers (SOC 2, SCIM, KMS, etc.):**
- **Must-Have Connector / Outbound Integration:**
- **Notable Verbatim Quote:**
