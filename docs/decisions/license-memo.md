# Decision Memo: Licensing Strategy for Commercial Viability

**Status:** Advisory only (repository remains MIT per `LICENSE`; no change made)  
**Date:** 2026-12-02  

## Current State

SENTINEL is currently licensed under the permissive **MIT License** ([LICENSE](../../LICENSE)). Under MIT, third parties—including cloud hyperscalers or competing security vendors—can take the codebase, host it as a commercial SaaS product, add proprietary extensions, and contribute nothing back.

## Options Compared for a Security / B2B SaaS Startup

| Option | Commercial Hosting Protection | Community & Enterprise Adoption | Patent Protection | Typical Startup Trade-offs |
| --- | --- | --- | --- | --- |
| **1. Keep MIT** *(current)* | **None.** Anyone can offer hosted SENTINEL SaaS or bundle it closed-source without attribution beyond copyright notice. | **Highest.** Zero procurement friction with enterprise legal teams; easy contributor onboarding. | **Implicit/weak.** No explicit patent license or patent-retaliation clause. | Best for pure library/developer adoption or consulting-led revenue; weakest moat against hosted clones. |
| **2. Apache-2.0 + Open-Core** *(Recommended)* | **Strong via architecture.** Core detection engine, CLI, parser, deterministic rules, and single-org deployment stay Apache-2.0; multi-tenant control plane, SSO/SAML/SCIM, managed M365/Google connectors, and enterprise compliance reporting live in a separate commercial/source-available module. | **Very high.** Apache-2.0 is widely pre-approved by Fortune 500 procurement and AppSec teams. | **Explicit grant & retaliation.** Protects both users and the vendor from patent trolls using contributed code. | Requires disciplined codebase boundaries between Apache-2.0 core and proprietary enterprise packages plus a Contributor License Agreement (CLA) before accepting external PRs. |
| **3. AGPL-3.0** | **Strong against closed SaaS clones.** Anyone running a modified hosted service must publish their full modified source code. | **Low / high friction.** Many enterprise legal teams strictly ban AGPL dependencies or network services out of copyleft contamination fears, reducing self-hosted funnel conversion. | **Explicit grant (v3).** | Works only when monetization relies primarily on selling commercial exemptions (dual-licensing), provided contributor IP ownership is consolidated via CLA. |
| **4. BSL 1.1 (Business Source License)** | **Strong.** Explicitly forbids offering competitive hosted SaaS/commercial multi-tenant service during the conversion window (typically 3–4 years before converting to Apache-2.0). | **Medium.** Not an OSI-approved open-source license during the change window; creates friction with open-source purists and some compliance scanners, though increasingly common in infra startups. | Follows the Additional Use Grant + target change license (usually Apache-2.0). | Strong compromise if you expect fast cloud-vendor cloning before open-core separation is ready, at the cost of no longer calling the repo "open source". |

## Recommendation

Keep the current **MIT** license temporarily through early uplift builds so zero contributor/user friction slows testing, then migrate before first tagged commercial release to **Apache-2.0 Core + Open-Core Enterprise Extensions** (option 2):

1. It grants **explicit patent protection** over MIT without losing OSI open-source status or triggering enterprise AGPL legal bans.
2. It keeps the **"deterministic-first, explainable email security engine"** credible and auditable by SOC analysts (high bottom-up adoption).
3. It reserves high-willingness-to-pay enterprise requirements—multi-tenant workspace isolation, SAML/SCIM, managed M365/Workspace connectors, long-term audit retention, and SLA support—as the commercial SaaS / enterprise license boundary.

*Note: Changing licenses requires agreement from all prior copyright holders (via CLA or rewrite of external contributions). `LICENSE` remains untouched until explicitly approved.*
