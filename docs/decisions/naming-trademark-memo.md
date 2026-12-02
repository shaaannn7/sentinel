# Decision Memo: Product Naming & Trademark Collision Assessment

**Status:** Proposed (no rename executed; awaiting owner decision)  
**Date:** 2026-12-02  

## Context

The current project name **SENTINEL** creates severe search, package-namespace, and trademark conflicts in the security market:

- **Microsoft Sentinel** (cloud SIEM / security operations platform)
- **SentinelOne** (publicly traded cybersecurity vendor with registered marks across endpoint, cloud, and security analytics)

Keeping `"sentinel"` risks trademark cease-and-desist friction as enterprise adoption grows, buries organic search visibility behind billion-dollar vendors, and collides on Python/Node package indexes.

## Candidate Names & Preliminary Conflict Check

Preliminary checks ran web, GitHub, PyPI, and npm index queries on 2026-12-02. *(Domain registrar WHOIS availability for `.com` / `.io` / `.dev` was not queried directly via registrar APIs and must be confirmed alongside legal trademark counsel before purchasing or filing.)*

| Candidate | Meaning / Fit | PyPI & npm Registry | GitHub / Web / Security Industry Check | Assessment |
| --- | --- | --- | --- | --- |
| **1. `SievePost`** *(Recommended)* | "Sieve" (deterministic evidence filtering) + "Post" (email/mail) — reflects evidence-first mail triage cleanly (`sievepost analyze ...`) | **Clear** — no indexed packages on `pypi.org` or `npmjs.com` matching `sievepost` | **Clear** — no indexed cybersecurity product, open-source project, or active domain footprint found under `sievepost.com` / `sievepost.dev` | Strongest brandability, zero cybersecurity collisions observed, memorable 2-syllable CLI name |
| **2. `EnvelopeLens`** | Inspects RFC 5322 envelope headers, delivery hops, and MIME structure | **Clear** — no indexed packages on `pypi.org` or `npmjs.com` | **Clear** — no major indexed software repository or vendor platform found | Descriptive and clear, though longer to type as a CLI binary (`envelopelens`) |
| **3. `TracePost`** | Emphasizes delivery hop & indicator traceability | **Clear** on PyPI / npm | **Minor collision** — an existing GitHub utility named `TracePost` posts Analysis Services traces to Power BI; commercial POS site `tracepos.net` is phonetically close | Usable, but less distinct in search than `SievePost` |
| **4. `VerdictPost`** | Highlights explainable email threat verdicts | **Clear** on PyPI / npm | **Minor collision** — overlaps with legal/media property `verdictpost.co.uk` / legal verdict aggregation branding | Less focused on cybersecurity operations |
| **5. `HeaderLock`** | Header authentication & SPF/DKIM/DMARC verification | **Clear** on PyPI / npm | **Collision** — existing web security utility ("HeaderLock" HTTP response header analyzer) and browser extensions of the same name | Too close to existing HTTP-header tooling |

*(Other candidates evaluated and rejected due to direct collisions: `MailProof` — active domain collisions at `mailproof.is` and phishing analyzer `mailproof.net`; `PhishSieve` — USENIX academic streaming phishing detection paper; `TalonPost` — `Falcosidekick` output symbol.)*

## Recommendation

Adopt **`SievePost`** (`sievepost` CLI command / package namespace), subject to:
1. Direct domain registrar check (`sievepost.dev` / `sievepost.io` / `sievepost.com`).
2. Formal USPTO/EUIPO Class 9 & Class 42 trademark screening if pursuing trademark registration.

## Execution Plan (Only Upon Approval)

Do not execute partial renames. Once approved, apply the rename in **one mechanical, test-verified pull request**:
- CLI launcher (`sentinel` -> `sievepost`) and Docker/Helm release/image names (`sievepost/api`, `sievepost/web`)
- Python package/settings keys (preserving backwards-compatible env deprecation warnings for one release cycle if needed)
- Kubernetes Helm chart metadata, README, docs, and repository metadata/badges.
