# Deterministic Analysis & Advisory System

## Stage Pipeline

Each investigation executes deterministic analyzers over a single shared `ParsedEmail` instance without reparsing raw bytes or calling LLMs inside analyzer stages:

`authentication -> headers -> URLs -> domains -> IPs -> attachments -> content -> scoring -> timeline`

- Each analyzer returns an `AnalyzerResult` containing deterministic hash-scoped evidence, findings, warnings, and stage errors.
- Stage failures are isolated and persisted in `analysis_stages`; remaining stages still complete.
- Every persisted `Finding` references one or more `Evidence` records (`evidence_refs`), keeping the `score_breakdown` reproducible and explainable.
- Conservative wording treats structural anomalies as signals requiring analyst triage rather than proof of compromise.

## Advisory ML & AI Layers

- **Brain ML (`apps/api/app/brain/`):** Runs a `skops`-serialized stacked ensemble alongside an extended rule layer and isolated runtime `MemoryStore` (`THREAT_MEMORY_PATH`) to produce explainable feature attributions (`GET /api/v1/brain/explain/{id}`) and advisory context in the investigation summary. Persisted `Investigation.verdict` and `Investigation.risk_score` remain strictly governed by the deterministic scoring engine.
- **AI Enrichment (`POST /api/v1/investigations/{id}/ai-analysis`):** Explicit synchronous call that feeds allowlisted evidence summaries (bounded body snippet, sanitized headers/URLs) into toolless prompts and validates JSON outputs against known `evidence_refs`. When unconfigured, SENTINEL leaves deterministic results untouched and records AI enrichment as explicitly unavailable in `ai_audits`.
