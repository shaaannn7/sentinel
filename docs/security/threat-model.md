# SENTINEL Security Architecture & Threat Model

This document describes SENTINEL's security boundaries, implemented hardening controls across API, email parsing, ML inference, AI assistance, and container runtime, plus remaining deployment assumptions and Phase 3+ future surfaces.

## System Assets & Trust Boundaries

1. **Untrusted Email Artifacts (`.eml`)** — Arbitrary RFC 5322/MIME payloads, headers, HTML/CSS bodies, embedded URLs, and binary/compressed attachments ingested via API uploads, CLI (`apps/api/cli.py`), or folder watcher (`apps/api/app/watch.py`).
2. **Investigation & Evidence Store** — PostgreSQL/SQLite persistence (`investigations`, `evidence`, `findings`, `email_artifacts`, `api_keys`), content-addressed local artifact files (`UPLOAD_DIR`), and runtime threat memory (`THREAT_MEMORY_PATH` / `UPLOAD_DIR/threat_memory.json`).
3. **API & Authentication Boundary** — FastAPI routes (`/api/v1/...`), RBAC dependency checks (`app/core/auth.py`), Redis/memory rate limiter (`app/core/limiter.py`), and admin API key lifecycle endpoints (`/api/v1/auth/keys`).
4. **Brain ML & Threat Enrichment** — Compressed `skops` ensemble (`apps/api/app/brain/ml/model.skops`), cryptographic manifest (`manifest.py`), metadata (`model_meta.json`), external threat-intel safety gates (`app/services/threat_intel.py`), and prompt-delimited AI investigation agents (`app/services/ai_investigation.py`).

## Implemented Phase 2 Controls

| Area | Control Implemented | Verification / Code Location |
| --- | --- | --- |
| **Fail-Closed Auth & Bind** | `AUTH_ENFORCE=true`, `DEMO_MODE=false`, `APP_HOST=127.0.0.1` by default; `DEMO_MODE=true` is restricted to localhost bind addresses and emits a loud security warning. | `apps/api/app/core/config.py`, `app/tests/test_auth_and_secrets.py` |
| **Secret Hygiene** | `validate_runtime_security()` rejects weak/placeholder credentials (`change_me*`, short keys < 12 chars), requires passwords in `DATABASE_URL` and configured `REDIS_URL`, and blocks wildcard `*` CORS in non-demo mode. Docker Compose and Helm require injected secrets / `secretKeyRef` without default passwords. | `apps/api/app/core/config.py`, `docker-compose.yml`, `infrastructure/k8s/helm-chart/templates/secrets.yaml` |
| **Hashed RBAC Keys** | Database-backed salted SHA-256 `ApiKeyRecord` (`viewer`/`analyst`/`admin`), pre-hashed env keys (`*_API_KEY_HASH`), constant-time comparisons, key prefix indexing, and admin `POST/GET/rotate/revoke` endpoints. | `apps/api/app/core/auth.py`, `apps/api/app/api/routes/auth.py`, `apps/api/app/models/api_key.py` |
| **Deterministic Authority** | Persisted investigation `verdict` and `risk_score` remain strictly derived from deterministic analyzers and scoring engine; Brain v2 ML/memory output acts as advisory enrichment rather than overwriting deterministic verdicts. | `apps/api/app/services/analysis/orchestrator.py`, `app/tests/test_core_pipeline_fixes.py` |
| **Safe ML Serialization** | Replaced `pickle`/`joblib` with `skops==0.16.0` (`model.skops`), explicitly rejecting `.joblib`/pickle files. Verifies SHA-256 against `BUNDLED_MODEL_SHA256` (`manifest.py`) or `ML_MODEL_SHA256`, optional HMAC-SHA256 metadata signatures (`ML_MODEL_SIGNING_KEY`), schema checks, and a strict `_ALLOWED_SKOPS_TYPES` load allowlist. Records `model_version` and `model_sha256` in logs and reports. | `apps/api/app/brain/ml/classifier.py`, `manifest.py`, `app/tests/test_ml_integrity.py` |
| **Bounded Untrusted Parsing** | Pre-parse `MAX_UPLOAD_SIZE` guard, iterative MIME depth + `MAX_EMAIL_PARTS` + stdlib `RecursionError` protection, `MAX_HEADER_COUNT`/`MAX_HEADER_LENGTH` caps with CR/LF/NUL neutralization and malformed charset tolerance, in-memory ZIP/GZIP decompression ratio and byte caps (`MAX_DECOMPRESSION_RATIO`, `MAX_DECOMPRESSION_BYTES`) without archive extraction or execution, and `MAX_PARSE_SECONDS` timeouts. | `apps/api/app/services/email_parser/{parser,body,attachments}.py`, `app/tests/test_hostile_inputs.py` |
| **HTML & SSRF Defense** | Allowlist HTML parser blocks `<script>`, `<style>`, `<svg>`, `<math>`, frames, event handlers, control-char `javascript:` tricks, and unclosed script tags; `is_safe_ip`, `is_safe_domain`, and `is_safe_url` block loopback/private/link-local/metadata IPs, credential URLs (`user:pass@`), non-HTTP(S) schemes, and POSIX `inet_aton` variants (`127.1`, `0177.0.0.1`, `0x7f.0.0.1`). | `apps/api/app/services/email_parser/{body,urls}.py`, `apps/api/app/services/threat_intel.py` |
| **Observability & Limits** | Sanitized `X-Request-ID` propagated via `ContextVar` across HTTP logs, background tasks, and JSON responses (`{error, code, request_id}`); full SHA-256 credential hashing in `rate_limit_key_func` to prevent prefix collisions; `REDIS_URL` rate-limit backend support; `.id` pagination tie-breaking; `LogSanitizer` masking bearer/API tokens. | `apps/api/app/core/{logging,limiter}.py`, `apps/api/app/main.py`, `app/tests/test_observability_errors_ratelimit.py` |
| **Privacy & State Hygiene** | `STORE_RAW_EMAIL=false` skips writing raw `.eml` payloads to disk while retaining SHA-256 identity; source-tree `threat_memory.json` cleaned and runtime updates redirected to `THREAT_MEMORY_PATH` / `UPLOAD_DIR`. | `apps/api/app/api/routes/investigations.py`, `apps/api/app/brain/memory/store.py` |
| **Containers & Supply Chain** | Multi-stage non-root Docker builds (`sentinel` UID 10001, `node` UID 1000), `read_only` / `readOnlyRootFilesystem: true` with bounded `/tmp` mounts, `cap_drop: ALL`, `no-new-privileges:true`, hash-pinned `requirements.lock`, Dependabot, CI `ruff`/`mypy`/`pip-audit`/`npm audit`/Gitleaks/CycloneDX SBOM gates. | `apps/api/Dockerfile`, `apps/web/Dockerfile`, `docker-compose.yml`, `infrastructure/k8s/helm-chart/`, `.github/` |

## STRIDE Summary

| Threat | Control |
| --- | --- |
| **Spoofing** | Salted SHA-256 API keys (RBAC), email SPF/DKIM/DMARC reported strictly as untrusted-until-verified evidence |
| **Tampering** | SHA-256 raw email identity, pinned `model.skops` SHA-256 manifest + optional HMAC metadata signature, evidence-backed deterministic scoring |
| **Repudiation** | Sanitized `X-Request-ID` correlation across request logs, error envelopes, background tasks, and AI audit records |
| **Information Disclosure** | `LogSanitizer` token redaction, non-wildcard production CORS, unified opaque `500` error envelopes, sanitized HTML rendering, `STORE_RAW_EMAIL` opt-out |
| **Denial of Service** | Bounded uploads, iterative MIME depth & part caps, header caps, ZIP/GZIP decompression ratio limits, parse timeouts, Redis-backed SlowAPI rate limits |
| **Elevation of Privilege** | Non-root read-only containers (`cap_drop: ALL`, `allowPrivilegeEscalation: false`), `skops` allowlist (no `pickle`/`joblib`), prompt-delimited toolless AI agents |

## Residual Risks & Phase 3+ Future Surfaces

- **Deployment Prerequisites:** Operators must terminate TLS at an ingress/reverse proxy, supply strong unique secrets outside source control, restrict Docker/Helm secrets management (e.g., Kubernetes external secret store), and run `alembic upgrade head` against PostgreSQL before traffic cutover.
- **Artifact Retention & Multi-Worker Coordination:** Production deployments with multiple API replicas should back `UPLOAD_DIR` / `THREAT_MEMORY_PATH` and artifact storage with shared durable storage or S3/object storage with explicit retention/deletion policies (planned architectural cleanup in Phase 3 / Phase 4).
- **Pre-Existing API/Frontend Modules:** Legacy router files and frontend state helpers outside hardened modules are queued for strict refactoring, unified async workers, and full client error-envelope alignment in Phases 3–8.
- **External Enrichment Gateways:** If live threat-intelligence or non-mock LLM providers are enabled in Phase 3+, outbound HTTP calls must enforce TLS verification, response size/timeout caps, and DNS-rebinding-safe SSRF transport checks at connection time.
