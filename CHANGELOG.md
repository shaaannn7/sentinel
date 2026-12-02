# Changelog

All notable changes to SENTINEL will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security & Hardening (Phase 2)
- Enforced fail-closed runtime defaults (`AUTH_ENFORCE=true`, `DEMO_MODE=false`, `APP_HOST=127.0.0.1`, loopback-only `DEMO_MODE` guard, strong secret validation, non-wildcard production CORS).
- Added database-backed salted SHA-256 `api_keys` (`ApiKeyRecord`, Alembic migration `20261202_api_keys`) with `/api/v1/auth/keys` CRUD/rotate/revoke endpoints and pre-hashed `*_API_KEY_HASH` support.
- Replaced `pickle`/`joblib` ML artifacts with compressed `skops==0.16.0` (`model.skops`), pinned `BUNDLED_MODEL_SHA256` manifest + optional HMAC-SHA256 metadata signatures (`ML_MODEL_SIGNING_KEY`), restricted `skops` load types (`_ALLOWED_SKOPS_TYPES`), and added model version/hash provenance logs.
- Restored deterministic scoring as authoritative for persisted investigation verdicts/scores; fixed `/api/v1/brain/explain/{id}` artifact resolution; switched API `external_id` to UUID-based identifiers; enforced `STORE_RAW_EMAIL`; isolated `MemoryStore` writes to `THREAT_MEMORY_PATH`; aligned CLI & watcher pipelines.
- Hardened `email_parser` & SSRF filters with pre-parse upload bounds, iterative MIME depth & part caps + `RecursionError` protection, header length/count/CRLF sanitization, in-memory ZIP/GZIP decompression ratio limits, parse timeouts, `<svg>`/`<math>`/unclosed-script HTML sanitization, and POSIX `inet_aton`/credential SSRF blocking.
- Added request-ID `ContextVar` correlation across logs & background jobs, unified API error envelopes (`{error, code, request_id}`), full-token hashed rate-limit keys, `REDIS_URL` rate limiter support, and deterministic `.id` pagination ordering.
- Hardened supply chain & containers: `apps/api/requirements.lock` SHA-256 pins, patched CVEs (`python-multipart==0.0.34`, `pytest==9.2.0`), added `watchdog==7.1.1`, multi-stage non-root Dockerfiles, read-only container configurations in Docker Compose and Helm, Dependabot, and CI `ruff`/`mypy`/`pytest --cov`/`pip-audit --strict`/Gitleaks/CycloneDX SBOM gates.
- Removed broken `apps/desktop` markdown placeholders and empty `packages/` directories.

### Documentation & Governance (Phase 1)
- Added decision memos for [naming/trademark collisions](docs/decisions/naming-trademark-memo.md) and [commercial licensing](docs/decisions/license-memo.md).
- Rewrote [README.md](README.md) with live CLI demo output, 3-command Python 3.12+ Quick Start, and unified CLI + API + Web Console framing.
- Reconciled [docs/implementation-progress.md](docs/implementation-progress.md), [docs/api/api.md](docs/api/api.md), [docs/architecture/](docs/architecture/overview.md), [docs/ML_VALIDATION.md](docs/ML_VALIDATION.md), and [docs/security/threat-model.md](docs/security/threat-model.md).
- Added [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), issue/PR templates, `.github/CODEOWNERS`, and `.pre-commit-config.yaml`.

## [0.1.0] - 2026-10-04

### Added
- Initial SENTINEL baseline: FastAPI backend, deterministic RFC 822 / MIME parser and analyzer pipeline, SQLite/PostgreSQL models and Alembic base schema, Rich terminal CLI (`./sentinel`), Next.js 14 prototype web console (`apps/web`), Docker Compose, and Kubernetes Helm chart.
