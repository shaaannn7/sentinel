# Contributing to SENTINEL

Thank you for contributing to SENTINEL! Because SENTINEL analyzes untrusted email artifacts for defensive security teams, every change must preserve **deterministic-first analysis**, **strict trust boundaries**, and **clean verification**.

## Engineering Ground Rules

1. **Deterministic-first invariant:** Persisted `verdict` and `risk_score` remain driven by evidence-backed deterministic analyzers and scoring rules. ML (`skops`) and LLM agents are advisory enrichments and must never downgrade or overwrite deterministic findings.
2. **Untrusted email inputs:** Never fetch URLs from email bodies, never execute or unpack attachments onto disk, and never pass raw MIME payloads directly to LLMs.
3. **Fail-closed defaults:** Preserve `AUTH_ENFORCE=true`, `DEMO_MODE=false`, `APP_HOST=127.0.0.1`, explicit secrets validation, and non-root / read-only container compatibility.
4. **No secrets or artifacts in Git:** Never commit `.env` files, API keys, passwords, SQLite `.db` files, or downloaded email corpora.

## Local Setup

### Backend (`apps/api`, Python 3.12+)

```bash
cd apps/api
python3 -m venv .venv
source .venv/bin/activate
pip install --no-deps --require-hashes -r requirements.lock
pip install -r requirements-dev.txt
```

### Frontend (`apps/web`, Node 20+)

```bash
cd apps/web
npm ci --legacy-peer-deps
```

### Pre-Commit Hooks

Install [pre-commit](https://pre-commit.com/) locally to run formatting, secret detection, and lint gates automatically:

```bash
pip install pre-commit
pre-commit install
```

## Verification Checklist Before Opening a PR

Run from `apps/api`:

```bash
pytest -v --cov=app --cov-report=term-missing
ruff check app/core app/brain/ml app/services/email_parser app/services/threat_intel.py app/services/analysis app/api/routes/auth.py app/models/api_key.py app/schemas/auth.py
mypy app/core app/brain/ml app/services/email_parser app/services/threat_intel.py app/services/analysis app/api/routes/auth.py app/models/api_key.py app/schemas/auth.py
pip-audit -r requirements.txt --strict
```

Run from `apps/web` (when touching frontend code):

```bash
npm run lint && npm run type-check && npm test && npm run build
```

Validate container and Helm configurations (when touching deployment files):

```bash
POSTGRES_PASSWORD=local-pg-dev REDIS_PASSWORD=local-redis-dev \
  ADMIN_API_KEY=local-admin-dev ANALYST_API_KEY=local-analyst-dev VIEWER_API_KEY=local-viewer-dev \
  docker compose config >/dev/null
helm lint infrastructure/k8s/helm-chart --set secrets.existingSecret=dev-secrets
```

## Branch, Commit & Versioning Conventions

- Use short-lived, single-concern branches (`feat/...`, `fix/...`, `hardening/...`, `docs/...`).
- Write regression tests before fixing bugs or security gaps.
- Releases follow **Semantic Versioning** (`MAJOR.MINOR.PATCH`) and are tracked in [CHANGELOG.md](CHANGELOG.md).
- Update documentation and [docs/security/threat-model.md](docs/security/threat-model.md) whenever trust boundaries, API schemas, or runtime defaults change.
