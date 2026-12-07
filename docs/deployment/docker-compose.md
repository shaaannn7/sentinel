# Docker Compose Deployment Guide

SENTINEL ships separate local development and hardened production Docker Compose definitions.

## Topology

- `migrate`: runs `alembic upgrade head` once before `api` and `worker` start (`service_completed_successfully`).
- `api`: FastAPI service exposing `/health`, `/ready`, `/metrics`, and `/api/v1/*` with read-only root filesystem, dropped Linux capabilities, and JSON structured logs.
- `worker`: RQ background worker (`python -m app.worker`) executing isolated MIME/analysis/enrichment pipelines.
- `web`: Next.js console forwarding `/api/*` requests at runtime to `BACKEND_INTERNAL_URL=http://api:8000` (no build-time API URL bake-in).
- `postgres` & `redis`: stateful metadata store and Redis broker.
- `prometheus` (profile `monitoring`): optional Prometheus scraper configured by `infrastructure/monitoring/prometheus.yml` and `infrastructure/monitoring/prometheus-alerts.yaml`.

## Local / Development Stack

```bash
cp .env.example .env
# Populate strong POSTGRES_PASSWORD, REDIS_PASSWORD, ADMIN_API_KEY, ANALYST_API_KEY, VIEWER_API_KEY, JWT_SECRET
docker compose up -d --build
```

Enable the optional local metrics & alerts profile:

```bash
docker compose --profile monitoring up -d
```

## Production Compose Overlay (`docker-compose.prod.yml`)

Use `docker-compose.prod.yml` for hardened single-host deployments behind a TLS reverse proxy:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

Production differences enforced automatically by `docker-compose.prod.yml`:
1. Requires non-empty `JWT_SECRET` and `CREDENTIALS_MASTER_KEY`.
2. Removes host port bindings (`127.0.0.1:5432` / `6379`) from `postgres` and `redis` (`ports: !reset []`), limiting database/broker reachability strictly to the internal `sentinel-net` bridge.
3. Enforces `AUTH_ENFORCE=true`, `DEMO_MODE=false`, `COOKIE_SECURE=true`, `LOG_FORMAT=json`, bounded `json-file` log rotation (`25m x 5`), and `restart: unless-stopped`.

## Validation

```bash
docker compose -f docker-compose.yml config
docker compose -f docker-compose.yml -f docker-compose.prod.yml config
```
