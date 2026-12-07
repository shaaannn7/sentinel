# Production Kubernetes & Helm Deployment Guide

This guide covers deploying and upgrading SENTINEL on Kubernetes using `infrastructure/k8s/helm-chart/`.

## Security & Architecture Controls

- **Non-root & Read-only containers:** `api`, `worker`, `web`, and `migrate` run as non-root users with `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, and `capabilities.drop: ["ALL"]`. `postgres` (UID `70`) and `redis` (UID `999`) also run non-root.
- **No placeholder secrets:** `templates/secrets.yaml` rejects default values (`change_me`, `change_me_in_prod`, `password`, `sentinel`, `changeme`) and requires explicit strong `ADMIN_API_KEY` and `JWT_SECRET` (or `secrets.existingSecret`).
- **Runtime Web Proxy:** `web` receives `BACKEND_INTERNAL_URL` dynamically pointing to the cluster-internal API Service, avoiding hardcoded build-time hosts.
- **Alembic Pre-Upgrade Hook:** `templates/migrate-job.yaml` runs `alembic upgrade head` before installing or upgrading API and worker pods. `/ready` rejects traffic (`503`) if `alembic_version` drifts behind expected heads.
- **Network Segmentation:** `templates/networkpolicy.yaml` restricts Postgres (`5432`) to `api`/`worker`/`migrate` pods, Redis (`6379`) to `api`/`worker` pods, and API (`8000`) to `web` and the `monitoring` namespace.
- **Worker Autoscaling:** `templates/worker-hpa.yaml` scales RQ worker replicas automatically via `autoscaling/v2`.

## Pre-Provisioned External Secrets & Managed DB / Redis

For production clusters, keep raw secrets out of Helm values by configuring `secrets.existingSecret` (synced via External Secrets Operator, AWS Secrets Manager, Vault, or Sealed Secrets) with keys:
- `DATABASE_URL` (e.g. managed PostgreSQL / RDS with TLS)
- `REDIS_URL` (e.g. managed Redis / ElastiCache with AUTH & TLS)
- `POSTGRES_PASSWORD`, `REDIS_PASSWORD`
- `ADMIN_API_KEY`, `ANALYST_API_KEY`, `VIEWER_API_KEY`
- `JWT_SECRET` (high-entropy 32+ byte secret)
- `CREDENTIALS_MASTER_KEY` (base64 32-byte key from KMS/secret vault for envelope encryption)

Disable bundled Postgres/Redis when using managed cloud services:

```bash
helm upgrade --install sentinel infrastructure/k8s/helm-chart \
  --namespace sentinel --create-namespace \
  --set secrets.existingSecret=sentinel-prod-secrets \
  --set postgres.enabled=false \
  --set redis.enabled=false \
  --set api.env.CORS_ORIGINS="https://sentinel.corp.example" \
  --set api.env.OTEL_ENABLED="true" \
  --set api.env.OTEL_EXPORTER_OTLP_ENDPOINT="http://otel-collector.monitoring:4318/v1/traces"
```

## Pre-Upgrade Checklist & Zero-Downtime Upgrade

1. **Back up PostgreSQL and uploaded artifacts** before applying schema migrations:
   ```bash
   ./scripts/backup_restore.sh backup --dir /backups/pre-upgrade
   ```
2. **Validate rendered manifests and schema sync**:
   ```bash
   helm lint infrastructure/k8s/helm-chart --set secrets.existingSecret=sentinel-prod-secrets --set postgres.enabled=false --set redis.enabled=false
   helm template sentinel infrastructure/k8s/helm-chart --set secrets.existingSecret=sentinel-prod-secrets --set postgres.enabled=false --set redis.enabled=false > rendered.yaml
   ```
3. **Apply upgrade**: `helm upgrade sentinel infrastructure/k8s/helm-chart --namespace sentinel -f values-prod.yaml` (runs `pre-upgrade` Alembic hook before rolling pods; Kubernetes waits for `/ready` `200`).

## Rollback Procedure

1. Roll back application deployments via Helm:
   ```bash
   helm history sentinel --namespace sentinel
   helm rollback sentinel <REVISION> --namespace sentinel
   ```
2. If a schema downgrade or point-in-time recovery is needed:
   - Inspect current migration revision inside the API image: `alembic current`
   - Run targeted downgrade ONLY if backward migration is required by the target version (`alembic downgrade <rev>`), or restore PostgreSQL from the pre-upgrade dump via `./scripts/backup_restore.sh restore`.
