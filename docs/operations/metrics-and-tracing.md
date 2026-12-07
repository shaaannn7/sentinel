# Prometheus Metrics, OpenTelemetry Tracing & Readiness Probes

SENTINEL exposes machine-readable metrics, optional distributed trace context, and strict dependency readiness checks for container orchestrators and monitoring stacks.

## Prometheus `/metrics` Endpoint

`GET /metrics` returns standard Prometheus text exposition (`prometheus-client`) covering:

| Metric | Labels | Description |
| --- | --- | --- |
| `sentinel_http_requests_total` | `method`, `route`, `status_code` | Total API requests using bounded FastAPI route templates |
| `sentinel_http_request_duration_seconds` | `method`, `route` | API latency histogram |
| `sentinel_investigations_total` | `status`, `verdict`, `source` | Completed, partial, and failed investigations (`worker` / `sync`) |
| `sentinel_investigation_stage_duration_seconds` | `stage`, `outcome` | Execution latency per deterministic analyzer stage |
| `sentinel_queue_depth` | `queue_name`, `state` | Live RQ `queued` and `failed` (DLQ) counts |
| `sentinel_provider_requests_total` | `provider`, `outcome` | External threat-intel/LLM outcomes (`success`, `retry`, `failed`, `circuit_open`) |
| `sentinel_provider_errors_total` | `provider`, `error_type` | Provider exception counts |
| `sentinel_connector_sync_total` | `connector_type`, `outcome` | Read-only connector outcomes (`ingested`, `duplicate`, `error`) |
| `sentinel_outbound_delivery_total` | `integration_type`, `outcome` | Webhook, chat, and ticket delivery status counts |
| `sentinel_retention_purged_total` | `resource_type` | Investigations and stored artifacts purged by retention enforcement |

Pre-built monitoring templates live under `infrastructure/monitoring/`:
- `grafana-dashboard.json`
- `prometheus-alerts.yaml`
- `prometheus.yml` (loaded via `docker compose --profile monitoring up -d`)

## OpenTelemetry Distributed Tracing (`app/core/tracing.py`)

Tracing is enabled via environment configuration:

- `OTEL_ENABLED=true`
- `OTEL_SERVICE_NAME=sentinel-api` (override to `sentinel-worker` on worker processes)
- `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318/v1/traces` (optional OTLP/HTTP collector)

When an HTTP upload enqueues an RQ job, `inject_trace_context()` serializes the active W3C `traceparent` header into the job kwargs. `run_investigation_job()` calls `extract_trace_context()` so API request, queue worker, analyzer stage spans, and provider spans share a single trace tree, and active `trace_id`/`span_id` fields are automatically included in JSON log records.

## Deep Readiness Probe (`GET /ready`)

`/ready` returns HTTP `200` (`ready: true`) only when:
1. Database `SELECT 1` succeeds.
2. `alembic_version` aligns with configured Alembic heads (pending revisions return `503` with `migrations: "pending"`; uninitialized PostgreSQL schemas also return `503`).
3. Redis `PING` succeeds whenever `JOB_QUEUE_MODE=redis` or `REDIS_URL` is configured.
