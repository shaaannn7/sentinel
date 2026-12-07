"""Prometheus application and pipeline telemetry helpers for SENTINEL."""

from __future__ import annotations

import logging
from typing import Any

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

from app.core.config import settings

logger = logging.getLogger(__name__)

HTTP_REQUESTS_TOTAL = Counter(
    "sentinel_http_requests_total",
    "Total HTTP requests processed by the SENTINEL API",
    ["method", "route", "status_code"],
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "sentinel_http_request_duration_seconds",
    "HTTP request processing duration in seconds",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)

INVESTIGATIONS_TOTAL = Counter(
    "sentinel_investigations_total",
    "Total investigations reaching a terminal or partial outcome",
    ["status", "verdict", "source"],
)

INVESTIGATION_STAGE_DURATION_SECONDS = Histogram(
    "sentinel_investigation_stage_duration_seconds",
    "Execution duration of each deterministic analysis stage in seconds",
    ["stage", "outcome"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)

QUEUE_DEPTH = Gauge(
    "sentinel_queue_depth",
    "Current queued and failed RQ job counts",
    ["queue_name", "state"],
)

PROVIDER_REQUESTS_TOTAL = Counter(
    "sentinel_provider_requests_total",
    "External threat-intel and LLM provider resilience attempts",
    ["provider", "outcome"],
)

PROVIDER_ERRORS_TOTAL = Counter(
    "sentinel_provider_errors_total",
    "External provider errors grouped by provider and error type",
    ["provider", "error_type"],
)

CONNECTOR_SYNC_TOTAL = Counter(
    "sentinel_connector_sync_total",
    "Mail connector ingestion and error outcomes",
    ["connector_type", "outcome"],
)

OUTBOUND_DELIVERY_TOTAL = Counter(
    "sentinel_outbound_delivery_total",
    "Outbound notification, webhook, and ticketing delivery outcomes",
    ["integration_type", "outcome"],
)

RETENTION_PURGED_TOTAL = Counter(
    "sentinel_retention_purged_total",
    "Expired investigations and stored artifacts removed by retention enforcement",
    ["resource_type"],
)


def record_http_request(method: str, route: str, status_code: int, duration_seconds: float) -> None:
    """Record HTTP request count and duration using bounded route labels."""
    clean_method = method.upper()[:16]
    clean_route = (route or "unmatched")[:128]
    HTTP_REQUESTS_TOTAL.labels(
        method=clean_method,
        route=clean_route,
        status_code=str(status_code),
    ).inc()
    HTTP_REQUEST_DURATION_SECONDS.labels(
        method=clean_method,
        route=clean_route,
    ).observe(max(0.0, duration_seconds))


def record_stage_duration(stage: str, outcome: str, duration_seconds: float) -> None:
    """Record timing and status for a single deterministic pipeline stage."""
    INVESTIGATION_STAGE_DURATION_SECONDS.labels(
        stage=stage[:64],
        outcome=outcome[:32],
    ).observe(max(0.0, duration_seconds))


def record_investigation_outcome(status: str, verdict: str, source: str = "pipeline") -> None:
    """Increment investigation completion counter cleanly."""
    INVESTIGATIONS_TOTAL.labels(
        status=(status or "unknown").lower()[:32],
        verdict=(verdict or "unknown").lower()[:32],
        source=(source or "pipeline").lower()[:32],
    ).inc()


def record_provider_attempt(provider: str, outcome: str, error_type: str | None = None) -> None:
    """Record an external provider resilience attempt and optional error category."""
    clean_provider = (provider or "unknown")[:64]
    PROVIDER_REQUESTS_TOTAL.labels(provider=clean_provider, outcome=outcome[:32]).inc()
    if error_type:
        PROVIDER_ERRORS_TOTAL.labels(provider=clean_provider, error_type=error_type[:64]).inc()


def record_connector_outcome(connector_type: str, outcome: str) -> None:
    """Record mail connector ingestion or failure counts."""
    CONNECTOR_SYNC_TOTAL.labels(
        connector_type=(connector_type or "unknown")[:32],
        outcome=(outcome or "unknown")[:32],
    ).inc()


def record_outbound_delivery(integration_type: str, outcome: str) -> None:
    """Record outbound integration delivery status."""
    OUTBOUND_DELIVERY_TOTAL.labels(
        integration_type=(integration_type or "unknown")[:32],
        outcome=(outcome or "unknown")[:32],
    ).inc()


def record_retention_purge(*, investigations: int = 0, artifacts: int = 0) -> None:
    """Record investigations and artifacts removed during retention enforcement."""
    if investigations > 0:
        RETENTION_PURGED_TOTAL.labels(resource_type="investigation").inc(investigations)
    if artifacts > 0:
        RETENTION_PURGED_TOTAL.labels(resource_type="artifact").inc(artifacts)


def refresh_queue_depth_metrics() -> dict[str, Any]:
    """Sample Redis/RQ queue depths and update Prometheus gauges without blocking."""
    from app.services.queue import get_redis_connection, resolve_queue_mode

    queue_name = settings.JOB_QUEUE_NAME
    mode = resolve_queue_mode()
    if mode != "redis" and not settings.REDIS_URL.strip():
        QUEUE_DEPTH.labels(queue_name=queue_name, state="queued").set(0)
        QUEUE_DEPTH.labels(queue_name=queue_name, state="failed").set(0)
        return {"mode": mode, "queued": 0, "failed": 0, "redis_ok": False}

    try:
        from rq import Queue
        from rq.registry import FailedJobRegistry

        conn = get_redis_connection()
        conn.ping()
        queue = Queue(queue_name, connection=conn)
        failed_reg = FailedJobRegistry(queue=queue)
        queued_count = len(queue)
        failed_count = len(failed_reg)
        QUEUE_DEPTH.labels(queue_name=queue_name, state="queued").set(queued_count)
        QUEUE_DEPTH.labels(queue_name=queue_name, state="failed").set(failed_count)
        return {
            "mode": mode,
            "queued": queued_count,
            "failed": failed_count,
            "redis_ok": True,
        }
    except Exception:
        logger.debug("Queue depth metric sample skipped (redis unavailable)", exc_info=True)
        return {"mode": mode, "queued": 0, "failed": 0, "redis_ok": False}


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Refresh dynamic queue gauges and serialize the Prometheus exposition payload."""
    refresh_queue_depth_metrics()
    return generate_latest(), CONTENT_TYPE_LATEST


__all__ = [
    "CONNECTOR_SYNC_TOTAL",
    "HTTP_REQUESTS_TOTAL",
    "HTTP_REQUEST_DURATION_SECONDS",
    "INVESTIGATIONS_TOTAL",
    "INVESTIGATION_STAGE_DURATION_SECONDS",
    "OUTBOUND_DELIVERY_TOTAL",
    "PROVIDER_ERRORS_TOTAL",
    "PROVIDER_REQUESTS_TOTAL",
    "QUEUE_DEPTH",
    "RETENTION_PURGED_TOTAL",
    "record_connector_outcome",
    "record_http_request",
    "record_investigation_outcome",
    "record_outbound_delivery",
    "record_provider_attempt",
    "record_retention_purge",
    "record_stage_duration",
    "refresh_queue_depth_metrics",
    "render_prometheus_metrics",
]
