"""Durable Redis/RQ job queue producer, per-tenant fairness/backpressure, and DLQ helpers."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from typing import Any, Literal, Optional, cast
import uuid

from fastapi import HTTPException, status
import redis
from rq import Queue, Retry
from rq.job import Job
from rq.registry import FailedJobRegistry
from sqlalchemy.orm import Session

from app.core.auth import AuthUser
from app.core.config import settings
from app.core.metrics import refresh_queue_depth_metrics
from app.core.tracing import inject_trace_context
from app.db.tenant import TenantRepository
from app.models.investigation import Investigation
from app.services.analysis.stages import InvestigationStatus, transition_investigation_status
from app.services.audit import record_audit_log

logger = logging.getLogger(__name__)

_TEST_REDIS_CLIENT: Optional[redis.Redis] = None


class TenantConcurrencyLimitError(RuntimeError):
    """Raised when a tenant already occupies its concurrent worker slot allowance."""


def set_test_redis_client(client: Optional[redis.Redis]) -> None:
    """Override Redis client cleanly in automated queue/worker tests."""
    global _TEST_REDIS_CLIENT
    _TEST_REDIS_CLIENT = client


def resolve_queue_mode() -> Literal["redis", "inline"]:
    """Resolve effective queue mode from JOB_QUEUE_MODE and REDIS_URL."""
    configured = settings.JOB_QUEUE_MODE.strip().lower()
    if configured == "inline":
        return "inline"
    if configured == "redis":
        return "redis"
    return "redis" if settings.REDIS_URL.strip() else "inline"


def get_redis_connection() -> redis.Redis:
    """Return an active Redis client (or configured test client)."""
    if _TEST_REDIS_CLIENT is not None:
        return _TEST_REDIS_CLIENT
    url = settings.REDIS_URL.strip()
    if not url:
        raise RuntimeError("REDIS_URL is not configured for async job queuing")
    return redis.from_url(url, socket_timeout=5.0, socket_connect_timeout=5.0)


def parse_retry_intervals() -> list[int]:
    """Parse comma-separated backoff intervals (seconds) for RQ Retry."""
    intervals: list[int] = []
    for part in settings.WORKER_RETRY_INTERVALS.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        val = int(cleaned)
        if val >= 0:
            intervals.append(val)
    return intervals or [2, 10, 30]


def _queued_counter_key(tenant_id: str) -> str:
    return f"sentinel:queue:tenant:{tenant_id}:queued"


def _active_counter_key(tenant_id: str) -> str:
    return f"sentinel:queue:tenant:{tenant_id}:active"


def acquire_tenant_queue_slot(tenant_id: str, conn: redis.Redis) -> None:
    """Atomically reserve one queued job slot for tenant_id or fail with HTTP 429."""
    limit = max(1, int(settings.WORKER_TENANT_MAX_QUEUED))
    key = _queued_counter_key(tenant_id)
    new_count = int(cast(int, conn.incr(key)))
    conn.expire(key, max(60, int(settings.WORKER_INFLIGHT_TTL_SECONDS)))
    if new_count > limit:
        conn.decr(key)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Tenant queue limit exceeded ({limit} pending jobs); retry shortly",
            headers={"Retry-After": "5"},
        )


def release_tenant_queue_slot(tenant_id: str, conn: Optional[redis.Redis] = None) -> None:
    """Release one queued job slot for tenant_id without underflowing below zero."""
    try:
        client = conn or get_redis_connection()
        key = _queued_counter_key(tenant_id)
        remaining = int(cast(int, client.decr(key)))
        if remaining < 0:
            client.set(key, 0, ex=max(60, int(settings.WORKER_INFLIGHT_TTL_SECONDS)))
    except Exception:
        logger.debug("release_tenant_queue_slot skipped (redis unavailable)", exc_info=True)


def try_acquire_tenant_active_slot(tenant_id: str, conn: redis.Redis) -> None:
    """Atomically reserve one concurrent execution slot or raise TenantConcurrencyLimitError."""
    limit = max(1, int(settings.WORKER_TENANT_MAX_CONCURRENT))
    key = _active_counter_key(tenant_id)
    active = int(cast(int, conn.incr(key)))
    conn.expire(key, max(60, int(settings.WORKER_JOB_TIMEOUT_SECONDS) * 2))
    if active > limit:
        conn.decr(key)
        raise TenantConcurrencyLimitError(
            f"Tenant {tenant_id} reached concurrent worker limit ({limit})"
        )


def release_tenant_active_slot(tenant_id: str, conn: Optional[redis.Redis] = None) -> None:
    """Release one concurrent worker execution slot cleanly."""
    try:
        client = conn or get_redis_connection()
        key = _active_counter_key(tenant_id)
        remaining = int(cast(int, client.decr(key)))
        if remaining < 0:
            client.set(key, 0, ex=max(60, int(settings.WORKER_JOB_TIMEOUT_SECONDS) * 2))
    except Exception:
        logger.debug("release_tenant_active_slot skipped (redis unavailable)", exc_info=True)


def get_tenant_queue_stats(tenant_id: str, conn: Optional[redis.Redis] = None) -> dict[str, Any]:
    """Inspect current Redis queued/active counts, global DLQ count, and provider circuit breakers."""
    from app.services.resilience import llm_breaker, threat_intel_breaker

    breakers = {
        "threat_intel": threat_intel_breaker.snapshot(),
        "llm": llm_breaker.snapshot(),
    }
    try:
        client = conn or get_redis_connection()
        queued_raw = cast(bytes | str | int | None, client.get(_queued_counter_key(tenant_id)))
        active_raw = cast(bytes | str | int | None, client.get(_active_counter_key(tenant_id)))
        queued = max(0, int(queued_raw or 0))
        active = max(0, int(active_raw or 0))
        q = Queue(settings.JOB_QUEUE_NAME, connection=client)
        failed_registry = FailedJobRegistry(queue=q)
        return {
            "mode": resolve_queue_mode(),
            "queue_name": settings.JOB_QUEUE_NAME,
            "tenant_queued": queued,
            "tenant_active": active,
            "global_failed_registry": len(failed_registry),
            "circuit_breakers": breakers,
        }
    except Exception:
        return {
            "mode": resolve_queue_mode(),
            "queue_name": settings.JOB_QUEUE_NAME,
            "tenant_queued": 0,
            "tenant_active": 0,
            "global_failed_registry": 0,
            "circuit_breakers": breakers,
        }


def enqueue_analysis_job(
    *,
    investigation_id: str,
    tenant_id: str,
    staging_path: str | None = None,
    ephemeral_raw: bool = False,
    run_enrichment: bool = False,
    force_rerun: bool = False,
    request_id: str | None = None,
    job_id: str | None = None,
) -> str:
    """Enqueue an asynchronous investigation job in RQ with retry backoff & per-tenant caps."""
    try:
        conn = get_redis_connection()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Background analysis queue is unavailable",
        ) from exc

    acquire_tenant_queue_slot(tenant_id, conn)
    assigned_job_id = job_id or f"snt-job-{uuid.uuid4()}"
    intervals = parse_retry_intervals()
    max_retries = max(0, int(settings.WORKER_MAX_RETRIES))
    retry_policy = Retry(max=max_retries, interval=intervals[: max(1, max_retries)]) if max_retries > 0 else None

    try:
        queue = Queue(settings.JOB_QUEUE_NAME, connection=conn)
        trace_carrier = inject_trace_context()
        job: Job = queue.enqueue(
            "app.services.worker_tasks.run_investigation_job",
            kwargs={
                "investigation_id": investigation_id,
                "tenant_id": tenant_id,
                "staging_path": staging_path,
                "ephemeral_raw": ephemeral_raw,
                "run_enrichment": run_enrichment,
                "force_rerun": force_rerun,
                "request_id": request_id,
                "job_id": assigned_job_id,
                "trace_carrier": trace_carrier or None,
            },
            job_id=assigned_job_id,
            job_timeout=max(5, int(settings.WORKER_JOB_TIMEOUT_SECONDS)),
            retry=retry_policy,
            result_ttl=3600,
            failure_ttl=86400 * 7,
            meta={
                "tenant_id": tenant_id,
                "investigation_id": investigation_id,
                "request_id": request_id or "",
            },
        )
        refresh_queue_depth_metrics()
        return str(job.id)
    except HTTPException:
        release_tenant_queue_slot(tenant_id, conn)
        raise
    except Exception as exc:
        release_tenant_queue_slot(tenant_id, conn)
        logger.exception("job_enqueue_failed investigation_id=%s", investigation_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to enqueue investigation analysis job",
        ) from exc


def requeue_investigation(
    db: Session,
    *,
    investigation_id: str,
    actor: AuthUser,
    request_id: str | None = None,
    run_enrichment: bool = False,
) -> Investigation:
    """Requeue a failed/partial/completed tenant investigation cleanly."""
    from app.services.worker_tasks import execute_investigation_pipeline

    repo = TenantRepository(db, actor.tenant_id)
    repo.require_active_organization()
    inv = repo.get_investigation_or_404(investigation_id)

    active_states = {
        InvestigationStatus.QUEUED.value,
        InvestigationStatus.PARSING.value,
        InvestigationStatus.ANALYZING.value,
        InvestigationStatus.ENRICHING.value,
    }
    if inv.status in active_states:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Investigation is already {inv.status}",
        )
    if not inv.artifacts or not inv.artifacts[0].file_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Raw email artifact is unavailable for requeue",
        )

    new_job_id = f"snt-requeue-{uuid.uuid4()}"
    transition_investigation_status(
        inv,
        InvestigationStatus.QUEUED,
        request_id=request_id or inv.request_id,
        job_id=new_job_id,
    )
    inv.queued_at = datetime.now(timezone.utc)
    record_audit_log(
        db,
        tenant_id=actor.tenant_id,
        action="investigation.requeued",
        resource_type="investigation",
        resource_id=inv.id,
        actor=actor,
        request_id=request_id,
        details={"job_id": new_job_id},
    )
    db.commit()

    mode = resolve_queue_mode()
    if mode == "redis":
        enqueue_analysis_job(
            investigation_id=inv.id,
            tenant_id=actor.tenant_id,
            staging_path=inv.artifacts[0].file_path,
            ephemeral_raw=False,
            run_enrichment=run_enrichment,
            force_rerun=True,
            request_id=request_id or inv.request_id,
            job_id=new_job_id,
        )
    else:
        execute_investigation_pipeline(
            db,
            investigation_id=inv.id,
            tenant_id=actor.tenant_id,
            raw_path=inv.artifacts[0].file_path,
            ephemeral_raw=False,
            run_enrichment=run_enrichment,
            force_rerun=True,
            request_id=request_id or inv.request_id,
            job_id=new_job_id,
        )
    db.refresh(inv)
    return inv


def list_tenant_dlq(
    db: Session,
    *,
    tenant_id: str,
    skip: int = 0,
    limit: int = 25,
) -> tuple[int, list[Investigation]]:
    """Return tenant-scoped failed or dead-lettered investigations with deterministic ordering."""
    repo = TenantRepository(db, tenant_id)
    repo.require_active_organization()
    query = repo.query_investigations().filter(
        (Investigation.status == InvestigationStatus.FAILED.value)
        | Investigation.dlq_at.is_not(None)
    )
    total = query.count()
    items = (
        query.order_by(Investigation.created_at.desc(), Investigation.id.asc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return total, items
