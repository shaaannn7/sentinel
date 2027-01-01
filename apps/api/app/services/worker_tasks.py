"""Isolated worker execution pipeline for parsing, deterministic scoring, enrichment, and DLQ tracking."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import importlib
import logging
import os
import socket
from typing import Any, Callable, Iterator, Optional

from rq import get_current_job
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.logging import (
    reset_job_id,
    reset_request_id,
    reset_tenant_id,
    set_job_id,
    set_request_id,
    set_tenant_id,
)
from app.core.metrics import record_investigation_outcome, refresh_queue_depth_metrics
from app.core.tracing import extract_trace_context, start_span
from app.db.session import SessionLocal
from app.models.investigation import Investigation
from app.services.analysis.orchestrator import (
    persist_analysis_output,
    run as run_deterministic_analysis,
    sync_parsed_artifact_children,
)
from app.services.analysis.stages import (
    TERMINAL_INVESTIGATION_STATES,
    InvestigationStatus,
    transition_investigation_status,
)
from app.services.artifact_storage import LocalArtifactStorage
from app.services.audit import record_audit_log
from app.services.email_parser import parse_email
from app.services.email_parser.models import ParsedEmail
from app.services.queue import (
    TenantConcurrencyLimitError,
    get_redis_connection,
    release_tenant_active_slot,
    release_tenant_queue_slot,
    try_acquire_tenant_active_slot,
)
from app.services.threat_intel import ThreatIntelProvider

logger = logging.getLogger(__name__)

_OFFLINE_ISOLATION_ACTIVE: ContextVar[bool] = ContextVar("sentinel_offline_isolation", default=False)
_SOCKET_GUARD_INSTALLED = False
_TEST_SESSION_FACTORY: Optional[Callable[[], Session]] = None


def set_worker_session_factory(factory: Optional[Callable[[], Session]]) -> None:
    """Allow test suites to inject a custom SQLAlchemy sessionmaker for RQ workers."""
    global _TEST_SESSION_FACTORY
    _TEST_SESSION_FACTORY = factory


def _resolve_session_factory() -> Callable[[], Session]:
    if _TEST_SESSION_FACTORY is not None:
        return _TEST_SESSION_FACTORY
    try:
        main_mod = importlib.import_module("app.main")
        main_engine = getattr(main_mod, "engine", None)
        if main_engine is not None:
            return sessionmaker(autocommit=False, autoflush=False, bind=main_engine)
    except Exception:
        logger.debug("Using default SessionLocal because app.main engine is unavailable", exc_info=True)
    return SessionLocal


def _install_socket_guard() -> None:
    """Install ContextVar-scoped outbound connection blocker without affecting other threads or DB sockets."""
    global _SOCKET_GUARD_INSTALLED
    if _SOCKET_GUARD_INSTALLED:
        return

    orig_connect = socket.socket.connect
    orig_create_connection = socket.create_connection

    def _guarded_connect(self: socket.socket, address: Any) -> None:
        if _OFFLINE_ISOLATION_ACTIVE.get():
            raise PermissionError("Outbound network access is disabled during isolated parsing/analysis")
        orig_connect(self, address)

    def _guarded_create_connection(address: tuple[Any, int], *args: Any, **kwargs: Any) -> socket.socket:
        if _OFFLINE_ISOLATION_ACTIVE.get():
            raise PermissionError("Outbound network access is disabled during isolated parsing/analysis")
        return orig_create_connection(address, *args, **kwargs)

    socket_mod: Any = socket
    socket_mod.socket.connect = _guarded_connect
    socket_mod.create_connection = _guarded_create_connection
    _SOCKET_GUARD_INSTALLED = True


@contextmanager
def offline_parsing_sandbox() -> Iterator[None]:
    """Block new outbound network socket connections inside the current execution context."""
    _install_socket_guard()
    token = _OFFLINE_ISOLATION_ACTIVE.set(True)
    try:
        yield
    finally:
        _OFFLINE_ISOLATION_ACTIVE.reset(token)


def apply_worker_resource_limits() -> tuple[int, int] | None:
    """Tighten soft RLIMIT_CPU relative to current CPU usage; return previous limits to restore."""
    try:
        import resource
    except ImportError:
        return None

    cpu_limit = max(5, int(settings.WORKER_CPU_LIMIT_SECONDS))
    try:
        # Compute relative to current process CPU usage so a long-lived worker isn't killed immediately.
        usage = resource.getrusage(resource.RUSAGE_SELF)
        deadline_cpu = int(usage.ru_utime + usage.ru_stime) + cpu_limit
        prev_soft, prev_hard = resource.getrlimit(resource.RLIMIT_CPU)
        new_soft = deadline_cpu if prev_hard == resource.RLIM_INFINITY else min(deadline_cpu, prev_hard)
        # Keep prev_hard intact so in-process callers (e.g., rq.SimpleWorker / pytest) can restore it.
        if prev_soft == resource.RLIM_INFINITY or new_soft < prev_soft:
            resource.setrlimit(resource.RLIMIT_CPU, (new_soft, prev_hard))
            return (prev_soft, prev_hard)
    except (OSError, ValueError):
        logger.debug("Unable to tighten RLIMIT_CPU in worker child", exc_info=True)
    return None


def _sync_artifact_children(
    db: Session,
    *,
    investigation: Investigation,
    parsed: ParsedEmail,
    tenant_id: str,
) -> None:
    """Persist parsed email metadata/children idempotently during worker execution."""
    if not investigation.artifacts:
        return
    sync_parsed_artifact_children(
        db,
        investigation=investigation,
        artifact=investigation.artifacts[0],
        parsed=parsed,
        tenant_id=tenant_id,
        replace_existing=True,
    )


def enrich_investigation_indicators(investigation: Investigation) -> list[dict]:
    """Enrich routable indicators using ThreatIntelProvider with SSRF gates."""
    provider = ThreatIntelProvider()
    results = []
    for indicator in investigation.indicators[: settings.MAX_INDICATORS]:
        if indicator.type == "IP":
            result = provider.lookup_ip(indicator.normalized_value)
        elif indicator.type == "DOMAIN":
            result = provider.lookup_domain(indicator.normalized_value)
        elif indicator.type == "URL":
            result = provider.lookup_url(indicator.normalized_value)
        else:
            continue
        indicator.threat_verdict = result.verdict
        indicator.reputation_score = result.confidence / 100.0
        results.append(result.to_dict())
    return results


def _cleanup_ephemeral_file(staging_path: str | None) -> None:
    if not staging_path:
        return
    try:
        storage_obj = None
        try:
            main_mod = importlib.import_module("app.main")
            storage_obj = getattr(main_mod, "storage", None)
        except Exception:
            storage_obj = None
        storage = storage_obj if isinstance(storage_obj, LocalArtifactStorage) else LocalArtifactStorage(settings.UPLOAD_DIR)
        storage.delete(staging_path)
    except Exception:
        logger.debug("Ephemeral staging cleanup skipped for %s", staging_path, exc_info=True)


def execute_investigation_pipeline(
    db: Session,
    *,
    investigation_id: str,
    tenant_id: str,
    raw_bytes: bytes | None = None,
    raw_path: str | None = None,
    parsed: ParsedEmail | None = None,
    ephemeral_raw: bool = False,
    run_enrichment: bool = True,
    force_rerun: bool = False,
    request_id: str | None = None,
    job_id: str | None = None,
    retry_exhausted: bool = True,
) -> dict[str, str]:
    """Run the full parsing -> analyzing -> enriching state machine for inline or worker execution."""
    inv = (
        db.query(Investigation)
        .filter(Investigation.id == investigation_id, Investigation.tenant_id == tenant_id)
        .first()
    )
    if inv is None:
        return {"status": "missing"}

    if not force_rerun and inv.status in TERMINAL_INVESTIGATION_STATES:
        return {"status": "skipped_idempotent", "state": inv.status}

    inv.attempt_count = int(inv.attempt_count or 0) + 1
    if job_id and not inv.job_id:
        inv.job_id = job_id
    if request_id:
        inv.request_id = request_id

    try:
        # 1. Parsing stage (offline sandbox enforced; no outbound network calls permitted)
        transition_investigation_status(inv, InvestigationStatus.PARSING, request_id=request_id)
        db.commit()

        with offline_parsing_sandbox():
            if parsed is None:
                payload = raw_bytes
                if payload is None:
                    source_path = raw_path or (inv.artifacts[0].file_path if inv.artifacts else "")
                    if not source_path or not os.path.isfile(source_path):
                        raise FileNotFoundError("Email artifact bytes unavailable for worker parsing")
                    with open(source_path, "rb") as handle:
                        payload = handle.read()
                parsed = parse_email(payload, max_mime_depth=settings.MAX_MIME_DEPTH)

        if raw_bytes is not None or raw_path is not None:
            _sync_artifact_children(db, investigation=inv, parsed=parsed, tenant_id=tenant_id)
            db.commit()

        # 2. Deterministic Analysis + Brain v2 Advisory stage (offline sandbox enforced; DB write outside sandbox)
        transition_investigation_status(inv, InvestigationStatus.ANALYZING, request_id=request_id)
        db.commit()
        with offline_parsing_sandbox():
            analysis_output = run_deterministic_analysis(parsed, investigation_id=inv.id, db=None, tenant_id=tenant_id)
        persist_analysis_output(db, inv.id, analysis_output, tenant_id=tenant_id)
        db.refresh(inv)

        # 3. Optional Threat Enrichment stage (network permitted strictly through SSRF gates)
        if run_enrichment:
            inv.status = InvestigationStatus.ENRICHING.value
            db.commit()
            try:
                enrich_investigation_indicators(inv)
                transition_investigation_status(inv, InvestigationStatus.COMPLETED, request_id=request_id)
            except Exception as enrich_exc:
                logger.warning(
                    "enrichment_partial_degradation investigation_id=%s err=%s",
                    inv.id,
                    type(enrich_exc).__name__,
                )
                warnings = list(inv.analysis_warnings or [])
                warnings.append(f"Enrichment degraded cleanly ({type(enrich_exc).__name__})")
                inv.analysis_warnings = warnings
                transition_investigation_status(
                    inv,
                    InvestigationStatus.PARTIAL,
                    error_class=type(enrich_exc).__name__,
                    error_message=str(enrich_exc)[:256],
                    request_id=request_id,
                )
        else:
            transition_investigation_status(inv, InvestigationStatus.COMPLETED, request_id=request_id)

        db.commit()
        record_investigation_outcome(inv.status, inv.verdict, source="worker")
        from app.services.outbound.dispatcher import trigger_post_analysis_outbound

        trigger_post_analysis_outbound(db, inv)
        return {"status": inv.status, "investigation_id": inv.id}

    except ValueError as non_retryable_exc:
        db.rollback()
        failed = (
            db.query(Investigation)
            .filter(Investigation.id == investigation_id, Investigation.tenant_id == tenant_id)
            .first()
        )
        if failed is not None:
            failed.status = InvestigationStatus.FAILED.value
            failed.error_class = type(non_retryable_exc).__name__[:128]
            failed.error_message = str(non_retryable_exc)[:256]
            failed.dlq_at = datetime.now(timezone.utc)
            if request_id:
                failed.request_id = request_id
            record_audit_log(
                db,
                tenant_id=tenant_id,
                action="investigation.failed",
                resource_type="investigation",
                resource_id=investigation_id,
                request_id=request_id,
                details={
                    "error_class": type(non_retryable_exc).__name__,
                    "attempt_count": failed.attempt_count,
                    "dlq": True,
                },
            )
            db.commit()
        record_investigation_outcome(InvestigationStatus.FAILED.value, "error", source="worker")
        if ephemeral_raw:
            _cleanup_ephemeral_file(raw_path)
        return {"status": InvestigationStatus.FAILED.value, "error_class": type(non_retryable_exc).__name__}

    except Exception as exc:
        db.rollback()
        failed = (
            db.query(Investigation)
            .filter(Investigation.id == investigation_id, Investigation.tenant_id == tenant_id)
            .first()
        )
        is_final = retry_exhausted
        if failed is not None:
            is_final = retry_exhausted or int(failed.attempt_count or 0) >= int(failed.max_attempts or 1)
            failed.status = InvestigationStatus.FAILED.value
            failed.error_class = type(exc).__name__[:128]
            failed.error_message = str(exc)[:256]
            if is_final:
                failed.dlq_at = datetime.now(timezone.utc)
                record_audit_log(
                    db,
                    tenant_id=tenant_id,
                    action="investigation.failed",
                    resource_type="investigation",
                    resource_id=investigation_id,
                    request_id=request_id,
                    details={
                        "error_class": type(exc).__name__,
                        "attempt_count": failed.attempt_count,
                        "dlq": True,
                    },
                )
            db.commit()
        if is_final:
            record_investigation_outcome(InvestigationStatus.FAILED.value, "error", source="worker")
        if ephemeral_raw and is_final:
            _cleanup_ephemeral_file(raw_path)
        raise

    finally:
        if ephemeral_raw and (inv is None or inv.status in {InvestigationStatus.COMPLETED.value, InvestigationStatus.PARTIAL.value}):
            _cleanup_ephemeral_file(raw_path)


def run_investigation_job(
    *,
    investigation_id: str,
    tenant_id: str,
    staging_path: str | None = None,
    ephemeral_raw: bool = False,
    run_enrichment: bool = True,
    force_rerun: bool = False,
    request_id: str | None = None,
    job_id: str | None = None,
    trace_carrier: dict[str, str] | None = None,
) -> dict[str, str]:
    """RQ worker entrypoint executing an investigation with rlimits, request_id, and fairness accounting."""
    token = set_request_id(request_id)
    tenant_token = set_tenant_id(tenant_id)
    job_token = set_job_id(job_id)
    parent_ctx = extract_trace_context(trace_carrier)
    conn = None
    active_acquired = False
    retry_exhausted = True

    current_job = None
    try:
        current_job = get_current_job()
        if current_job is not None:
            retries_left = getattr(current_job, "retries_left", 0) or 0
            retry_exhausted = int(retries_left) <= 0
    except Exception:
        retry_exhausted = True

    # Keep hard RLIMIT_CPU unchanged and restore soft limit after the job so rq.SimpleWorker/pytest
    # (which run jobs in-process without fork()) are never permanently clamped to 45 CPU seconds.
    prev_cpu_limits = apply_worker_resource_limits() if current_job is not None else None

    try:
        try:
            conn = get_redis_connection()
            try_acquire_tenant_active_slot(tenant_id, conn)
            active_acquired = True
        except TenantConcurrencyLimitError:
            raise
        except Exception:
            conn = None

        SessionFactory = _resolve_session_factory()
        with start_span(
            "sentinel.worker.investigation",
            parent_context=parent_ctx,
            attributes={
                "sentinel.investigation_id": investigation_id,
                "sentinel.tenant_id": tenant_id,
                "sentinel.request_id": request_id or "",
                "sentinel.job_id": job_id or "",
            },
        ):
            with SessionFactory() as db:
                return execute_investigation_pipeline(
                    db,
                    investigation_id=investigation_id,
                    tenant_id=tenant_id,
                    raw_path=staging_path,
                    ephemeral_raw=ephemeral_raw,
                    run_enrichment=run_enrichment,
                    force_rerun=force_rerun,
                    request_id=request_id,
                    job_id=job_id,
                    retry_exhausted=retry_exhausted,
                )
    finally:
        if prev_cpu_limits is not None:
            try:
                import resource

                resource.setrlimit(resource.RLIMIT_CPU, prev_cpu_limits)
            except (OSError, ValueError):
                logger.debug("Unable to restore RLIMIT_CPU after worker job", exc_info=True)
        if active_acquired and conn is not None:
            release_tenant_active_slot(tenant_id, conn)
        release_tenant_queue_slot(tenant_id, conn)
        refresh_queue_depth_metrics()
        reset_job_id(job_token)
        reset_tenant_id(tenant_token)
        reset_request_id(token)


def run_connector_sync_job(
    *,
    connector_id: str,
    tenant_id: str,
    request_id: str | None = None,
) -> dict[str, int | str]:
    """RQ worker entrypoint running a scheduled/background read-only pull connector sync."""
    from app.db.tenant import TenantRepository
    from app.services.connectors.base import record_connector_error, record_connector_success
    from app.services.connectors.gmail import sync_gmail_connector
    from app.services.connectors.imap import sync_imap_connector
    from app.services.connectors.m365_graph import sync_m365_connector

    token = set_request_id(request_id)
    tenant_token = set_tenant_id(tenant_id)
    try:
        SessionFactory = _resolve_session_factory()
        with SessionFactory() as db:
            repo = TenantRepository(db, tenant_id)
            repo.require_active_organization()
            connector = repo.get_connector_or_404(connector_id)
            if not connector.enabled:
                return {"status": "disabled", "connector_id": connector.id}

            runners = {
                "m365": sync_m365_connector,
                "gmail": sync_gmail_connector,
                "imap": sync_imap_connector,
            }
            runner = runners.get(connector.connector_type)
            if runner is None:
                return {"status": "unsupported", "connector_id": connector.id}

            try:
                summary = runner(db, connector, request_id=request_id)
                record_connector_success(connector)
                record_audit_log(
                    db,
                    tenant_id=tenant_id,
                    action="connector.worker_synced",
                    resource_type="mail_connector",
                    resource_id=connector.id,
                    request_id=request_id,
                    details={
                        "fetched": summary.fetched,
                        "ingested": summary.ingested,
                        "duplicates": summary.duplicates,
                    },
                )
                db.commit()
                return {
                    "status": "completed",
                    "connector_id": connector.id,
                    "fetched": summary.fetched,
                    "ingested": summary.ingested,
                    "duplicates": summary.duplicates,
                }
            except Exception as exc:
                record_connector_error(connector, exc)
                db.commit()
                raise
    finally:
        reset_tenant_id(tenant_token)
        reset_request_id(token)


def run_retention_purge_job(
    *,
    tenant_id: str | None = None,
    request_id: str | None = None,
    job_id: str | None = None,
) -> dict[str, Any]:
    """RQ/scheduled worker entrypoint enforcing per-tenant retention policies cleanly."""
    from app.services.retention import run_scheduled_retention_purge

    token = set_request_id(request_id)
    tenant_token = set_tenant_id(tenant_id)
    job_token = set_job_id(job_id)
    try:
        with start_span(
            "sentinel.worker.retention_purge",
            attributes={"sentinel.tenant_id": tenant_id or "all", "sentinel.request_id": request_id or ""},
        ):
            SessionFactory = _resolve_session_factory()
            with SessionFactory() as db:
                return run_scheduled_retention_purge(
                    db,
                    tenant_id=tenant_id,
                    request_id=request_id,
                )
    finally:
        reset_job_id(job_token)
        reset_tenant_id(tenant_token)
        reset_request_id(token)
