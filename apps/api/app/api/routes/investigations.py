"""Investigation API endpoints with RBAC, rate limiting, bounded pagination, and secure reporting."""

from __future__ import annotations

import asyncio
import hashlib
import html
import importlib
import json
import logging
from datetime import datetime
import uuid
from typing import Any, Literal, Optional

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status as http_status,
)
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from sqlalchemy import func, or_
from sqlalchemy.orm import Session, sessionmaker

from app.core.auth import AuthUser
from app.core.config import settings
from app.core.limiter import limiter
from app.core.permissions import require_permission
from app.db.session import get_db
from app.db.tenant import TenantRepository
from app.models.ai_audit import AIAudit
from app.models.email_artifact import EmailArtifact, EmailHeader
from app.models.investigation import Investigation
from app.models.tenant import DEFAULT_TENANT_ID
from app.schemas.investigation import (
    AIAuditSchema,
    InvestigationDeleteResponse,
    InvestigationDetailResponse,
    InvestigationListResponse,
)
from app.services.ai_investigation import run_investigation_ai
from app.services.llm_provider import LLMProvider
from app.services.outbound.dispatcher import trigger_post_analysis_outbound
from app.services.scoring.rules import get_rule_rationale
from app.services.analysis.orchestrator import (
    create_investigation_records,
    create_queued_investigation_records,
    run as run_deterministic_analysis,
)
from app.services.analysis.stages import TERMINAL_INVESTIGATION_STATES, normalize_investigation_status_filter
from app.services.artifact_storage import cleanup_stored_artifacts
from app.services.audit import record_audit_log
from app.services.email_parser import parse_email
from app.services.queue import enqueue_analysis_job, requeue_investigation, resolve_queue_mode
from app.services.resilience import CircuitBreakerOpenError
from app.services.threat_intel import ThreatIntelProvider

router = APIRouter(
    prefix="/api/v1/investigations",
    tags=["investigations"],
)
logger = logging.getLogger(__name__)


def get_investigation_or_404(
    db: Session,
    investigation_id: str,
    tenant_id: str = DEFAULT_TENANT_ID,
) -> Investigation:
    """Get tenant-scoped investigation by id or external_id, raise 404 if not found."""
    return TenantRepository(db, tenant_id).get_investigation_or_404(investigation_id)


@router.post("", response_model=InvestigationDetailResponse)
@limiter.limit(settings.RATE_LIMIT_UPLOAD)
async def create_investigation(
    request: Request,
    response: Response,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:create")),
):
    """Upload a .eml file and either queue async worker analysis (202) or execute inline (200)."""
    from app import main as app_main

    repo = TenantRepository(db, user.tenant_id)
    org = repo.require_active_organization()

    if not file.filename or not file.filename.lower().endswith(".eml"):
        raise HTTPException(status_code=400, detail="Only .eml files are accepted")

    max_size = settings.MAX_UPLOAD_SIZE
    chunks: list[bytes] = []
    total_size = 0
    while chunk := await file.read(1024 * 1024):
        total_size += len(chunk)
        if total_size > max_size:
            raise HTTPException(
                status_code=413,
                detail=f"File size exceeds max allowed {max_size} bytes",
            )
        chunks.append(chunk)
    contents = b"".join(chunks)
    if not contents:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")

    inv_id = str(uuid.uuid4())
    ext_id = f"INV-{inv_id[:8].upper()}"
    req_id = getattr(request.state, "request_id", None)
    retain_raw = bool(settings.STORE_RAW_EMAIL and org.store_raw_email)

    if resolve_queue_mode() == "redis":
        staging_path: str = ""
        file_path = ""
        sha256 = hashlib.sha256(contents).hexdigest()
        file_size = len(contents)
        ephemeral_raw = False
        try:
            if retain_raw:
                file_path, sha256, file_size = app_main.storage.store(
                    file.filename, contents, tenant_id=user.tenant_id
                )
                staging_path = file_path
            else:
                staging_path = app_main.storage.store_ephemeral_staging(
                    file.filename, contents, tenant_id=user.tenant_id
                )
                ephemeral_raw = True
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("artifact_storage_failed request_id=%s", req_id)
            raise HTTPException(
                status_code=500,
                detail="Unable to store the email artifact",
                headers={"X-Request-ID": req_id} if req_id else None,
            ) from exc

        job_id = f"snt-job-{uuid.uuid4()}"
        investigation, _artifact = create_queued_investigation_records(
            db,
            investigation_id=inv_id,
            external_id=ext_id,
            filename=file.filename,
            file_path=file_path,
            file_size=file_size,
            sha256=sha256,
            tenant_id=user.tenant_id,
            job_id=job_id,
            request_id=req_id,
        )
        db.commit()
        try:
            enqueue_analysis_job(
                investigation_id=inv_id,
                tenant_id=user.tenant_id,
                staging_path=staging_path,
                ephemeral_raw=ephemeral_raw,
                run_enrichment=False,
                force_rerun=False,
                request_id=req_id,
                job_id=job_id,
            )
        except Exception:
            # Remove DB row + staged artifact on enqueue rejection (e.g. 429 queue full / 503 Redis down).
            db.delete(investigation)
            db.commit()
            if staging_path:
                app_main.storage.delete(staging_path)
            raise

        record_audit_log(
            db,
            tenant_id=user.tenant_id,
            action="investigation.queued",
            resource_type="investigation",
            resource_id=inv_id,
            actor=user,
            request=request,
            details={
                "external_id": ext_id,
                "job_id": job_id,
                "artifact_sha256": sha256,
                "store_raw_email": retain_raw,
            },
        )
        db.commit()
        db.refresh(investigation)
        response.status_code = http_status.HTTP_202_ACCEPTED
        return investigation

    # Inline single-user / CLI / no-Redis path: parse before store so invalid uploads leave zero files.
    try:
        parsed = parse_email(contents, max_mime_depth=settings.MAX_MIME_DEPTH)
    except Exception as exc:
        logger.exception("email_parse_failed request_id=%s", req_id)
        raise HTTPException(
            status_code=400,
            detail="Unable to parse the email artifact",
            headers={"X-Request-ID": req_id} if req_id else None,
        ) from exc

    try:
        if retain_raw:
            file_path, sha256, file_size = app_main.storage.store(
                file.filename, contents, tenant_id=user.tenant_id
            )
        else:
            file_path = ""
            sha256 = hashlib.sha256(contents).hexdigest()
            file_size = len(contents)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("artifact_storage_failed request_id=%s", req_id)
        raise HTTPException(
            status_code=500,
            detail="Unable to store the email artifact",
            headers={"X-Request-ID": req_id} if req_id else None,
        ) from exc

    investigation, _artifact = create_investigation_records(
        db,
        investigation_id=inv_id,
        external_id=ext_id,
        subject=parsed.subject,
        sender=parsed.from_addr,
        filename=file.filename,
        file_path=file_path,
        file_size=file_size,
        sha256=sha256,
        parsed=parsed,
        tenant_id=user.tenant_id,
        request_id=req_id,
    )
    _enrich_investigation_indicators(investigation)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="investigation.created",
        resource_type="investigation",
        resource_id=investigation.id,
        actor=user,
        request=request,
        details={
            "external_id": investigation.external_id,
            "verdict": investigation.verdict,
            "risk_score": investigation.risk_score,
            "artifact_sha256": sha256,
            "store_raw_email": bool(file_path),
        },
    )
    db.commit()
    db.refresh(investigation)
    trigger_post_analysis_outbound(db, investigation)
    return investigation


@router.post("/{investigation_id}/analyze", response_model=InvestigationDetailResponse)
@limiter.limit(settings.RATE_LIMIT_EXPENSIVE)
async def analyze_investigation(
    request: Request,
    response: Response,
    investigation_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:analyze")),
):
    """Run (or rerun) deterministic analysis via RQ queue (202) or inline (200)."""
    req_id = getattr(request.state, "request_id", None)
    if resolve_queue_mode() == "redis":
        inv = requeue_investigation(db, investigation_id=investigation_id, actor=user, request_id=req_id)
        response.status_code = http_status.HTTP_202_ACCEPTED
        return inv

    investigation = get_investigation_or_404(db, investigation_id, tenant_id=user.tenant_id)
    if not investigation.artifacts:
        raise HTTPException(status_code=409, detail="No email artifact available")
    artifact = investigation.artifacts[0]
    if not artifact.file_path:
        raise HTTPException(status_code=409, detail="Raw email artifact was not retained (STORE_RAW_EMAIL=false)")
    try:
        with open(artifact.file_path, "rb") as handle:
            parsed = parse_email(handle.read(), max_mime_depth=settings.MAX_MIME_DEPTH)
        run_deterministic_analysis(parsed, investigation_id=investigation.id, db=db, tenant_id=user.tenant_id)
        _enrich_investigation_indicators(investigation)
        db.commit()
        db.refresh(investigation)
        return investigation
    except OSError as exc:
        logger.exception("artifact_unavailable investigation_id=%s request_id=%s", investigation_id, req_id)
        raise HTTPException(
            status_code=503,
            detail="The stored email artifact is unavailable",
            headers={"X-Request-ID": req_id} if req_id else None,
        ) from exc


@router.post("/{investigation_id}/requeue", response_model=InvestigationDetailResponse)
@limiter.limit(settings.RATE_LIMIT_EXPENSIVE)
async def requeue_investigation_endpoint(
    request: Request,
    response: Response,
    investigation_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:analyze")),
):
    """Requeue a failed or completed investigation for background processing."""
    req_id = getattr(request.state, "request_id", None)
    inv = requeue_investigation(db, investigation_id=investigation_id, actor=user, request_id=req_id)
    if resolve_queue_mode() == "redis":
        response.status_code = http_status.HTTP_202_ACCEPTED
    return inv


@router.post("/{investigation_id}/ai-analysis", response_model=InvestigationDetailResponse)
@limiter.limit(settings.RATE_LIMIT_EXPENSIVE)
async def analyze_investigation_with_ai(
    request: Request,
    investigation_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("ai:run")),
):
    """Run optional bounded AI enrichment; deterministic results remain authoritative."""
    repo = TenantRepository(db, user.tenant_id)
    org = repo.require_active_organization()
    investigation = repo.get_investigation_or_404(investigation_id)
    provider = LLMProvider()
    if getattr(provider, "is_external", False) and not bool(getattr(org, "allow_third_party_ai", False)):
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail=(
                "Third-party AI content processing is disabled by organization policy "
                "(set allow_third_party_ai=true via PATCH /api/v1/tenant/settings to allow external transfer)"
            ),
        )
    run_investigation_ai(db, investigation)
    db.commit()
    db.refresh(investigation)
    return investigation


@router.get("/{investigation_id}/ai-reports")
async def get_ai_reports(
    investigation_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """Return validated AI audit outputs without exposing raw model text."""
    investigation = get_investigation_or_404(db, investigation_id, tenant_id=user.tenant_id)
    audits = TenantRepository(db, user.tenant_id).query_ai_audits(investigation.id).filter(
        AIAudit.output.is_not(None),
    ).order_by(AIAudit.created_at.asc()).all()
    # Return the validated public shape only; AIAudit.raw_output can contain
    # sensitive email-derived prompt/response content and must not be exposed.
    return {
        "investigation_id": investigation.id,
        "reports": [AIAuditSchema.model_validate(audit).model_dump(mode="json") for audit in audits],
    }


@router.post("/{investigation_id}/enrich")
@limiter.limit(settings.RATE_LIMIT_EXPENSIVE)
async def enrich_indicators(
    request: Request,
    investigation_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("enrich:run")),
):
    """Enrich globally routable indicators using the configured provider boundary."""
    investigation = get_investigation_or_404(db, investigation_id, tenant_id=user.tenant_id)
    try:
        results = _enrich_investigation_indicators(investigation)
    except CircuitBreakerOpenError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc
    db.commit()
    return {"investigation_id": investigation.id, "results": results}


def _enrich_investigation_indicators(investigation: Investigation) -> list[dict]:
    """Apply the normalized threat-intel contract with SSRF gating."""
    provider = ThreatIntelProvider()
    results = []
    # Cap indicators to enrich at once
    for indicator in investigation.indicators[:settings.MAX_INDICATORS]:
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


def _format_etag(fingerprint: str) -> str:
    digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:32]
    return f'"{digest}"'


def _matches_if_none_match(header_val: Optional[str], current_etag: str) -> bool:
    if not header_val:
        return False
    for raw_part in header_val.split(","):
        candidate_tag = raw_part.strip()
        if candidate_tag == "*":
            return True
        normalized = candidate_tag[2:].strip() if candidate_tag.startswith("W/") else candidate_tag
        if normalized == current_etag:
            return True
    return False


def _open_sse_poll_session() -> Session:
    main_mod = importlib.import_module("app.main")
    app_obj = getattr(main_mod, "app", None)
    if app_obj is not None:
        override = getattr(app_obj, "dependency_overrides", {}).get(get_db)
        if callable(override):
            sess = override()
            if isinstance(sess, Session):
                return sess
    main_engine = getattr(main_mod, "engine", None)
    if main_engine is not None:
        return sessionmaker(autocommit=False, autoflush=False, bind=main_engine)()
    from app.db.session import SessionLocal
    return SessionLocal()


@router.get("", response_model=InvestigationListResponse)
async def list_investigations(
    request: Request,
    response: Response,
    skip: int = Query(default=0, ge=0, description="Offset for pagination"),
    limit: int = Query(default=25, ge=1, le=100, description="Page size (max 100)"),
    verdict: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    min_score: Optional[float] = Query(default=None, ge=0.0, le=100.0),
    max_score: Optional[float] = Query(default=None, ge=0.0, le=100.0),
    mailbox: Optional[str] = Query(default=None, max_length=255),
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
    sort_by: Literal["created_at", "risk_score", "verdict", "status"] = Query(default="created_at"),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """List investigations with bounded pagination, filtering, sorting, and conditional ETag support."""
    query = TenantRepository(db, user.tenant_id).query_investigations()
    if verdict:
        query = query.filter(Investigation.verdict == verdict.lower())
    if status:
        query = query.filter(Investigation.status == normalize_investigation_status_filter(status))
    if min_score is not None:
        query = query.filter(Investigation.risk_score >= min_score)
    if max_score is not None:
        query = query.filter(Investigation.risk_score <= max_score)
    if start_date is not None:
        start_naive = start_date.replace(tzinfo=None) if start_date.tzinfo else start_date
        query = query.filter(Investigation.created_at >= start_naive)
    if end_date is not None:
        end_naive = end_date.replace(tzinfo=None) if end_date.tzinfo else end_date
        query = query.filter(Investigation.created_at <= end_naive)
    if mailbox and mailbox.strip():
        escaped = mailbox.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        mailbox_header_ids = (
            db.query(EmailArtifact.investigation_id)
            .join(EmailHeader, EmailHeader.artifact_id == EmailArtifact.id)
            .filter(
                EmailArtifact.tenant_id == user.tenant_id,
                func.lower(EmailHeader.name).in_(["to", "from", "delivered-to", "reply-to"]),
                EmailHeader.value.ilike(pattern, escape="\\"),
            )
        )
        query = query.filter(
            or_(
                Investigation.sender.ilike(pattern, escape="\\"),
                Investigation.subject.ilike(pattern, escape="\\"),
                Investigation.external_id.ilike(pattern, escape="\\"),
                Investigation.id.in_(mailbox_header_ids),
            )
        )

    sort_columns = {
        "created_at": Investigation.created_at,
        "risk_score": Investigation.risk_score,
        "verdict": Investigation.verdict,
        "status": Investigation.status,
    }
    sort_col = sort_columns[sort_by]
    primary_order = sort_col.asc() if sort_order == "asc" else sort_col.desc()

    total = query.count()
    items = query.order_by(primary_order, Investigation.id.asc()).offset(skip).limit(limit).all()

    fingerprint_rows = "|".join(
        f"{item.id}:{item.status}:{item.verdict}:{item.updated_at.isoformat() if item.updated_at else ''}"
        for item in items
    )
    filter_sig = f"{verdict or ''}:{status or ''}:{min_score}:{max_score}:{mailbox or ''}:{start_date or ''}:{end_date or ''}:{sort_by}:{sort_order}"
    etag = _format_etag(f"{user.tenant_id}|{total}|{skip}|{limit}|{filter_sig}|{fingerprint_rows}")
    if _matches_if_none_match(request.headers.get("if-none-match"), etag):
        return Response(status_code=http_status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag, "Cache-Control": "no-cache"})
    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = "no-cache"
    return {"total": total, "items": items}


@router.get("/{investigation_id}", response_model=InvestigationDetailResponse)
async def get_investigation(
    request: Request,
    response: Response,
    investigation_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """Get full details of an investigation with conditional ETag / 304 Not Modified support."""
    inv = get_investigation_or_404(db, investigation_id, tenant_id=user.tenant_id)
    updated_str = inv.updated_at.isoformat() if inv.updated_at else ""
    etag = _format_etag(
        f"{inv.tenant_id}|{inv.id}|{inv.status}|{inv.verdict}|{inv.risk_score}|"
        f"{inv.attempt_count}|{updated_str}|{len(inv.findings)}|{len(inv.ai_audits)}"
    )
    if _matches_if_none_match(request.headers.get("if-none-match"), etag):
        return Response(status_code=http_status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag, "Cache-Control": "no-cache"})
    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = "no-cache"
    return inv


@router.get("/{investigation_id}/events")
async def stream_investigation_events(
    investigation_id: str,
    poll_interval_seconds: float = Query(default=0.5, ge=0.05, le=5.0),
    max_events: int = Query(default=120, ge=1, le=600),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """Stream tenant-scoped investigation progress updates via Server-Sent Events (SSE)."""
    initial = get_investigation_or_404(db, investigation_id, tenant_id=user.tenant_id)
    resolved_id = initial.id
    tenant_id = user.tenant_id

    def _snapshot_payload(row: Investigation) -> dict[str, Any]:
        return {
            "id": row.id,
            "external_id": row.external_id,
            "status": row.status,
            "verdict": row.verdict,
            "risk_score": row.risk_score,
            "attempt_count": row.attempt_count,
            "error_class": row.error_class,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        }

    async def _event_generator():
        last_signature: tuple[Any, ...] | None = None
        for step in range(max_events):
            with _open_sse_poll_session() as poll_db:
                row = (
                    poll_db.query(Investigation)
                    .filter(Investigation.id == resolved_id, Investigation.tenant_id == tenant_id)
                    .first()
                )
                if row is None:
                    yield f"event: deleted\ndata: {json.dumps({'id': resolved_id})}\n\n"
                    return
                payload = _snapshot_payload(row)
                signature = (
                    payload["status"],
                    payload["attempt_count"],
                    payload["verdict"],
                    payload["updated_at"],
                )
                is_terminal = row.status in TERMINAL_INVESTIGATION_STATES

            if signature != last_signature:
                event_name = "complete" if is_terminal else "status"
                yield f"event: {event_name}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"
                last_signature = signature
            elif is_terminal:
                yield f"event: complete\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"
                return
            else:
                yield ": heartbeat\n\n"

            if is_terminal or step == max_events - 1:
                return
            await asyncio.sleep(poll_interval_seconds)

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.delete("/{investigation_id}", response_model=InvestigationDeleteResponse)
async def delete_investigation(
    request: Request,
    investigation_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:delete")),
):
    """Delete a tenant-scoped investigation, its child records, and any stored raw email artifacts."""
    from app import main as app_main

    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    inv = repo.get_investigation_or_404(investigation_id)
    inv_id = inv.id
    ext_id = inv.external_id
    artifact_paths = repo.delete_investigation(inv)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="investigation.deleted",
        resource_type="investigation",
        resource_id=inv_id,
        actor=user,
        request=request,
        details={"external_id": ext_id, "artifact_count": len(artifact_paths)},
    )
    db.commit()
    deleted_artifacts = cleanup_stored_artifacts(getattr(app_main, "storage", None), artifact_paths)
    return InvestigationDeleteResponse(
        investigation_id=inv_id,
        external_id=ext_id,
        deleted_artifacts=deleted_artifacts,
    )


@router.get("/{investigation_id}/report")
async def generate_investigation_report(
    request: Request,
    investigation_id: str,
    format: str = Query(default="json", pattern="^(json|html)$"),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """Generate a clean, sanitized forensic report in JSON or isolated HTML."""
    inv = get_investigation_or_404(db, investigation_id, tenant_id=user.tenant_id)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="investigation.report_exported",
        resource_type="investigation",
        resource_id=inv.id,
        actor=user,
        request=request,
        details={"format": format, "external_id": inv.external_id},
    )
    db.commit()

    findings_list: list[dict[str, Any]] = [
        {
            "rule_id": getattr(f, "rule_id", None),
            "severity": f.severity,
            "category": f.category,
            "title": f.title,
            "description": f.description,
            "rationale": get_rule_rationale(getattr(f, "rule_id", None)),
            "points": f.points,
        }
        for f in inv.findings
    ]
    rule_breakdown: list[dict[str, Any]] = [
        {
            "rule_id": f["rule_id"] or "UNSPECIFIED",
            "category": f["category"],
            "points": f["points"],
            "title": f["title"],
            "rationale": f["rationale"],
        }
        for f in findings_list
    ]
    indicators_list: list[dict[str, Any]] = [
        {
            "type": i.type,
            "value": i.normalized_value,
            "threat_verdict": i.threat_verdict,
            "reputation_score": i.reputation_score,
            "is_private": i.is_private,
        }
        for i in inv.indicators
    ]
    report_data: dict[str, Any] = {
        "id": inv.id,
        "external_id": inv.external_id,
        "status": inv.status,
        "subject": inv.subject,
        "sender": inv.sender,
        "verdict": inv.verdict,
        "risk_score": inv.risk_score,
        "confidence": inv.confidence,
        "confidence_level": inv.confidence_level,
        "score_version": getattr(inv, "score_version", "2026.10"),
        "needs_review": str(inv.verdict).lower() in {"suspicious", "inconclusive"},
        "score_breakdown": inv.score_breakdown,
        "rule_breakdown": rule_breakdown,
        "summary": inv.summary,
        "created_at": inv.created_at.isoformat() if inv.created_at else None,
        "findings": findings_list,
        "indicators": indicators_list,
        "authentication": [
            {"protocol": a.protocol, "result": a.result}
            for a in inv.auth_results
        ],
    }

    if format == "json":
        return JSONResponse(content=report_data)

    # Isolated HTML Report with Strict Sanitization and No-Script CSP
    safe_subj = html.escape(inv.subject or "(No Subject)")
    safe_sender = html.escape(inv.sender or "(Unknown Sender)")
    safe_verdict = html.escape(inv.verdict.upper())
    safe_id = html.escape(inv.external_id)
    safe_score = f"{inv.risk_score:.1f}"

    findings_html = "".join(
        f"<tr><td><code>{html.escape(str(f.get('rule_id') or '-'))}</code></td>"
        f"<td>{html.escape(str(f['severity']))}</td><td>{html.escape(str(f['category']))}</td>"
        f"<td>{html.escape(str(f['title']))} (+{int(f['points'])})</td><td>{html.escape(str(f['description']))}</td></tr>"
        for f in findings_list
    ) or "<tr><td colspan='5'>No findings detected.</td></tr>"

    indicators_html = "".join(
        f"<tr><td>{html.escape(str(i['type']))}</td><td><code>{html.escape(str(i['value']))}</code></td>"
        f"<td>{html.escape(str(i['threat_verdict']))}</td></tr>"
        for i in indicators_list[:50]
    ) or "<tr><td colspan='3'>No indicators found.</td></tr>"

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SENTINEL Forensic Report - {safe_id}</title>
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; sandbox;">
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem; background: #0b0f19; color: #f1f5f9; }}
    h1, h2 {{ color: #57d8ff; }}
    .badge {{ display: inline-block; padding: 0.25rem 0.75rem; border-radius: 4px; font-weight: bold; background: #1e293b; color: #f87171; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; margin-bottom: 2rem; }}
    th, td {{ border: 1px solid #334155; padding: 0.5rem; text-align: left; }}
    th {{ background: #1e293b; color: #94a3b8; }}
    code {{ color: #38bdf8; font-family: monospace; }}
  </style>
</head>
<body>
  <h1>SENTINEL Forensic Investigation Report</h1>
  <p><strong>ID:</strong> {safe_id} | <strong>Verdict:</strong> <span class="badge">{safe_verdict}</span> | <strong>Score:</strong> {safe_score}/100</p>
  <p><strong>Subject:</strong> {safe_subj}</p>
  <p><strong>Sender:</strong> {safe_sender}</p>
  <h2>Key Findings</h2>
  <table>
    <thead><tr><th>Rule ID</th><th>Severity</th><th>Category</th><th>Title</th><th>Description</th></tr></thead>
    <tbody>{findings_html}</tbody>
  </table>
  <h2>Indicators of Compromise</h2>
  <table>
    <thead><tr><th>Type</th><th>Value</th><th>Verdict</th></tr></thead>
    <tbody>{indicators_html}</tbody>
  </table>
</body>
</html>"""

    return HTMLResponse(
        content=html_content,
        headers={
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox;",
            "X-Content-Type-Options": "nosniff",
        },
    )
