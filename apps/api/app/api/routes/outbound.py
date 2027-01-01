"""API routes for tenant-scoped outbound integrations, notifications, webhooks, and delivery logs."""

from __future__ import annotations

from datetime import datetime
import logging
from typing import Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.auth import AuthUser
from app.core.config import settings
from app.core.permissions import require_permission
from app.db.session import get_db
from app.db.tenant import TenantRepository
from app.models.analysis import Evidence
from app.models.investigation import Investigation
from app.models.outbound import AnalystFeedback, OutboundDeliveryLog, OutboundIntegration
from app.schemas.outbound import (
    DeliveryLogListResponse,
    DeliveryLogResponse,
    FeedbackCreateRequest,
    FeedbackListResponse,
    FeedbackResponse,
    OutboundDispatchRequest,
    OutboundDispatchResponse,
    OutboundIntegrationCreateRequest,
    OutboundIntegrationListResponse,
    OutboundIntegrationResponse,
    OutboundIntegrationUpdateRequest,
)
from app.services.audit import record_audit_log
from app.services.connectors.base import validate_connector_endpoint
from app.services.connectors.secrets import (
    seal_outbound_credentials,
    unseal_outbound_credentials,
)
from app.services.outbound.defang import (
    bounded_risk_score,
    resolve_model_version,
    sanitize_single_line,
)
from app.services.outbound.dispatcher import (
    dispatch_for_integration,
    dispatch_investigation_events,
)
from app.services.outbound.http_client import resolve_integration_url
from app.services.outbound.siem import (
    export_cef_lines,
    export_jsonl_lines,
    export_stix_bundle,
    safe_export_filename,
)

logger = logging.getLogger(__name__)
router = APIRouter(tags=["outbound"])


def require_outbound_enabled() -> None:
    """Fail closed when OUTBOUND_INTEGRATIONS_ENABLED is false."""
    if not settings.OUTBOUND_INTEGRATIONS_ENABLED:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Outbound integrations are disabled "
                "(set OUTBOUND_INTEGRATIONS_ENABLED=true with CREDENTIALS_MASTER_KEY to enable)"
            ),
        )


def _validate_integration_policy(
    *,
    integration_type: str,
    config: dict,
    credentials: dict,
) -> None:
    """Validate SSRF-safe target endpoints and required fields at integration create/update time."""
    raw_url = str(
        credentials.get("webhook_url")
        or config.get("webhook_url")
        or config.get("url")
        or config.get("base_url")
        or ""
    ).strip()
    if raw_url:
        try:
            validate_connector_endpoint(raw_url)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    elif integration_type in {"slack", "teams", "webhook", "jira", "servicenow"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Integration type {integration_type!r} requires a valid target URL",
        )

    if integration_type == "jira" and not str(config.get("project_key") or "").strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Jira integration requires config.project_key",
        )
    if integration_type == "servicenow":
        table = str(config.get("table") or "incident").strip()
        if not table.replace("_", "").isalnum():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="ServiceNow table name contains disallowed characters",
            )


def _build_synthetic_test_investigation(tenant_id: str) -> Investigation:
    inv = Investigation(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        external_id="INV-OUTBOUND-TEST",
        status="completed",
        subject="Verify account at https://paypa1-example.test/login",
        sender="alerts@paypa1-example.test",
        verdict="suspicious",
        risk_score=74.5,
        confidence=88.0,
        confidence_level="HIGH",
        score_version="2026.10",
    )
    inv.evidence = [
        Evidence(
            id="EV-TEST-1",
            tenant_id=tenant_id,
            investigation_id=inv.id,
            type="url_reputation",
            source="outbound_test",
            value="https://paypa1-example.test/login",
            description="Connectivity probe for lookalike URL https://paypa1-example.test/login",
        )
    ]
    return inv


@router.post(
    "/api/v1/integrations",
    response_model=OutboundIntegrationResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_outbound_enabled)],
)
def create_outbound_integration(
    request: Request,
    payload: OutboundIntegrationCreateRequest,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("integrations:manage")),
):
    """Create a tenant-scoped outbound integration with encrypted credentials."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    _validate_integration_policy(
        integration_type=payload.integration_type,
        config=payload.config,
        credentials=payload.credentials,
    )

    integration = OutboundIntegration(
        id=str(uuid.uuid4()),
        tenant_id=user.tenant_id,
        name=payload.name.strip(),
        integration_type=payload.integration_type,
        enabled=payload.enabled,
        rules=dict(payload.rules),
        config=dict(payload.config),
        health_status="unknown",
    )
    db.add(integration)
    seal_outbound_credentials(db, integration, dict(payload.credentials))
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="integration.created",
        resource_type="outbound_integration",
        resource_id=integration.id,
        actor=user,
        request=request,
        details={"integration_type": integration.integration_type, "enabled": integration.enabled},
    )
    db.commit()
    db.refresh(integration)
    return integration


@router.get(
    "/api/v1/integrations",
    response_model=OutboundIntegrationListResponse,
    dependencies=[Depends(require_outbound_enabled)],
)
def list_outbound_integrations(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("integrations:read")),
):
    """List tenant-scoped outbound integrations with masked credentials."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    query = repo.query_outbound_integrations().order_by(
        OutboundIntegration.created_at.desc(), OutboundIntegration.id.desc()
    )
    total = query.count()
    items = [OutboundIntegrationResponse.model_validate(i) for i in query.offset(skip).limit(limit).all()]
    return OutboundIntegrationListResponse(items=items, total=total, skip=skip, limit=limit)


@router.get(
    "/api/v1/integrations/{integration_id}",
    response_model=OutboundIntegrationResponse,
    dependencies=[Depends(require_outbound_enabled)],
)
def get_outbound_integration(
    integration_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("integrations:read")),
):
    """Fetch a single tenant-scoped outbound integration without decrypting secrets."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    return repo.get_outbound_integration_or_404(integration_id)


@router.patch(
    "/api/v1/integrations/{integration_id}",
    response_model=OutboundIntegrationResponse,
    dependencies=[Depends(require_outbound_enabled)],
)
def update_outbound_integration(
    integration_id: str,
    request: Request,
    payload: OutboundIntegrationUpdateRequest,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("integrations:manage")),
):
    """Update outbound integration rules, config, enablement, or rotated credentials."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    integration = repo.get_outbound_integration_or_404(integration_id)

    new_config = dict(payload.config) if payload.config is not None else dict(integration.config or {})
    effective_creds = (
        dict(payload.credentials)
        if payload.credentials is not None
        else unseal_outbound_credentials(db, integration)
    )
    _validate_integration_policy(
        integration_type=integration.integration_type,
        config=new_config,
        credentials=effective_creds,
    )

    if payload.name is not None:
        integration.name = payload.name.strip()
    if payload.enabled is not None:
        integration.enabled = payload.enabled
    if payload.rules is not None:
        integration.rules = dict(payload.rules)
    if payload.config is not None:
        integration.config = new_config
    if payload.credentials is not None:
        seal_outbound_credentials(db, integration, dict(payload.credentials))

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="integration.updated",
        resource_type="outbound_integration",
        resource_id=integration.id,
        actor=user,
        request=request,
        details={"integration_type": integration.integration_type, "enabled": integration.enabled},
    )
    db.commit()
    db.refresh(integration)
    return integration


@router.delete(
    "/api/v1/integrations/{integration_id}",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_outbound_enabled)],
)
def delete_outbound_integration(
    integration_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("integrations:manage")),
):
    """Delete a tenant-scoped outbound integration and its delivery history."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    integration = repo.get_outbound_integration_or_404(integration_id)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="integration.deleted",
        resource_type="outbound_integration",
        resource_id=integration.id,
        actor=user,
        request=request,
        details={"integration_type": integration.integration_type},
    )
    db.delete(integration)
    db.commit()
    return {"deleted": True, "integration_id": integration_id}


@router.post(
    "/api/v1/integrations/{integration_id}/test",
    response_model=DeliveryLogResponse,
    dependencies=[Depends(require_outbound_enabled)],
)
def test_outbound_integration(
    integration_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("integrations:manage")),
):
    """Send a synthetic defanged connectivity test payload for an outbound integration."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    integration = repo.get_outbound_integration_or_404(integration_id)
    try:
        creds = unseal_outbound_credentials(db, integration)
        resolve_integration_url(integration, creds)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    synthetic_inv = _build_synthetic_test_investigation(user.tenant_id)
    log = dispatch_for_integration(
        db,
        integration=integration,
        inv=synthetic_inv,
        event_type="outbound.test",
        link_investigation=False,
    )
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="integration.tested",
        resource_type="outbound_integration",
        resource_id=integration.id,
        actor=user,
        request=request,
        details={"status": log.status, "http_status": log.http_status},
    )
    db.commit()
    db.refresh(log)
    return log


@router.get(
    "/api/v1/integrations/{integration_id}/deliveries",
    response_model=DeliveryLogListResponse,
    dependencies=[Depends(require_outbound_enabled)],
)
def list_integration_deliveries(
    integration_id: str,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("integrations:read")),
):
    """List tenant-scoped outbound delivery logs for one integration."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    repo.get_outbound_integration_or_404(integration_id)
    query = (
        repo.query_delivery_logs()
        .filter(OutboundDeliveryLog.integration_id == integration_id)
        .order_by(OutboundDeliveryLog.created_at.desc())
    )
    total = query.count()
    items = [DeliveryLogResponse.model_validate(row) for row in query.offset(skip).limit(limit).all()]
    return DeliveryLogListResponse(items=items, total=total, skip=skip, limit=limit)


@router.post(
    "/api/v1/investigations/{investigation_id}/dispatch",
    response_model=OutboundDispatchResponse,
    dependencies=[Depends(require_outbound_enabled)],
)
def dispatch_investigation_outbound(
    investigation_id: str,
    request: Request,
    payload: OutboundDispatchRequest | None = None,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("integrations:manage")),
):
    """Trigger outbound notifications, webhooks, or ticketing for a completed investigation."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    inv = repo.get_investigation_or_404(investigation_id)
    body = payload or OutboundDispatchRequest()
    if body.integration_id is not None:
        repo.get_outbound_integration_or_404(body.integration_id)

    logs = dispatch_investigation_events(
        db,
        inv=inv,
        event_type="investigation.manual_dispatch",
        integration_id=body.integration_id,
        ignore_rules=body.ignore_rules,
    )
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="investigation.dispatched",
        resource_type="investigation",
        resource_id=inv.id,
        actor=user,
        request=request,
        details={"dispatched": len(logs), "integration_id": body.integration_id},
    )
    db.commit()
    for row in logs:
        db.refresh(row)

    delivered = sum(1 for row in logs if row.status == "delivered")
    failed = len(logs) - delivered
    return OutboundDispatchResponse(
        investigation_id=inv.id,
        dispatched=len(logs),
        delivered=delivered,
        failed=failed,
        deliveries=[DeliveryLogResponse.model_validate(row) for row in logs],
    )


def _render_siem_response(investigations: list[Investigation], *, export_format: str, filename_stem: str) -> Response:
    if export_format == "stix":
        return JSONResponse(
            content=export_stix_bundle(investigations),
            media_type="application/stix+json",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_export_filename(filename_stem, "stix.json")}"'
            },
        )
    if export_format == "cef":
        return Response(
            content=export_cef_lines(investigations),
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_export_filename(filename_stem, "cef")}"'
            },
        )
    return Response(
        content=export_jsonl_lines(investigations),
        media_type="application/x-ndjson; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_export_filename(filename_stem, "jsonl")}"'
        },
    )


@router.get("/api/v1/investigations/{investigation_id}/export")
def export_investigation_siem(
    investigation_id: str,
    format: Literal["stix", "cef", "jsonl"] = Query(default="stix"),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """Export one tenant-scoped investigation and its indicators in STIX 2.1, CEF, or JSONL."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    inv = repo.get_investigation_or_404(investigation_id)
    return _render_siem_response([inv], export_format=format, filename_stem=inv.external_id or inv.id)


@router.get("/api/v1/siem/events")
def export_siem_events(
    format: Literal["stix", "cef", "jsonl"] = Query(default="jsonl"),
    since: datetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """Stream tenant-scoped completed/partial investigations and IOCs for SIEM collectors."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    query = repo.query_investigations().filter(Investigation.status.in_(["completed", "partial"]))
    if since is not None:
        query = query.filter(Investigation.updated_at >= since)
    investigations = (
        query.order_by(Investigation.updated_at.asc(), Investigation.id.asc())
        .limit(limit)
        .all()
    )
    return _render_siem_response(investigations, export_format=format, filename_stem="siem-events")


def _summarize_feedback(rows: list[AnalystFeedback]) -> dict[str, int]:
    counts = {"correct": 0, "false_positive": 0, "false_negative": 0}
    for row in rows:
        if row.label in counts:
            counts[row.label] += 1
    return counts


@router.post(
    "/api/v1/investigations/{investigation_id}/feedback",
    response_model=FeedbackResponse,
)
def record_investigation_feedback(
    investigation_id: str,
    request: Request,
    response: Response,
    payload: FeedbackCreateRequest,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:analyze")),
):
    """Record or update ground-truth analyst verdict feedback with model and score provenance."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    inv = repo.get_investigation_or_404(investigation_id)

    clean_reason = sanitize_single_line(payload.reason, max_len=1000) if payload.reason else None
    reason_val = clean_reason or None
    model_ver = resolve_model_version(inv)
    score_ver = sanitize_single_line(inv.score_version, max_len=32) or "2026.10"
    score_val = bounded_risk_score(inv.risk_score)
    verdict_val = sanitize_single_line(inv.verdict, max_len=32).lower() or "unknown"

    actor_name = sanitize_single_line(user.key_name or user.user_id or "analyst", max_len=128) or "analyst"

    existing = (
        repo.query_feedback()
        .filter(
            AnalystFeedback.investigation_id == inv.id,
            AnalystFeedback.actor_name == actor_name,
        )
        .first()
    )
    if existing is not None:
        existing.label = payload.label
        existing.reason = reason_val
        existing.user_id = user.user_id
        existing.verdict_at_feedback = verdict_val
        existing.risk_score_at_feedback = score_val
        existing.model_version = model_ver
        existing.score_version = score_ver
        feedback_row = existing
        response.status_code = status.HTTP_200_OK
    else:
        feedback_row = AnalystFeedback(
            id=str(uuid.uuid4()),
            tenant_id=user.tenant_id,
            investigation_id=inv.id,
            user_id=user.user_id,
            actor_name=actor_name,
            label=payload.label,
            reason=reason_val,
            verdict_at_feedback=verdict_val,
            risk_score_at_feedback=score_val,
            model_version=model_ver,
            score_version=score_ver,
        )
        db.add(feedback_row)
        response.status_code = status.HTTP_201_CREATED

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="investigation.feedback_recorded",
        resource_type="investigation",
        resource_id=inv.id,
        actor=user,
        request=request,
        details={
            "label": payload.label,
            "verdict_at_feedback": verdict_val,
            "risk_score_at_feedback": score_val,
            "model_version": model_ver,
            "score_version": score_ver,
        },
    )
    db.commit()
    db.refresh(feedback_row)

    # Wire analyst feedback into tenant-scoped threat memory (best-effort; never fail feedback persistence).
    try:
        from app.brain.orchestrator import Brain

        if payload.label == "false_positive":
            Brain.confirm_safe(inv.id, tenant_id=user.tenant_id)
        elif payload.label in {"correct", "false_negative"} and (
            payload.label == "false_negative"
            or verdict_val in {"suspicious", "phishing", "malicious"}
        ):
            artifact = inv.artifacts[0] if getattr(inv, "artifacts", None) else None
            stored_path = getattr(artifact, "file_path", None) if artifact is not None else None
            if stored_path:
                import os
                from pathlib import Path
                from app.core.config import settings
                from app.services.email_parser.parser import parse_email

                upload_root = Path(settings.UPLOAD_DIR).resolve()
                p = Path(stored_path).resolve()
                if os.path.commonpath((str(p), str(upload_root))) == str(upload_root) and p.is_file():
                    parsed = parse_email(p.read_bytes())
                    confirmed_verdict = verdict_val.upper() if verdict_val in {"suspicious", "phishing", "malicious"} else "PHISHING"
                    Brain.confirm_threat(inv.id, parsed, verdict=confirmed_verdict, tenant_id=user.tenant_id)
    except Exception as exc:
        logger.warning("feedback_memory_sync_skipped investigation_id=%s err=%s", inv.id, type(exc).__name__)

    return feedback_row


@router.get(
    "/api/v1/investigations/{investigation_id}/feedback",
    response_model=FeedbackListResponse,
)
def list_investigation_feedback(
    investigation_id: str,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """List tenant-scoped analyst feedback entries for one investigation."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    inv = repo.get_investigation_or_404(investigation_id)
    all_rows = (
        repo.query_feedback()
        .filter(AnalystFeedback.investigation_id == inv.id)
        .order_by(AnalystFeedback.updated_at.desc(), AnalystFeedback.id.desc())
        .all()
    )
    sliced = all_rows[skip : skip + limit]
    return FeedbackListResponse(
        items=[FeedbackResponse.model_validate(r) for r in sliced],
        total=len(all_rows),
        skip=skip,
        limit=limit,
        summary=_summarize_feedback(all_rows),
    )


@router.get("/api/v1/feedback", response_model=FeedbackListResponse)
def list_tenant_feedback(
    label: Literal["correct", "false_positive", "false_negative"] | None = Query(default=None),
    model_version: str | None = Query(default=None),
    score_version: str | None = Query(default=None),
    verdict: str | None = Query(default=None),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("investigations:read")),
):
    """Query ground-truth analyst feedback across a tenant for detection benchmarking."""
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    query = repo.query_feedback()
    if label is not None:
        query = query.filter(AnalystFeedback.label == label)
    if model_version is not None:
        query = query.filter(AnalystFeedback.model_version == model_version)
    if score_version is not None:
        query = query.filter(AnalystFeedback.score_version == score_version)
    if verdict is not None:
        query = query.filter(AnalystFeedback.verdict_at_feedback == verdict.strip().lower())

    all_rows = query.order_by(AnalystFeedback.created_at.desc(), AnalystFeedback.id.desc()).all()
    sliced = all_rows[skip : skip + limit]
    return FeedbackListResponse(
        items=[FeedbackResponse.model_validate(r) for r in sliced],
        total=len(all_rows),
        skip=skip,
        limit=limit,
        summary=_summarize_feedback(all_rows),
    )
