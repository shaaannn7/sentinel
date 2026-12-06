"""Tenant-scoped append-only security audit log query and export endpoints."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Query as SAQuery, Session

from app.core.auth import AuthUser
from app.core.permissions import require_permission
from app.db.session import get_db
from app.db.tenant import TenantRepository
from app.models.tenant import AuditLog
from app.schemas.audit import AuditLogEntrySchema, AuditLogListResponse
from app.services.audit import record_audit_log

router = APIRouter(
    prefix="/api/v1/audit-logs",
    tags=["audit"],
)


def _normalize_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _build_filtered_query(
    db: Session,
    tenant_id: str,
    *,
    action: Optional[str] = None,
    actor_id: Optional[str] = None,
    resource_type: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> SAQuery[AuditLog]:
    repo = TenantRepository(db, tenant_id)
    repo.require_active_organization()
    query = repo.query_audit_logs()
    if action:
        query = query.filter(AuditLog.action == action.strip())
    if actor_id:
        query = query.filter(AuditLog.actor_id == actor_id.strip())
    if resource_type:
        query = query.filter(AuditLog.resource_type == resource_type.strip())
    if start_date:
        query = query.filter(AuditLog.created_at >= _normalize_utc(start_date))
    if end_date:
        query = query.filter(AuditLog.created_at <= _normalize_utc(end_date))
    return query.order_by(AuditLog.created_at.desc(), AuditLog.id.asc())


def _safe_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


@router.get("", response_model=AuditLogListResponse)
def list_audit_logs(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=25, ge=1, le=100),
    action: Optional[str] = Query(default=None, max_length=64),
    actor_id: Optional[str] = Query(default=None, max_length=128),
    resource_type: Optional[str] = Query(default=None, max_length=64),
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("audit:read")),
) -> AuditLogListResponse:
    """List tenant-scoped audit logs with deterministic ordering and bounded pagination."""
    query = _build_filtered_query(
        db,
        user.tenant_id,
        action=action,
        actor_id=actor_id,
        resource_type=resource_type,
        start_date=start_date,
        end_date=end_date,
    )
    total = query.count()
    items = query.offset(skip).limit(limit).all()
    return AuditLogListResponse(
        total=total,
        items=[AuditLogEntrySchema.model_validate(item) for item in items],
    )


@router.get("/export")
def export_audit_logs(
    request: Request,
    format: str = Query(default="jsonl", pattern="^(jsonl|csv)$"),
    limit: int = Query(default=1000, ge=1, le=5000),
    action: Optional[str] = Query(default=None, max_length=64),
    actor_id: Optional[str] = Query(default=None, max_length=128),
    resource_type: Optional[str] = Query(default=None, max_length=64),
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("audit:read")),
) -> Response:
    """Export filtered tenant audit logs as JSONL or formula-safe CSV."""
    query = _build_filtered_query(
        db,
        user.tenant_id,
        action=action,
        actor_id=actor_id,
        resource_type=resource_type,
        start_date=start_date,
        end_date=end_date,
    )
    rows = query.limit(limit).all()

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="audit.exported",
        resource_type="audit_log",
        resource_id=user.tenant_id,
        actor=user,
        request=request,
        details={"format": format, "exported_count": len(rows)},
    )
    db.commit()

    if format == "jsonl":
        lines = [
            json.dumps(AuditLogEntrySchema.model_validate(row).model_dump(mode="json"), separators=(",", ":"))
            for row in rows
        ]
        body = ("\n".join(lines) + "\n") if lines else ""
        return Response(
            content=body,
            media_type="application/x-ndjson",
            headers={
                "Content-Disposition": 'attachment; filename="audit-logs.jsonl"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "id",
        "tenant_id",
        "created_at",
        "actor_type",
        "actor_id",
        "actor_role",
        "action",
        "resource_type",
        "resource_id",
        "ip_address",
        "request_id",
        "details",
    ])
    for row in rows:
        entry = AuditLogEntrySchema.model_validate(row)
        writer.writerow([
            _safe_csv_cell(entry.id),
            _safe_csv_cell(entry.tenant_id),
            _safe_csv_cell(entry.created_at.isoformat()),
            _safe_csv_cell(entry.actor_type),
            _safe_csv_cell(entry.actor_id),
            _safe_csv_cell(entry.actor_role),
            _safe_csv_cell(entry.action),
            _safe_csv_cell(entry.resource_type),
            _safe_csv_cell(entry.resource_id),
            _safe_csv_cell(entry.ip_address),
            _safe_csv_cell(entry.request_id),
            _safe_csv_cell(json.dumps(entry.details, separators=(",", ":"), sort_keys=True)),
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="audit-logs.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )
