"""Queue status and dead-letter queue inspection endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.auth import AuthUser
from app.core.permissions import require_permission
from app.db.session import get_db
from app.schemas.investigation import InvestigationListResponse
from app.services.queue import get_tenant_queue_stats, list_tenant_dlq

router = APIRouter(
    prefix="/api/v1/jobs",
    tags=["jobs"],
)


@router.get("/status")
def get_queue_status(user: AuthUser = Depends(require_permission("investigations:read"))) -> dict[str, Any]:
    """Return active queue mode, tenant queued/running counts, and DLQ summary."""
    return get_tenant_queue_stats(user.tenant_id)


@router.get("/dlq", response_model=InvestigationListResponse)
def get_dead_letter_queue(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("tenant:settings")),
) -> dict[str, Any]:
    """List tenant-scoped failed or dead-lettered investigations available for requeue."""
    total, items = list_tenant_dlq(db, tenant_id=user.tenant_id, skip=skip, limit=limit)
    return {"total": total, "items": items}
