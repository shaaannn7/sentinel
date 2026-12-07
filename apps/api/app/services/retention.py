"""Shared per-tenant retention purge and scheduled sweep execution helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib
from typing import Any, Optional

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.auth import AuthUser
from app.core.metrics import record_retention_purge
from app.db.tenant import TenantRepository
from app.models.tenant import Organization
from app.services.artifact_storage import cleanup_stored_artifacts
from app.services.audit import record_audit_log


def _resolve_storage(storage: Any = None) -> Any:
    if storage is not None:
        return storage
    try:
        return getattr(importlib.import_module("app.main"), "storage", None)
    except Exception:
        return None


def purge_organization_expired(
    db: Session,
    *,
    tenant_id: str,
    action: str = "tenant.retention_purged",
    actor: Optional[AuthUser] = None,
    request: Optional[Request] = None,
    request_id: Optional[str] = None,
    storage: Any = None,
) -> tuple[int, int, Optional[datetime]]:
    """Delete expired investigations and disk artifacts for a single tenant organization."""
    repo = TenantRepository(db, tenant_id)
    org = repo.require_active_organization()
    if org.retention_days is None:
        return 0, 0, None

    cutoff = datetime.now(timezone.utc) - timedelta(days=org.retention_days)
    deleted_count, artifact_paths = repo.delete_expired_investigations(cutoff)
    record_audit_log(
        db,
        tenant_id=tenant_id,
        action=action,
        resource_type="organization",
        resource_id=org.id,
        actor=actor,
        request=request,
        request_id=request_id,
        details={
            "retention_days": org.retention_days,
            "deleted_investigations": deleted_count,
            "artifact_candidates": len(artifact_paths),
        },
    )
    db.commit()
    deleted_artifacts = cleanup_stored_artifacts(_resolve_storage(storage), artifact_paths)
    record_retention_purge(investigations=deleted_count, artifacts=deleted_artifacts)
    return deleted_count, deleted_artifacts, cutoff


def run_scheduled_retention_purge(
    db: Session,
    *,
    tenant_id: Optional[str] = None,
    request_id: Optional[str] = None,
    storage: Any = None,
) -> dict[str, Any]:
    """Enforce retention policies across all active organizations (or one target tenant)."""
    query = db.query(Organization).filter(
        Organization.is_active.is_(True),
        Organization.retention_days.isnot(None),
    )
    if tenant_id:
        query = query.filter(Organization.id == tenant_id)

    orgs = query.order_by(Organization.id.asc()).all()
    total_investigations = 0
    total_artifacts = 0
    tenant_summaries: list[dict[str, Any]] = []

    for org in orgs:
        deleted_inv, deleted_art, cutoff = purge_organization_expired(
            db,
            tenant_id=org.id,
            action="retention.scheduled_purge",
            request_id=request_id,
            storage=storage,
        )
        total_investigations += deleted_inv
        total_artifacts += deleted_art
        tenant_summaries.append(
            {
                "tenant_id": org.id,
                "retention_days": org.retention_days,
                "deleted_investigations": deleted_inv,
                "deleted_artifacts": deleted_art,
                "cutoff": cutoff.isoformat() if cutoff is not None else None,
            }
        )

    return {
        "organizations_checked": len(orgs),
        "deleted_investigations": total_investigations,
        "deleted_artifacts": total_artifacts,
        "tenants": tenant_summaries,
    }


__all__ = ["purge_organization_expired", "run_scheduled_retention_purge"]
