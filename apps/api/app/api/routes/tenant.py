"""Tenant lifecycle, storage policy, retention purge, and organization offboarding endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.auth import AuthUser
from app.core.config import settings
from app.core.permissions import require_permission
from app.db.session import get_db
from app.db.tenant import TenantRepository
from app.models.tenant import DEFAULT_TENANT_ID, Organization
from app.schemas.tenant import (
    RetentionPurgeResponse,
    TenantOffboardResponse,
    TenantSettingsResponse,
    TenantSettingsUpdateRequest,
)
from app.services.artifact_storage import cleanup_stored_artifacts
from app.services.audit import record_audit_log

router = APIRouter(
    prefix="/api/v1/tenant",
    tags=["tenant"],
)


def _to_settings_response(org: Organization) -> TenantSettingsResponse:
    global_raw = bool(settings.STORE_RAW_EMAIL)
    return TenantSettingsResponse(
        id=org.id,
        slug=org.slug,
        name=org.name,
        is_active=org.is_active,
        store_raw_email=org.store_raw_email,
        retention_days=org.retention_days,
        allow_third_party_ai=bool(getattr(org, "allow_third_party_ai", False)),
        global_store_raw_email=global_raw,
        effective_store_raw_email=bool(global_raw and org.store_raw_email),
        created_at=org.created_at,
        updated_at=org.updated_at,
    )


@router.get("/settings", response_model=TenantSettingsResponse)
def get_tenant_settings(
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("tenant:settings")),
) -> TenantSettingsResponse:
    """Return raw-email storage policy and retention settings for the caller's organization."""
    org = TenantRepository(db, user.tenant_id).require_active_organization()
    return _to_settings_response(org)


@router.patch("/settings", response_model=TenantSettingsResponse)
def update_tenant_settings(
    request: Request,
    payload: TenantSettingsUpdateRequest,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("tenant:settings")),
) -> TenantSettingsResponse:
    """Update per-tenant raw email storage preference and retention window."""
    org = TenantRepository(db, user.tenant_id).require_active_organization()
    if payload.store_raw_email is not None:
        org.store_raw_email = payload.store_raw_email
    if "retention_days" in payload.model_fields_set:
        org.retention_days = payload.retention_days
    if payload.allow_third_party_ai is not None:
        org.allow_third_party_ai = payload.allow_third_party_ai

    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="tenant.settings_updated",
        resource_type="organization",
        resource_id=org.id,
        actor=user,
        request=request,
        details={
            "store_raw_email": org.store_raw_email,
            "retention_days": org.retention_days,
            "allow_third_party_ai": bool(getattr(org, "allow_third_party_ai", False)),
            "effective_store_raw_email": bool(settings.STORE_RAW_EMAIL and org.store_raw_email),
        },
    )
    db.commit()
    db.refresh(org)
    return _to_settings_response(org)


@router.post("/purge-expired", response_model=RetentionPurgeResponse)
def purge_expired_investigations(
    request: Request,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("tenant:settings")),
) -> RetentionPurgeResponse:
    """Purge investigations older than the organization's retention_days along with stored artifacts."""
    repo = TenantRepository(db, user.tenant_id)
    org = repo.require_active_organization()
    if org.retention_days is None:
        return RetentionPurgeResponse(deleted_investigations=0, deleted_artifacts=0, cutoff=None)

    cutoff = datetime.now(timezone.utc) - timedelta(days=org.retention_days)
    deleted_count, artifact_paths = repo.delete_expired_investigations(cutoff)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="tenant.retention_purged",
        resource_type="organization",
        resource_id=org.id,
        actor=user,
        request=request,
        details={
            "retention_days": org.retention_days,
            "deleted_investigations": deleted_count,
            "artifact_candidates": len(artifact_paths),
        },
    )
    db.commit()
    storage_obj = getattr(importlib.import_module("app.main"), "storage", None)
    deleted_artifacts = cleanup_stored_artifacts(storage_obj, artifact_paths)
    return RetentionPurgeResponse(
        deleted_investigations=deleted_count,
        deleted_artifacts=deleted_artifacts,
        cutoff=cutoff,
    )


@router.delete("", response_model=TenantOffboardResponse)
def offboard_tenant(
    confirm_default: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("tenant:offboard")),
) -> TenantOffboardResponse:
    """Permanently purge all tenant records and stored email artifacts (owner-only)."""
    repo = TenantRepository(db, user.tenant_id)
    org = repo.get_organization()
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    if org.id == DEFAULT_TENANT_ID and not confirm_default:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Default organization cannot be offboarded without confirm_default=true",
        )

    tenant_id = org.id
    deleted_investigations, artifact_paths = repo.delete_organization_data(org)
    db.commit()
    storage_obj = getattr(importlib.import_module("app.main"), "storage", None)
    deleted_artifacts = cleanup_stored_artifacts(
        storage_obj,
        artifact_paths,
        tenant_dir_id=tenant_id,
    )
    return TenantOffboardResponse(
        tenant_id=tenant_id,
        deleted_investigations=deleted_investigations,
        deleted_artifacts=deleted_artifacts,
    )
