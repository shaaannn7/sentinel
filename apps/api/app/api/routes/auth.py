"""Admin-only API key creation, listing, rotation, and revocation endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.auth import ROLE_LEVELS, AuthUser, generate_api_key
from app.core.permissions import require_permission
from app.db.session import get_db
from app.db.tenant import TenantRepository
from app.models.api_key import ApiKeyRecord
from app.schemas.auth import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyListResponse,
    ApiKeySummary,
)

router = APIRouter(
    prefix="/api/v1/auth",
    tags=["auth"],
)


def _ensure_non_escalating_role(actor: AuthUser, target_role: str) -> None:
    actor_level = ROLE_LEVELS.get(actor.role, 0)
    target_level = ROLE_LEVELS.get(target_role, 999)
    if target_level > actor_level:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot issue or rotate a key with higher privilege ({target_role}) than caller ({actor.role})",
        )


def _create_key_record(
    db: Session,
    *,
    tenant_id: str,
    created_by_user_id: str | None,
    name: str,
    role: str,
    expires_in_days: int | None = None,
) -> tuple[ApiKeyRecord, str]:
    raw_key, key_prefix, key_hash = generate_api_key()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=expires_in_days)
        if expires_in_days is not None
        else None
    )
    record = ApiKeyRecord(
        tenant_id=tenant_id,
        created_by_user_id=created_by_user_id,
        name=name.strip(),
        role=role,
        key_prefix=key_prefix,
        key_hash=key_hash,
        is_active=True,
        expires_at=expires_at,
    )
    db.add(record)
    db.flush()
    return record, raw_key


@router.get("/keys", response_model=ApiKeyListResponse)
def list_api_keys(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("keys:manage")),
) -> ApiKeyListResponse:
    """List tenant-scoped API key metadata (hashes and secrets are never returned)."""
    repo = TenantRepository(db, user.tenant_id)
    query = repo.query_api_keys()
    total = query.count()
    items = (
        query.order_by(ApiKeyRecord.created_at.desc(), ApiKeyRecord.id.asc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return ApiKeyListResponse(
        total=total,
        items=[ApiKeySummary.model_validate(item) for item in items],
    )


@router.post("/keys", response_model=ApiKeyCreatedResponse, status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: ApiKeyCreateRequest,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("keys:manage")),
) -> ApiKeyCreatedResponse:
    """Issue a new tenant-scoped hashed API key; the raw secret is returned once."""
    _ensure_non_escalating_role(user, payload.role)
    repo = TenantRepository(db, user.tenant_id)
    repo.require_active_organization()
    record, raw_key = _create_key_record(
        db,
        tenant_id=user.tenant_id,
        created_by_user_id=user.user_id,
        name=payload.name,
        role=payload.role,
        expires_in_days=payload.expires_in_days,
    )
    db.commit()
    db.refresh(record)
    summary = ApiKeySummary.model_validate(record).model_dump()
    return ApiKeyCreatedResponse(**summary, api_key=raw_key)


@router.post("/keys/{key_id}/rotate", response_model=ApiKeyCreatedResponse)
def rotate_api_key(
    key_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("keys:manage")),
) -> ApiKeyCreatedResponse:
    """Atomically issue a replacement key inside the caller's tenant and revoke the old key."""
    repo = TenantRepository(db, user.tenant_id)
    existing = repo.get_api_key_or_404(key_id)
    _ensure_non_escalating_role(user, existing.role)
    if not existing.is_active:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Cannot rotate an already revoked key")

    now = datetime.now(timezone.utc)
    remaining_days = None
    if existing.expires_at is not None:
        exp = existing.expires_at if existing.expires_at.tzinfo else existing.expires_at.replace(tzinfo=timezone.utc)
        delta_days = (exp - now).days
        remaining_days = max(1, delta_days)

    replacement, raw_key = _create_key_record(
        db,
        tenant_id=existing.tenant_id,
        created_by_user_id=user.user_id,
        name=existing.name,
        role=existing.role,
        expires_in_days=remaining_days,
    )
    existing.is_active = False
    existing.revoked_at = now
    existing.replaced_by_id = replacement.id

    db.commit()
    db.refresh(replacement)
    summary = ApiKeySummary.model_validate(replacement).model_dump()
    return ApiKeyCreatedResponse(**summary, api_key=raw_key)


@router.post("/keys/{key_id}/revoke", response_model=ApiKeySummary)
def revoke_api_key(
    key_id: str,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("keys:manage")),
) -> ApiKeySummary:
    """Revoke a tenant-scoped API key immediately."""
    repo = TenantRepository(db, user.tenant_id)
    existing = repo.get_api_key_or_404(key_id)
    _ensure_non_escalating_role(user, existing.role)
    if existing.is_active:
        existing.is_active = False
        existing.revoked_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(existing)
    return ApiKeySummary.model_validate(existing)
