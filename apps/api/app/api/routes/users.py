"""Tenant-scoped user and organization membership management endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.auth import ROLE_LEVELS, AuthUser
from app.core.permissions import require_permission
from app.db.session import get_db
from app.db.tenant import TenantRepository
from app.models.tenant import Membership, User
from app.schemas.auth import (
    UserCreateRequest,
    UserListResponse,
    UserRoleUpdateRequest,
    UserSummary,
)
from app.services.audit import record_audit_log
from app.services.identity import hash_password

router = APIRouter(
    prefix="/api/v1/users",
    tags=["users"],
)


def _ensure_non_escalating_role(actor: AuthUser, target_role: str) -> None:
    if ROLE_LEVELS.get(target_role, 999) > ROLE_LEVELS.get(actor.role, 0):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot assign role {target_role} above caller privilege ({actor.role})",
        )


def _to_user_summary(user: User, membership: Membership) -> UserSummary:
    return UserSummary(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        role=membership.role,
        tenant_id=membership.organization_id,
        totp_enabled=user.totp_enabled,
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.get("", response_model=UserListResponse)
def list_tenant_users(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    actor: AuthUser = Depends(require_permission("users:manage")),
) -> UserListResponse:
    """List users who hold membership in the caller's organization."""
    TenantRepository(db, actor.tenant_id).require_active_organization()
    query = (
        db.query(User, Membership)
        .join(Membership, Membership.user_id == User.id)
        .filter(Membership.organization_id == actor.tenant_id)
    )
    total = query.count()
    rows = query.order_by(User.created_at.desc(), User.id.asc()).offset(skip).limit(limit).all()
    return UserListResponse(
        total=total,
        items=[_to_user_summary(u, m) for u, m in rows],
    )


@router.post("", response_model=UserSummary, status_code=status.HTTP_201_CREATED)
def create_or_add_tenant_user(
    request: Request,
    payload: UserCreateRequest,
    db: Session = Depends(get_db),
    actor: AuthUser = Depends(require_permission("users:manage")),
) -> UserSummary:
    """Create a user (or link an existing user by email) into the caller's organization."""
    _ensure_non_escalating_role(actor, payload.role)
    TenantRepository(db, actor.tenant_id).require_active_organization()

    normalized_email = payload.email.strip().lower()
    if "@" not in normalized_email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Valid email address required")

    user = db.query(User).filter(User.email == normalized_email).first()
    if user is None:
        try:
            pw_hash = hash_password(payload.password) if payload.password else None
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        user = User(
            email=normalized_email,
            display_name=payload.display_name.strip(),
            password_hash=pw_hash,
            is_active=True,
        )
        db.add(user)
        db.flush()

    existing_membership = (
        db.query(Membership)
        .filter(Membership.organization_id == actor.tenant_id, Membership.user_id == user.id)
        .first()
    )
    if existing_membership is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this organization",
        )

    membership = Membership(
        organization_id=actor.tenant_id,
        user_id=user.id,
        role=payload.role,
    )
    db.add(membership)
    record_audit_log(
        db,
        tenant_id=actor.tenant_id,
        action="user.created",
        resource_type="user",
        resource_id=user.id,
        actor=actor,
        request=request,
        details={"role": membership.role},
    )
    db.commit()
    db.refresh(user)
    db.refresh(membership)
    return _to_user_summary(user, membership)


@router.patch("/{user_id}/role", response_model=UserSummary)
def update_tenant_user_role(
    request: Request,
    user_id: str,
    payload: UserRoleUpdateRequest,
    db: Session = Depends(get_db),
    actor: AuthUser = Depends(require_permission("users:manage")),
) -> UserSummary:
    """Update a tenant member's role without cross-tenant access or privilege escalation."""
    _ensure_non_escalating_role(actor, payload.role)
    TenantRepository(db, actor.tenant_id).require_active_organization()

    row = (
        db.query(User, Membership)
        .join(Membership, Membership.user_id == User.id)
        .filter(Membership.organization_id == actor.tenant_id, User.id == user_id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found in organization")
    user, membership = row
    _ensure_non_escalating_role(actor, membership.role)
    if membership.role == "owner" and payload.role != "owner":
        other_owners = (
            db.query(Membership)
            .filter(
                Membership.organization_id == actor.tenant_id,
                Membership.role == "owner",
                Membership.user_id != user_id,
            )
            .count()
        )
        if other_owners == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot demote the sole owner of an organization",
            )

    previous_role = membership.role
    membership.role = payload.role
    record_audit_log(
        db,
        tenant_id=actor.tenant_id,
        action="user.role_updated",
        resource_type="user",
        resource_id=user.id,
        actor=actor,
        request=request,
        details={"previous_role": previous_role, "new_role": payload.role},
    )
    db.commit()
    db.refresh(membership)
    return _to_user_summary(user, membership)


@router.delete("/{user_id}")
def remove_tenant_user(
    request: Request,
    user_id: str,
    db: Session = Depends(get_db),
    actor: AuthUser = Depends(require_permission("users:manage")),
) -> dict[str, str]:
    """Remove a user's membership from the caller's organization."""
    TenantRepository(db, actor.tenant_id).require_active_organization()
    membership = (
        db.query(Membership)
        .filter(Membership.organization_id == actor.tenant_id, Membership.user_id == user_id)
        .first()
    )
    if membership is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found in organization")
    _ensure_non_escalating_role(actor, membership.role)
    if membership.role == "owner":
        other_owners = (
            db.query(Membership)
            .filter(
                Membership.organization_id == actor.tenant_id,
                Membership.role == "owner",
                Membership.user_id != user_id,
            )
            .count()
        )
        if other_owners == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot remove the sole owner of an organization",
            )
    previous_role = membership.role
    db.delete(membership)
    record_audit_log(
        db,
        tenant_id=actor.tenant_id,
        action="user.removed",
        resource_type="user",
        resource_id=user_id,
        actor=actor,
        request=request,
        details={"previous_role": previous_role},
    )
    db.commit()
    return {"status": "removed", "user_id": user_id}
