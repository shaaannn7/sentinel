"""Centralized role-to-permission RBAC policy matrix for SENTINEL."""

from __future__ import annotations

from typing import Literal

from fastapi import Depends, HTTPException, status

from app.core.auth import AuthUser, get_current_user

Role = Literal["viewer", "analyst", "admin", "owner"]

Permission = Literal[
    "investigations:read",
    "investigations:create",
    "investigations:analyze",
    "investigations:delete",
    "ai:run",
    "enrich:run",
    "brain:read",
    "brain:retrain",
    "keys:manage",
    "users:manage",
    "audit:read",
    "connectors:read",
    "connectors:manage",
    "integrations:read",
    "integrations:manage",
    "tenant:settings",
    "tenant:offboard",
]

ALL_PERMISSIONS: frozenset[str] = frozenset({
    "investigations:read",
    "investigations:create",
    "investigations:analyze",
    "investigations:delete",
    "ai:run",
    "enrich:run",
    "brain:read",
    "brain:retrain",
    "keys:manage",
    "users:manage",
    "audit:read",
    "connectors:read",
    "connectors:manage",
    "integrations:read",
    "integrations:manage",
    "tenant:settings",
    "tenant:offboard",
})

_VIEWER_PERMISSIONS: frozenset[str] = frozenset({
    "investigations:read",
    "brain:read",
})

_ANALYST_PERMISSIONS: frozenset[str] = _VIEWER_PERMISSIONS | frozenset({
    "investigations:create",
    "investigations:analyze",
    "ai:run",
    "enrich:run",
})

_ADMIN_PERMISSIONS: frozenset[str] = _ANALYST_PERMISSIONS | frozenset({
    "investigations:delete",
    "brain:retrain",
    "keys:manage",
    "users:manage",
    "audit:read",
    "connectors:read",
    "connectors:manage",
    "integrations:read",
    "integrations:manage",
    "tenant:settings",
})

_OWNER_PERMISSIONS: frozenset[str] = _ADMIN_PERMISSIONS | frozenset({
    "tenant:offboard",
})

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": _VIEWER_PERMISSIONS,
    "analyst": _ANALYST_PERMISSIONS,
    "admin": _ADMIN_PERMISSIONS,
    "owner": _OWNER_PERMISSIONS,
}


def get_permissions_for_role(role: str) -> frozenset[str]:
    """Return the immutable permission set granted to a role (empty if unknown)."""
    return ROLE_PERMISSIONS.get(role, frozenset())


def has_permission(role: str, permission: str) -> bool:
    """Return True if the given role holds the requested permission."""
    return permission in get_permissions_for_role(role)


def require_permission(permission: Permission):
    """FastAPI dependency factory enforcing an explicit RBAC permission."""

    def _dependency(user: AuthUser = Depends(get_current_user)) -> AuthUser:
        if not has_permission(user.role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: missing required permission {permission}",
            )
        return user

    return _dependency


__all__ = [
    "ALL_PERMISSIONS",
    "Permission",
    "ROLE_PERMISSIONS",
    "Role",
    "get_permissions_for_role",
    "has_permission",
    "require_permission",
]
