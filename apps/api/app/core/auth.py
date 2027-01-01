"""Centralized authentication, key hashing, and role-based authorization for SENTINEL."""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.config import settings
from app.core.logging import set_tenant_id
from app.db.session import get_db
from app.models.tenant import DEFAULT_TENANT_ID, Membership, Organization, User
from app.services.identity import decode_access_token

UserRole = Literal["viewer", "analyst", "admin", "owner"]
ROLE_LEVELS: dict[str, int] = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3,
    "owner": 4,
}


@dataclass(frozen=True)
class AuthUser:
    """Authenticated user/service principal identity."""

    role: UserRole
    key_name: str
    is_authenticated: bool
    key_id: Optional[str] = None
    tenant_id: str = DEFAULT_TENANT_ID
    user_id: Optional[str] = None
    actor_type: Literal["api_key", "user", "system"] = "api_key"

    def has_role(self, required_role: UserRole) -> bool:
        """Check if current user's role satisfies or exceeds required_role."""
        return ROLE_LEVELS.get(self.role, 0) >= ROLE_LEVELS.get(required_role, 0)


def _normalize_role(raw_role: str) -> UserRole:
    if raw_role == "owner":
        return "owner"
    if raw_role == "admin":
        return "admin"
    if raw_role == "analyst":
        return "analyst"
    return "viewer"


def hash_api_key(raw_key: str, salt: str | None = None) -> str:
    """Return a salted SHA-256 hash string for storing API keys without plaintext."""
    chosen_salt = salt or secrets.token_hex(16)
    digest = hashlib.sha256(f"{chosen_salt}:{raw_key}".encode("utf-8")).hexdigest()
    return f"sha256${chosen_salt}${digest}"


def generate_api_key() -> tuple[str, str, str]:
    """Generate (raw_key, key_prefix, key_hash) using a CSPRNG."""
    prefix = f"snt_{secrets.token_hex(4)}"
    secret_part = secrets.token_urlsafe(32)
    raw_key = f"{prefix}_{secret_part}"
    return raw_key, prefix, hash_api_key(raw_key)


def verify_api_key(raw_key: str, stored_hash: str) -> bool:
    """Verify a candidate API key against a salted or unsalted SHA-256 hash in constant time."""
    if not raw_key or not stored_hash:
        return False
    if stored_hash.startswith("sha256$"):
        parts = stored_hash.split("$", 2)
        if len(parts) != 3:
            return False
        _, salt, expected = parts
        actual = hashlib.sha256(f"{salt}:{raw_key}".encode("utf-8")).hexdigest()
        return secrets.compare_digest(actual, expected)
    if stored_hash.startswith("sha256:"):
        expected = stored_hash.split(":", 1)[1].strip().lower()
        actual = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        return secrets.compare_digest(actual, expected)
    if len(stored_hash) == 64:
        actual = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        return secrets.compare_digest(actual, stored_hash.strip().lower())
    return False


def _extract_token(
    x_api_key: Optional[str] = None,
    authorization: Optional[str] = None,
) -> Optional[str]:
    """Extract API key from X-API-Key or Authorization Bearer header."""
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization:
        parts = authorization.strip().split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        if len(parts) == 1:
            return parts[0].strip()
    return None


def _env_key_hashes() -> list[tuple[UserRole, str, str]]:
    """Build normalized SHA-256 hash descriptors from environment settings."""
    entries: list[tuple[UserRole, str, str]] = []
    role_sources: tuple[tuple[UserRole, str, str, str], ...] = (
        ("admin", "admin", settings.ADMIN_API_KEY, settings.ADMIN_API_KEY_HASH),
        ("analyst", "analyst", settings.ANALYST_API_KEY, settings.ANALYST_API_KEY_HASH),
        ("viewer", "viewer", settings.VIEWER_API_KEY, settings.VIEWER_API_KEY_HASH),
        ("analyst", "legacy", settings.API_AUTH_KEY, ""),
    )
    for role, key_name, raw_val, hash_val in role_sources:
        if hash_val and hash_val.strip():
            entries.append((role, f"{key_name}-hash", hash_val.strip()))
        if raw_val and raw_val.strip():
            digest = hashlib.sha256(raw_val.strip().encode("utf-8")).hexdigest()
            entries.append((role, key_name, f"sha256:{digest}"))
    return entries


def _authenticate_db_key(db: Session, provided_key: str) -> Optional[AuthUser]:
    """Verify a provided key against active, unrevoked, non-expired database records."""
    from app.models.api_key import ApiKeyRecord

    if not provided_key.startswith("snt_"):
        return None
    prefix = provided_key[:12]
    candidates = (
        db.query(ApiKeyRecord)
        .filter(ApiKeyRecord.key_prefix == prefix, ApiKeyRecord.is_active.is_(True))
        .all()
    )
    now = datetime.now(timezone.utc)
    for row in candidates:
        if row.revoked_at is not None:
            continue
        if row.expires_at is not None:
            exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
            if exp <= now:
                continue
        if verify_api_key(provided_key, row.key_hash):
            org = db.get(Organization, row.tenant_id)
            if org is not None and not org.is_active:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Organization is inactive or unavailable",
                )
            if org is None and row.tenant_id != DEFAULT_TENANT_ID:
                continue
            role = _normalize_role(row.role)
            return AuthUser(
                role=role,
                key_name=row.name,
                is_authenticated=True,
                key_id=row.id,
                tenant_id=row.tenant_id,
                user_id=row.created_by_user_id,
                actor_type="api_key",
            )
    return None


def _authenticate_jwt(db: Session, token: str) -> AuthUser:
    """Validate an HMAC-SHA256 JWT access token against active User, Organization, and Membership."""
    try:
        payload = decode_access_token(token)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user_id = str(payload["sub"])
    tenant_id = str(payload["tenant_id"])
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or inactive user session",
            headers={"WWW-Authenticate": "Bearer"},
        )

    org = db.get(Organization, tenant_id)
    if org is None or not org.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization is inactive or unavailable",
        )

    membership = (
        db.query(Membership)
        .filter(Membership.organization_id == tenant_id, Membership.user_id == user_id)
        .first()
    )
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User does not belong to target organization",
        )

    return AuthUser(
        role=_normalize_role(membership.role),
        key_name=user.email,
        is_authenticated=True,
        tenant_id=tenant_id,
        user_id=user.id,
        actor_type="user",
    )


ACCESS_COOKIE_NAME = "sentinel_access"
REFRESH_COOKIE_NAME = "sentinel_refresh"
CSRF_COOKIE_NAME = "sentinel_csrf"
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def resolve_current_user(
    *,
    db: Session,
    x_api_key: Optional[str] = None,
    authorization: Optional[str] = None,
    request: Optional[Request] = None,
) -> AuthUser:
    """Resolve authenticated principal from headers or CSRF-verified HttpOnly session cookie."""
    provided_key = _extract_token(x_api_key, authorization)
    using_cookie = False
    if not provided_key and request is not None:
        cookie_token = request.cookies.get(ACCESS_COOKIE_NAME)
        if cookie_token and cookie_token.strip():
            provided_key = cookie_token.strip()
            using_cookie = True

    if using_cookie and request is not None and request.method.upper() in _MUTATING_METHODS:
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME, "")
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if not csrf_cookie or not csrf_header or not secrets.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing CSRF token",
            )

    env_entries = _env_key_hashes()

    if provided_key:
        from app.core.limiter import set_verified_rate_limit_key

        if provided_key.count(".") == 2 and provided_key.startswith("eyJ"):
            principal = _authenticate_jwt(db, provided_key)
            set_verified_rate_limit_key(request, provided_key)
            set_tenant_id(principal.tenant_id)
            return principal

        for role, key_name, key_hash in env_entries:
            if verify_api_key(provided_key, key_hash):
                set_verified_rate_limit_key(request, provided_key)
                set_tenant_id(DEFAULT_TENANT_ID)
                return AuthUser(
                    role=role,
                    key_name=key_name,
                    is_authenticated=True,
                    tenant_id=DEFAULT_TENANT_ID,
                    actor_type="api_key",
                )

        db_user = _authenticate_db_key(db, provided_key)
        if db_user is not None:
            set_verified_rate_limit_key(request, provided_key)
            set_tenant_id(db_user.tenant_id)
            return db_user

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key or bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    auth_mandatory = settings.AUTH_ENFORCE or (not settings.DEMO_MODE) or bool(env_entries)
    if auth_mandatory:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided. Provide X-API-Key or Authorization header.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    principal = AuthUser(
        role="analyst",
        key_name="demo-unauthenticated",
        is_authenticated=False,
        tenant_id=DEFAULT_TENANT_ID,
        actor_type="system",
    )
    set_tenant_id(principal.tenant_id)
    return principal


async def get_current_user(
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> AuthUser:
    """FastAPI dependency returning the authenticated AuthUser principal."""
    principal = await run_in_threadpool(
        resolve_current_user,
        db=db,
        x_api_key=x_api_key,
        authorization=authorization,
        request=request,
    )
    # Bind tenant_id on the event-loop ContextVar so downstream handlers and access logs inherit it.
    set_tenant_id(principal.tenant_id)
    request.state.tenant_id = principal.tenant_id
    return principal


def require_role(min_role: UserRole):
    """FastAPI dependency factory enforcing a minimum user role."""

    def _dependency(user: AuthUser = Depends(get_current_user)) -> AuthUser:
        if not user.has_role(min_role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: requires at least {min_role} role",
            )
        return user

    return _dependency


require_viewer = require_role("viewer")
require_analyst = require_role("analyst")
require_admin = require_role("admin")
require_owner = require_role("owner")
require_api_key = get_current_user


__all__ = [
    "ACCESS_COOKIE_NAME",
    "AuthUser",
    "CSRF_COOKIE_NAME",
    "REFRESH_COOKIE_NAME",
    "ROLE_LEVELS",
    "UserRole",
    "generate_api_key",
    "get_current_user",
    "hash_api_key",
    "require_admin",
    "require_analyst",
    "require_api_key",
    "require_owner",
    "require_role",
    "require_viewer",
    "resolve_current_user",
    "verify_api_key",
]
