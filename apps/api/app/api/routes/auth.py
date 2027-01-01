"""Authentication endpoints: tenant API keys, local scrypt/TOTP login, JWT/refresh sessions, and OIDC."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import secrets
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
import httpx
from sqlalchemy.orm import Session

from app.core.auth import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
    ROLE_LEVELS,
    AuthUser,
    generate_api_key,
    get_current_user,
)
from app.core.config import settings
from app.core.limiter import limiter, rate_limit_ip_key_func
from app.core.permissions import get_permissions_for_role, require_permission
from app.db.session import get_db
from app.db.tenant import TenantRepository, set_postgres_tenant_context
from app.models.api_key import ApiKeyRecord
from app.models.tenant import Membership, Organization, RefreshTokenRecord, User
from app.schemas.auth import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyListResponse,
    ApiKeySummary,
    LoginRequest,
    LogoutRequest,
    MeResponse,
    OidcLoginResponse,
    RefreshRequest,
    TokenSessionResponse,
    TotpEnrollResponse,
    TotpStatusResponse,
    TotpVerifyRequest,
    UserSummary,
)
from app.services.identity import (
    build_totp_uri,
    create_access_token,
    create_signed_oidc_state,
    decode_id_token_claims,
    generate_refresh_token,
    generate_totp_secret,
    hash_refresh_token,
    is_allowed_oidc_endpoint,
    refresh_expiry_timestamp,
    verify_oidc_state,
    verify_password,
    verify_totp,
)
from app.services.audit import record_audit_log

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
    request: Request,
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
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="auth.key.created",
        resource_type="api_key",
        resource_id=record.id,
        actor=user,
        request=request,
        details={"name": record.name, "role": record.role, "key_prefix": record.key_prefix},
    )
    db.commit()
    db.refresh(record)
    summary = ApiKeySummary.model_validate(record).model_dump()
    return ApiKeyCreatedResponse(**summary, api_key=raw_key)


@router.post("/keys/{key_id}/rotate", response_model=ApiKeyCreatedResponse)
def rotate_api_key(
    request: Request,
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

    record_audit_log(
        db,
        tenant_id=existing.tenant_id,
        action="auth.key.rotated",
        resource_type="api_key",
        resource_id=replacement.id,
        actor=user,
        request=request,
        details={
            "previous_key_id": existing.id,
            "role": replacement.role,
            "key_prefix": replacement.key_prefix,
        },
    )
    db.commit()
    db.refresh(replacement)
    summary = ApiKeySummary.model_validate(replacement).model_dump()
    return ApiKeyCreatedResponse(**summary, api_key=raw_key)


@router.post("/keys/{key_id}/revoke", response_model=ApiKeySummary)
def revoke_api_key(
    request: Request,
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
        record_audit_log(
            db,
            tenant_id=existing.tenant_id,
            action="auth.key.revoked",
            resource_type="api_key",
            resource_id=existing.id,
            actor=user,
            request=request,
            details={"name": existing.name, "role": existing.role, "key_prefix": existing.key_prefix},
        )
        db.commit()
        db.refresh(existing)
    return ApiKeySummary.model_validate(existing)


def _is_secure_request(request: Request | None) -> bool:
    if request is None:
        return False
    forwarded = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or forwarded == "https"


def _set_session_cookies(response: Response, request: Request | None, session: TokenSessionResponse) -> None:
    secure = _is_secure_request(request)
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=session.access_token,
        max_age=session.expires_in,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=session.refresh_token,
        max_age=max(1, int(settings.REFRESH_TOKEN_DAYS)) * 86400,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/api/v1/auth",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=secrets.token_urlsafe(24),
        max_age=max(1, int(settings.REFRESH_TOKEN_DAYS)) * 86400,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )


def _clear_session_cookies(response: Response) -> None:
    response.delete_cookie(key=ACCESS_COOKIE_NAME, path="/")
    response.delete_cookie(key=REFRESH_COOKIE_NAME, path="/api/v1/auth")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")


def _issue_user_session(
    db: Session,
    user: User,
    membership: Membership,
    *,
    request: Request | None = None,
    response: Response | None = None,
    auth_method: str = "password",
) -> TokenSessionResponse:
    access_token, expires_in = create_access_token(
        user_id=user.id,
        tenant_id=membership.organization_id,
        role=membership.role,
        email=user.email,
    )
    raw_refresh, refresh_hash = generate_refresh_token()
    db.add(
        RefreshTokenRecord(
            user_id=user.id,
            organization_id=membership.organization_id,
            token_hash=refresh_hash,
            expires_at=refresh_expiry_timestamp(),
        )
    )
    user.failed_login_attempts = 0
    user.locked_until = None
    record_audit_log(
        db,
        tenant_id=membership.organization_id,
        action="auth.login.succeeded",
        resource_type="user",
        resource_id=user.id,
        actor_type="user",
        actor_id=user.id,
        actor_role=membership.role,
        request=request,
        details={"method": auth_method, "totp_enabled": user.totp_enabled},
    )
    db.commit()
    session_obj = TokenSessionResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=expires_in,
        tenant_id=membership.organization_id,
        role=membership.role,
        user=UserSummary(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            role=membership.role,
            tenant_id=membership.organization_id,
            totp_enabled=user.totp_enabled,
            is_active=user.is_active,
            created_at=user.created_at,
        ),
    )
    if response is not None:
        _set_session_cookies(response, request, session_obj)
    return session_obj


@router.post("/login", response_model=TokenSessionResponse)
@limiter.limit(settings.RATE_LIMIT_UPLOAD, key_func=rate_limit_ip_key_func)
def login_local_user(
    request: Request,
    response: Response,
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> TokenSessionResponse:
    """Authenticate local user with scrypt password, lockout enforcement, and optional TOTP."""
    normalized_email = payload.email.strip().lower()
    slug = payload.tenant_slug.strip().lower()
    org = db.query(Organization).filter(Organization.slug == slug).first()
    if org is None or not org.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    set_postgres_tenant_context(db, org.id)
    user = db.query(User).filter(User.email == normalized_email).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    now = datetime.now(timezone.utc)
    if user.locked_until is not None:
        locked_until = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            record_audit_log(
                db,
                tenant_id=org.id,
                action="auth.login.locked",
                resource_type="user",
                resource_id=user.id,
                actor_type="user",
                actor_id=user.id,
                actor_role="user",
                request=request,
                details={"method": "password"},
            )
            db.commit()
            raise HTTPException(
                status_code=423,
                detail="Account temporarily locked due to repeated failed login attempts",
            )
        user.locked_until = None
        user.failed_login_attempts = 0

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= max(1, int(settings.MAX_LOGIN_ATTEMPTS)):
            user.locked_until = now + timedelta(minutes=max(1, int(settings.LOCKOUT_MINUTES)))
        record_audit_log(
            db,
            tenant_id=org.id,
            action="auth.login.failed",
            resource_type="user",
            resource_id=user.id,
            actor_type="user",
            actor_id=user.id,
            actor_role="user",
            request=request,
            details={
                "reason": "invalid_password",
                "failed_attempts": user.failed_login_attempts,
                "locked": user.locked_until is not None,
            },
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.totp_enabled and not verify_totp(user.totp_secret, payload.totp_code):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= max(1, int(settings.MAX_LOGIN_ATTEMPTS)):
            user.locked_until = now + timedelta(minutes=max(1, int(settings.LOCKOUT_MINUTES)))
        record_audit_log(
            db,
            tenant_id=org.id,
            action="auth.login.failed",
            resource_type="user",
            resource_id=user.id,
            actor_type="user",
            actor_id=user.id,
            actor_role="user",
            request=request,
            details={
                "reason": "invalid_totp",
                "failed_attempts": user.failed_login_attempts,
                "locked": user.locked_until is not None,
            },
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing TOTP verification code")

    membership = (
        db.query(Membership)
        .filter(Membership.organization_id == org.id, Membership.user_id == user.id)
        .first()
    )
    if membership is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User is not a member of target organization")

    return _issue_user_session(db, user, membership, request=request, response=response, auth_method="password")


@router.post("/refresh", response_model=TokenSessionResponse)
@limiter.limit(settings.RATE_LIMIT_UPLOAD, key_func=rate_limit_ip_key_func)
def refresh_session(
    request: Request,
    response: Response,
    payload: RefreshRequest | None = None,
    db: Session = Depends(get_db),
) -> TokenSessionResponse:
    """Rotate refresh token and revoke entire session family on reuse detection."""
    body_token = payload.refresh_token.strip() if payload and payload.refresh_token else ""
    cookie_token = request.cookies.get(REFRESH_COOKIE_NAME, "").strip()
    raw_token = body_token or cookie_token
    if not raw_token or len(raw_token) < 10:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token is required")
    if not body_token and cookie_token:
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME, "")
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if not csrf_cookie or not csrf_header or not secrets.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token")
    token_digest = hash_refresh_token(raw_token)
    record = db.query(RefreshTokenRecord).filter(RefreshTokenRecord.token_hash == token_digest).first()
    if record is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    now = datetime.now(timezone.utc)
    if record.revoked_at is not None:
        # Refresh token replay detected: revoke all active tokens for this user + org session.
        (
            db.query(RefreshTokenRecord)
            .filter(
                RefreshTokenRecord.user_id == record.user_id,
                RefreshTokenRecord.organization_id == record.organization_id,
                RefreshTokenRecord.revoked_at.is_(None),
            )
            .update({"revoked_at": now}, synchronize_session=False)
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token reuse detected")

    exp = record.expires_at if record.expires_at.tzinfo else record.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now:
        record.revoked_at = now
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired")

    user = db.get(User, record.user_id)
    org = db.get(Organization, record.organization_id)
    membership = (
        db.query(Membership)
        .filter(Membership.organization_id == record.organization_id, Membership.user_id == record.user_id)
        .first()
    )
    if user is None or not user.is_active or org is None or not org.is_active or membership is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session is no longer valid")

    set_postgres_tenant_context(db, org.id)
    raw_new, new_hash = generate_refresh_token()
    replacement = RefreshTokenRecord(
        user_id=user.id,
        organization_id=membership.organization_id,
        token_hash=new_hash,
        expires_at=refresh_expiry_timestamp(),
    )
    db.add(replacement)
    db.flush()

    record.revoked_at = now
    record.replaced_by_id = replacement.id

    access_token, expires_in = create_access_token(
        user_id=user.id,
        tenant_id=membership.organization_id,
        role=membership.role,
        email=user.email,
    )
    db.commit()
    session_obj = TokenSessionResponse(
        access_token=access_token,
        refresh_token=raw_new,
        expires_in=expires_in,
        tenant_id=membership.organization_id,
        role=membership.role,
        user=UserSummary(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            role=membership.role,
            tenant_id=membership.organization_id,
            totp_enabled=user.totp_enabled,
            is_active=user.is_active,
            created_at=user.created_at,
        ),
    )
    _set_session_cookies(response, request, session_obj)
    return session_obj


@router.post("/logout")
def logout_session(
    request: Request,
    response: Response,
    payload: LogoutRequest | None = None,
    db: Session = Depends(get_db),
    principal: AuthUser = Depends(get_current_user),
) -> dict[str, str]:
    """Revoke presented refresh token and/or active refresh tokens for current user session."""
    now = datetime.now(timezone.utc)
    raw_refresh = (
        payload.refresh_token.strip()
        if payload and payload.refresh_token
        else request.cookies.get(REFRESH_COOKIE_NAME, "").strip()
    )
    if raw_refresh:
        digest = hash_refresh_token(raw_refresh)
        rec = db.query(RefreshTokenRecord).filter(RefreshTokenRecord.token_hash == digest).first()
        if rec is not None and rec.revoked_at is None:
            if principal.user_id is None or rec.user_id == principal.user_id:
                rec.revoked_at = now
    elif principal.user_id:
        (
            db.query(RefreshTokenRecord)
            .filter(
                RefreshTokenRecord.user_id == principal.user_id,
                RefreshTokenRecord.organization_id == principal.tenant_id,
                RefreshTokenRecord.revoked_at.is_(None),
            )
            .update({"revoked_at": now}, synchronize_session=False)
        )
    record_audit_log(
        db,
        tenant_id=principal.tenant_id,
        action="auth.logout",
        resource_type="session",
        resource_id=principal.user_id or principal.key_id or principal.key_name,
        actor=principal,
        request=request,
        details={"scope": "single_token" if raw_refresh else "all_org_sessions"},
    )
    db.commit()
    _clear_session_cookies(response)
    return {"status": "logged_out"}


@router.get("/me", response_model=MeResponse)
def get_me(principal: AuthUser = Depends(get_current_user)) -> MeResponse:
    """Return the resolved principal, active tenant, role, and granted permissions."""
    return MeResponse(
        actor_type=principal.actor_type,
        is_authenticated=principal.is_authenticated,
        tenant_id=principal.tenant_id,
        role=principal.role,
        key_name=principal.key_name,
        user_id=principal.user_id,
        key_id=principal.key_id,
        permissions=sorted(get_permissions_for_role(principal.role)),
    )


@router.post("/totp/enroll", response_model=TotpEnrollResponse)
def enroll_totp(
    request: Request,
    db: Session = Depends(get_db),
    principal: AuthUser = Depends(get_current_user),
) -> TotpEnrollResponse:
    """Generate a pending TOTP secret for an authenticated human user."""
    if principal.actor_type != "user" or not principal.user_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="TOTP enrollment requires a user session")
    user = db.get(User, principal.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    secret = generate_totp_secret()
    user.totp_secret = secret
    user.totp_enabled = False
    record_audit_log(
        db,
        tenant_id=principal.tenant_id,
        action="auth.totp.enrolled",
        resource_type="user",
        resource_id=user.id,
        actor=principal,
        request=request,
        details={"totp_enabled": False},
    )
    db.commit()
    return TotpEnrollResponse(secret=secret, otpauth_uri=build_totp_uri(secret, user.email))


@router.post("/totp/verify", response_model=TotpStatusResponse)
def verify_and_enable_totp(
    request: Request,
    payload: TotpVerifyRequest,
    db: Session = Depends(get_db),
    principal: AuthUser = Depends(get_current_user),
) -> TotpStatusResponse:
    """Verify a TOTP code against pending secret and enable MFA on the user account."""
    if principal.actor_type != "user" or not principal.user_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="TOTP verification requires a user session")
    user = db.get(User, principal.user_id)
    if user is None or not user.is_active or not user.totp_secret:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="TOTP is not enrolled")
    if not verify_totp(user.totp_secret, payload.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP verification code")
    user.totp_enabled = True
    record_audit_log(
        db,
        tenant_id=principal.tenant_id,
        action="auth.totp.enabled",
        resource_type="user",
        resource_id=user.id,
        actor=principal,
        request=request,
        details={"totp_enabled": True},
    )
    db.commit()
    return TotpStatusResponse(totp_enabled=True)


def _fetch_oidc_discovery() -> dict[str, Any]:
    issuer = settings.OIDC_ISSUER.strip().rstrip("/")
    if not issuer or not is_allowed_oidc_endpoint(issuer):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="OIDC issuer URL is invalid")
    discovery_url = f"{issuer}/.well-known/openid-configuration"
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(discovery_url)
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="OIDC discovery unavailable") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Invalid OIDC discovery metadata")
    return data


@router.get("/oidc/login", response_model=OidcLoginResponse)
def oidc_login(tenant_slug: str | None = Query(default=None, max_length=64)) -> OidcLoginResponse:
    """Start an OIDC Authorization Code flow with signed state and nonce."""
    if not settings.OIDC_ENABLED:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="OIDC login is not configured")
    discovery = _fetch_oidc_discovery()
    auth_endpoint = str(discovery.get("authorization_endpoint", "")).strip()
    if not auth_endpoint or not is_allowed_oidc_endpoint(auth_endpoint):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Invalid OIDC authorization endpoint")

    chosen_slug = (tenant_slug or settings.OIDC_DEFAULT_TENANT_SLUG).strip().lower()
    nonce = secrets.token_urlsafe(16)
    state = create_signed_oidc_state(tenant_slug=chosen_slug, nonce=nonce)
    params = urlencode({
        "response_type": "code",
        "client_id": settings.OIDC_CLIENT_ID.strip(),
        "redirect_uri": settings.OIDC_REDIRECT_URI.strip(),
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
    })
    separator = "&" if "?" in auth_endpoint else "?"
    return OidcLoginResponse(authorization_url=f"{auth_endpoint}{separator}{params}", state=state)


@router.get("/oidc/callback", response_model=TokenSessionResponse)
def oidc_callback(
    request: Request,
    response: Response,
    code: str = Query(min_length=1, max_length=2048),
    state: str = Query(min_length=10, max_length=2048),
    db: Session = Depends(get_db),
) -> TokenSessionResponse:
    """Complete OIDC login, verify state/nonce/claims, and issue SENTINEL session tokens."""
    if not settings.OIDC_ENABLED:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="OIDC login is not configured")
    try:
        state_payload = verify_oidc_state(state)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired OIDC state") from exc

    discovery = _fetch_oidc_discovery()
    token_endpoint = str(discovery.get("token_endpoint", "")).strip()
    userinfo_endpoint = str(discovery.get("userinfo_endpoint", "")).strip()
    if not token_endpoint or not is_allowed_oidc_endpoint(token_endpoint):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Invalid OIDC token endpoint")

    try:
        with httpx.Client(timeout=10.0) as client:
            token_resp = client.post(
                token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": settings.OIDC_REDIRECT_URI.strip(),
                    "client_id": settings.OIDC_CLIENT_ID.strip(),
                    "client_secret": settings.OIDC_CLIENT_SECRET.strip(),
                },
            )
            token_resp.raise_for_status()
            token_data = token_resp.json()
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC code exchange failed") from exc

    id_token = str(token_data.get("id_token", "")).strip()
    access_tok = str(token_data.get("access_token", "")).strip()
    if not id_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC provider did not return an id_token")

    try:
        claims = decode_id_token_claims(id_token)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid OIDC id_token") from exc

    expected_issuer = settings.OIDC_ISSUER.strip().rstrip("/")
    actual_issuer = str(claims.get("iss", "")).strip().rstrip("/")
    aud_claim = claims.get("aud")
    aud_ok = (
        aud_claim == settings.OIDC_CLIENT_ID.strip()
        if isinstance(aud_claim, str)
        else isinstance(aud_claim, list) and settings.OIDC_CLIENT_ID.strip() in aud_claim
    )
    if actual_issuer != expected_issuer or not aud_ok:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC issuer or audience mismatch")
    if claims.get("nonce") != state_payload.get("nonce"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC nonce mismatch")
    if int(claims.get("exp", 0) or 0) <= int(datetime.now(timezone.utc).timestamp()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC id_token expired")

    if userinfo_endpoint and is_allowed_oidc_endpoint(userinfo_endpoint) and access_tok:
        try:
            with httpx.Client(timeout=10.0) as client:
                ui_resp = client.get(userinfo_endpoint, headers={"Authorization": f"Bearer {access_tok}"})
                ui_resp.raise_for_status()
                ui_data = ui_resp.json()
            if isinstance(ui_data, dict):
                if ui_data.get("sub") and claims.get("sub") and ui_data["sub"] != claims["sub"]:
                    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC subject mismatch")
                claims = {**claims, **ui_data}
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC userinfo fetch failed") from exc

    sub = str(claims.get("sub", "")).strip()
    email = str(claims.get("email", "")).strip().lower()
    email_verified = bool(claims.get("email_verified", False))
    if not sub or not email or not email_verified:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="OIDC account missing verified email")

    tenant_slug = str(state_payload.get("tenant_slug", settings.OIDC_DEFAULT_TENANT_SLUG)).strip().lower()
    org = db.query(Organization).filter(Organization.slug == tenant_slug).first()
    if org is None or not org.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Target organization is inactive or unavailable")

    set_postgres_tenant_context(db, org.id)
    user = (
        db.query(User)
        .filter(User.oidc_issuer == expected_issuer, User.oidc_subject == sub)
        .first()
    )
    if user is None:
        user = db.query(User).filter(User.email == email).first()
        if user is not None:
            user.oidc_issuer = expected_issuer
            user.oidc_subject = sub

    if user is None:
        allowed_domains = {
            d.strip().lower()
            for d in settings.OIDC_ALLOWED_DOMAINS.split(",")
            if d.strip()
        }
        email_domain = email.rsplit("@", 1)[-1] if "@" in email else ""
        if email_domain not in allowed_domains:
            record_audit_log(
                db,
                tenant_id=org.id,
                action="auth.oidc.denied",
                resource_type="organization",
                resource_id=org.id,
                actor_type="oidc",
                actor_id=sub,
                actor_role="anonymous",
                request=request,
                details={"reason": "domain_not_allowed", "domain": email_domain},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="OIDC auto-provisioning is not permitted for this email domain",
            )
        user = User(
            email=email,
            display_name=str(claims.get("name") or email.split("@", 1)[0])[:128],
            oidc_issuer=expected_issuer,
            oidc_subject=sub,
            is_active=True,
        )
        db.add(user)
        db.flush()
        membership = Membership(organization_id=org.id, user_id=user.id, role="viewer")
        db.add(membership)
        db.flush()
    else:
        if not user.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is inactive")
        existing_membership = (
            db.query(Membership)
            .filter(Membership.organization_id == org.id, Membership.user_id == user.id)
            .first()
        )
        if existing_membership is None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User is not a member of organization")
        membership = existing_membership

    return _issue_user_session(db, user, membership, request=request, response=response, auth_method="oidc")
