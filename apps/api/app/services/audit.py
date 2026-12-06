"""Append-only security audit logging service with strict metadata sanitization."""

from __future__ import annotations

from typing import Any, Mapping

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.auth import AuthUser
from app.core.logging import get_request_id
from app.db.tenant import set_postgres_tenant_context
from app.models.tenant import AuditLog

_BLOCKED_DETAIL_EXACT = frozenset({
    "password",
    "password_hash",
    "secret",
    "totp_secret",
    "client_secret",
    "api_key",
    "key_hash",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "raw_email",
    "email_body",
    "body",
    "body_text",
    "body_html",
    "raw_headers",
    "headers",
    "authorization",
    "cookie",
    "content",
    "payload",
    "credentials",
})

_BLOCKED_DETAIL_SUBSTRINGS = (
    "password",
    "secret",
    "token",
    "api_key",
    "authorization",
    "cookie",
    "raw_email",
    "email_body",
    "raw_headers",
    "body_html",
    "body_text",
)


def extract_client_ip(request: Request | None) -> str | None:
    """Extract the peer client IP address cleanly without trusting spoofable headers."""
    if request is None or request.client is None or not request.client.host:
        return None
    return str(request.client.host)[:64]


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower()
    if normalized in _BLOCKED_DETAIL_EXACT:
        return True
    return any(fragment in normalized for fragment in _BLOCKED_DETAIL_SUBSTRINGS)


def _sanitize_scalar(value: Any) -> str | int | float | bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        return value[:256]
    return str(value)[:256]


def sanitize_audit_details(details: Mapping[str, Any] | None) -> dict[str, Any]:
    """Strip secrets/raw email content keys and bound metadata sizes before persisting."""
    if not details:
        return {}
    cleaned: dict[str, Any] = {}
    for raw_key, raw_val in details.items():
        if len(cleaned) >= 20:
            break
        key = str(raw_key).strip()[:64]
        if not key or _is_sensitive_key(key):
            continue
        if isinstance(raw_val, (list, tuple)):
            items: list[str | int | float | bool | None] = []
            for item in list(raw_val)[:10]:
                items.append(_sanitize_scalar(item))
            cleaned[key] = items
        else:
            cleaned[key] = _sanitize_scalar(raw_val)
    return cleaned


def record_audit_log(
    db: Session,
    *,
    tenant_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    actor: AuthUser | None = None,
    actor_type: str | None = None,
    actor_id: str | None = None,
    actor_role: str | None = None,
    request: Request | None = None,
    ip_address: str | None = None,
    request_id: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> AuditLog:
    """Append a structured security audit event to the caller's DB session."""
    resolved_actor_type = actor_type or (actor.actor_type if actor else "system")
    resolved_actor_id = actor_id or (
        (actor.user_id or actor.key_id or actor.key_name) if actor else "system"
    )
    resolved_actor_role = actor_role or (actor.role if actor else "system")
    resolved_request_id = (
        request_id
        or getattr(getattr(request, "state", None), "request_id", None)
        or get_request_id()
    )
    resolved_ip = ip_address or extract_client_ip(request)

    set_postgres_tenant_context(db, tenant_id)
    entry = AuditLog(
        tenant_id=tenant_id,
        actor_type=str(resolved_actor_type)[:32],
        actor_id=str(resolved_actor_id)[:128],
        actor_role=str(resolved_actor_role)[:32],
        action=str(action)[:64],
        resource_type=str(resource_type)[:64],
        resource_id=str(resource_id)[:128],
        ip_address=resolved_ip[:64] if resolved_ip else None,
        request_id=str(resolved_request_id)[:64] if resolved_request_id else None,
        details=sanitize_audit_details(details),
    )
    db.add(entry)
    return entry
