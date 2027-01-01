"""Centralized rate limiting for SENTINEL API using slowapi."""

from __future__ import annotations

import hashlib
import ipaddress
import logging

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.core.config import settings

logger = logging.getLogger(__name__)


def _is_trusted_proxy(remote_host: str) -> bool:
    raw = (settings.TRUSTED_PROXY_IPS or "").strip()
    if not raw or not remote_host:
        return False
    try:
        remote_ip = ipaddress.ip_address(remote_host)
    except ValueError:
        return False
    for entry in raw.split(","):
        candidate = entry.strip()
        if not candidate:
            continue
        try:
            if "/" in candidate:
                if remote_ip in ipaddress.ip_network(candidate, strict=False):
                    return True
            elif remote_ip == ipaddress.ip_address(candidate):
                return True
        except ValueError:
            continue
    return False


def rate_limit_ip_key_func(request: Request) -> str:
    """Derive rate-limit key strictly from client IP, honoring forwarded headers only from trusted proxies."""
    remote_host = get_remote_address(request) or "127.0.0.1"
    if _is_trusted_proxy(remote_host):
        headers = getattr(request, "headers", None) or {}
        forwarded_for = headers.get("x-forwarded-for") or headers.get("X-Forwarded-For") or ""
        if forwarded_for:
            hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
            for hop in reversed(hops):
                if not _is_trusted_proxy(hop):
                    return f"ip:{hop}"
            if hops:
                return f"ip:{hops[0]}"
        real_ip = (headers.get("x-real-ip") or headers.get("X-Real-IP") or "").strip()
        if real_ip:
            return f"ip:{real_ip}"
    return f"ip:{remote_host}"


def set_verified_rate_limit_key(request: Request | None, raw_token: str | None) -> None:
    """Attach a hashed rate-limit bucket key to request.state only after credential verification."""
    if request is None or not raw_token:
        return
    digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()[:24]
    request.state.verified_rate_limit_key = f"key:{digest}"


def rate_limit_key_func(request: Request) -> str:
    """Derive rate-limit key from a verified credential hash, falling back to remote IP.

    Unverified client headers (e.g. random X-API-Key/Bearer tokens) never mint fresh buckets.
    """
    verified = getattr(getattr(request, "state", None), "verified_rate_limit_key", None)
    if isinstance(verified, str) and verified:
        return verified
    return rate_limit_ip_key_func(request)


# Use Redis-backed counters whenever REDIS_URL is configured; fallback to in-memory otherwise.
storage_uri = settings.REDIS_URL.strip() or "memory://"
try:
    limiter = Limiter(
        key_func=rate_limit_key_func,
        default_limits=[settings.RATE_LIMIT_DEFAULT] if settings.RATE_LIMIT_ENABLED else [],
        storage_uri=storage_uri,
        enabled=settings.RATE_LIMIT_ENABLED,
    )
except Exception as exc:
    logger.warning("Failed to initialize rate limiter with %s, falling back to memory: %s", storage_uri, exc)
    limiter = Limiter(
        key_func=rate_limit_key_func,
        default_limits=[settings.RATE_LIMIT_DEFAULT] if settings.RATE_LIMIT_ENABLED else [],
        storage_uri="memory://",
        enabled=settings.RATE_LIMIT_ENABLED,
    )


def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded) -> Response:
    """Return compliant 429 Too Many Requests response with Retry-After header and request ID."""
    retry_after = "60"
    if hasattr(exc, "detail") and exc.detail:
        detail_msg = f"Rate limit exceeded: {exc.detail}"
    else:
        detail_msg = "Rate limit exceeded. Please retry later."

    return JSONResponse(
        status_code=429,
        content={
            "error": detail_msg,
            "code": "RATE_LIMIT_EXCEEDED",
            "request_id": getattr(request.state, "request_id", None),
        },
        headers={
            "Retry-After": retry_after,
            "X-Request-ID": getattr(request.state, "request_id", "") or "",
        },
    )


__all__ = [
    "limiter",
    "rate_limit_exceeded_handler",
    "rate_limit_ip_key_func",
    "rate_limit_key_func",
    "set_verified_rate_limit_key",
]
