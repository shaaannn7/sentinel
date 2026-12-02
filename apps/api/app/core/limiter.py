"""Centralized rate limiting for SENTINEL API using slowapi."""

from __future__ import annotations

import hashlib
import logging

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.core.auth import _extract_token
from app.core.config import settings

logger = logging.getLogger(__name__)


def rate_limit_key_func(request: Request) -> str:
    """Derive rate-limit key from SHA-256 of authenticated credential or remote IP address."""
    token = _extract_token(
        x_api_key=request.headers.get("x-api-key"),
        authorization=request.headers.get("authorization"),
    )
    if token:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:24]
        return f"key:{digest}"
    return f"ip:{get_remote_address(request) or '127.0.0.1'}"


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


__all__ = ["limiter", "rate_limit_exceeded_handler", "rate_limit_key_func"]
