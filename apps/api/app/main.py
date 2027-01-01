"""FastAPI entry point for SENTINEL backend with defense-in-depth hardening."""

from __future__ import annotations

import logging
import re
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.routes import audit, auth, brain, connectors, health, investigations, jobs, outbound, tenant, users
from app.core.config import settings, validate_runtime_security
from app.core.limiter import limiter, rate_limit_exceeded_handler
from app.core.logging import (
    reset_job_id,
    reset_request_id,
    reset_tenant_id,
    set_job_id,
    set_request_id,
    set_tenant_id,
    setup_logging,
)
from app.core.metrics import record_http_request
from app.core.tracing import configure_tracing, start_span
from app.db.base import Base
from app.db.session import engine
from app.db.tenant import ensure_default_organization
from app.models.api_key import ApiKeyRecord
from app.services.artifact_storage import LocalArtifactStorage

setup_logging(
    log_level=settings.LOG_LEVEL,
    json_format=settings.LOG_FORMAT.strip().lower() == "json",
)
logger = logging.getLogger("sentinel.app")

_REQUEST_ID_SAFE_RE = re.compile(r"[^a-zA-Z0-9._\-]")
_HTTP_ERROR_CODES = {
    400: "BAD_REQUEST",
    401: "UNAUTHORIZED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    409: "CONFLICT",
    413: "PAYLOAD_TOO_LARGE",
    422: "VALIDATION_ERROR",
    423: "ACCOUNT_LOCKED",
    429: "RATE_LIMIT_EXCEEDED",
    500: "INTERNAL_SERVER_ERROR",
    503: "SERVICE_UNAVAILABLE",
}


def _sanitize_request_id(raw: str | None) -> str:
    if not raw:
        return str(uuid.uuid4())
    cleaned = _REQUEST_ID_SAFE_RE.sub("", raw.strip())[:64]
    return cleaned or str(uuid.uuid4())


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db_has_active_keys = False
    try:
        with Session(bind=engine) as db:
            ensure_default_organization(db)
            db.commit()
            db_has_active_keys = (
                db.query(ApiKeyRecord)
                .filter(ApiKeyRecord.is_active.is_(True), ApiKeyRecord.revoked_at.is_(None))
                .first()
                is not None
            )
    except Exception:
        db_has_active_keys = False
    validate_runtime_security(bind_host=settings.APP_HOST, db_has_active_keys=db_has_active_keys)
    configure_tracing()
    logger.info("SENTINEL backend initialized successfully (score_version=%s)", settings.SCORE_VERSION)
    yield


app = FastAPI(
    title="SENTINEL API",
    version="0.1.0",
    description="Evidence-first email threat detection and forensic investigation platform",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)
app.add_middleware(SlowAPIMiddleware)

storage = LocalArtifactStorage()

# Restrictive CORS configuration (never wildcard)
cors_origins = [
    origin.strip()
    for origin in settings.CORS_ORIGINS.split(",")
    if origin.strip() and origin.strip() != "*"
]
if not cors_origins and settings.DEMO_MODE:
    cors_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=bool(cors_origins),
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-Request-ID", "X-CSRF-Token"],
)


@app.middleware("http")
async def request_context_and_security_headers(request: Request, call_next):
    req_id = _sanitize_request_id(request.headers.get("X-Request-ID"))
    request.state.request_id = req_id
    req_token = set_request_id(req_id)
    tenant_token = set_tenant_id(None)
    job_token = set_job_id(None)
    started = time.perf_counter()
    status_code = 500
    response: Response | None = None

    try:
        with start_span(
            f"HTTP {request.method}",
            attributes={
                "http.method": request.method,
                "url.path": request.url.path,
                "sentinel.request_id": req_id,
            },
        ) as span:
            response = await call_next(request)
            status_code = response.status_code
            if span.is_recording():
                span.set_attribute("http.status_code", status_code)
                tenant_val = getattr(request.state, "tenant_id", None)
                if tenant_val:
                    span.set_attribute("sentinel.tenant_id", str(tenant_val))
    finally:
        duration_seconds = time.perf_counter() - started
        duration_ms = int(duration_seconds * 1000)
        matched_route = request.scope.get("route")
        route_label = getattr(matched_route, "path", None)
        if not route_label:
            route_label = request.url.path if request.url.path in {"/health", "/ready", "/metrics"} else "unmatched"
        record_http_request(request.method, route_label, status_code, duration_seconds)
        logger.info(
            "http_request method=%s path=%s status=%d duration_ms=%d request_id=%s",
            request.method,
            request.url.path,
            status_code,
            duration_ms,
            req_id,
        )
        reset_job_id(job_token)
        reset_tenant_id(tenant_token)
        reset_request_id(req_token)

    if response is None:
        raise RuntimeError("Request pipeline exited without producing a response")

    response.headers["X-Request-ID"] = req_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'",
    )
    response.headers.setdefault("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
    return response


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    """Return unified error payloads with stable codes and request_id."""
    req_id = getattr(request.state, "request_id", None) or _sanitize_request_id(request.headers.get("X-Request-ID"))
    code = _HTTP_ERROR_CODES.get(exc.status_code, f"HTTP_{exc.status_code}")
    message = exc.detail if isinstance(exc.detail, str) else "Request failed"
    if exc.status_code >= 500 and exc.status_code != 503:
        message = "An internal server error occurred while processing the request"

    headers = dict(exc.headers or {})
    headers["X-Request-ID"] = req_id
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": message,
            "code": code,
            "request_id": req_id,
        },
        headers=headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Return unified 422 validation error payloads without exposing raw server state."""
    req_id = getattr(request.state, "request_id", None) or _sanitize_request_id(request.headers.get("X-Request-ID"))
    sanitized_errors = [
        {"loc": list(err.get("loc", [])), "msg": str(err.get("msg", "")), "type": str(err.get("type", ""))}
        for err in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={
            "error": "Request validation failed",
            "code": "VALIDATION_ERROR",
            "request_id": req_id,
            "details": sanitized_errors,
        },
        headers={"X-Request-ID": req_id},
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Sanitize unexpected server exceptions to prevent internal information leakage."""
    req_id = getattr(request.state, "request_id", None) or _sanitize_request_id(request.headers.get("X-Request-ID"))
    logger.exception("unhandled_server_error request_id=%s path=%s exc=%s", req_id, request.url.path, exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "An internal server error occurred while processing the request",
            "code": "INTERNAL_SERVER_ERROR",
            "request_id": req_id,
        },
        headers={"X-Request-ID": req_id},
    )


app.include_router(health.router)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(tenant.router)
app.include_router(audit.router)
app.include_router(jobs.router)
app.include_router(investigations.router)
app.include_router(brain.router)
app.include_router(connectors.router)
app.include_router(outbound.router)

__all__ = ["app", "storage"]
