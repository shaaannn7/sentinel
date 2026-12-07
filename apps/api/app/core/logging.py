"""Structured JSON and sanitized logging with tenant, job, and request correlation."""

from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from typing import Any

_request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)
_tenant_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("tenant_id", default=None)
_job_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("job_id", default=None)

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b")
_SENTINEL_KEY_RE = re.compile(r"\bsnt_[0-9a-fA-F]{4,16}_[A-Za-z0-9_-]+\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_URL_CRED_RE = re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@")
_SENSITIVE_KEY_RE = re.compile(
    r'(?i)(api[_-]?key|client[_-]?secret|signing[_-]?secret|shared[_-]?secret|master[_-]?key|'
    r'refresh[_-]?token|access[_-]?token|auth[_-]?token|authorization|totp[_-]?secret|'
    r'secret|password|passphrase|dek|kek|cookie|set-cookie|x-api-key|x-csrf-token|'
    r'plain[_-]?body|html[_-]?body|raw[_-]?email)'
    r'(["\']?\s*[:=]\s*["\']?)'
    r'(?!\[REDACTED(?:_[A-Z0-9_]+)?\](?=$|[\s,;}"\']))'
    r'([^"\'\s,;}\]]+)',
)
_SENSITIVE_ARG_TERMS = (
    "key",
    "secret",
    "password",
    "passphrase",
    "token",
    "auth",
    "cookie",
    "credential",
    "dek",
    "kek",
    "body",
)


def get_request_id() -> str | None:
    return _request_id_var.get()


def set_request_id(request_id: str | None) -> contextvars.Token[str | None]:
    return _request_id_var.set(request_id)


def reset_request_id(token: contextvars.Token[str | None]) -> None:
    _request_id_var.reset(token)


def get_tenant_id() -> str | None:
    return _tenant_id_var.get()


def set_tenant_id(tenant_id: str | None) -> contextvars.Token[str | None]:
    return _tenant_id_var.set(tenant_id)


def reset_tenant_id(token: contextvars.Token[str | None]) -> None:
    _tenant_id_var.reset(token)


def get_job_id() -> str | None:
    return _job_id_var.get()


def set_job_id(job_id: str | None) -> contextvars.Token[str | None]:
    return _job_id_var.set(job_id)


def reset_job_id(token: contextvars.Token[str | None]) -> None:
    _job_id_var.reset(token)


def redact_log_text(text: str) -> str:
    """Mask tokens, API keys, passwords, cookies, and raw body fields in log strings."""
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", text)
    cleaned = _SENTINEL_KEY_RE.sub("[REDACTED_API_KEY]", cleaned)
    cleaned = _BEARER_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _URL_CRED_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _SENSITIVE_KEY_RE.sub(r"\1\2[REDACTED]", cleaned)
    return cleaned


class RequestIDFilter(logging.Filter):
    """Attach active request_id, tenant_id, and job_id correlation fields to LogRecords."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not getattr(record, "request_id", None):
            record.request_id = get_request_id() or "-"
        if not getattr(record, "tenant_id", None):
            record.tenant_id = get_tenant_id() or "-"
        if not getattr(record, "job_id", None):
            record.job_id = get_job_id() or "-"
        return True


class SanitizingFilter(logging.Filter):
    """Redact credentials, API keys, JWTs, cookies, and sensitive payloads from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_log_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: "[REDACTED]"
                    if any(term in str(k).lower() for term in _SENSITIVE_ARG_TERMS)
                    else redact_log_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_log_text(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
        return True


class JSONFormatter(logging.Formatter):
    """Emit structured, redacted JSON log lines with request, tenant, and job correlation."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj: dict[str, Any] = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_log_text(record.getMessage()),
        }
        req_id = getattr(record, "request_id", None) or get_request_id()
        if req_id and req_id != "-":
            log_obj["request_id"] = req_id
        tenant_id = getattr(record, "tenant_id", None) or get_tenant_id()
        if tenant_id and tenant_id != "-":
            log_obj["tenant_id"] = tenant_id
        job_id = getattr(record, "job_id", None) or get_job_id()
        if job_id and job_id != "-":
            log_obj["job_id"] = job_id
        trace_id = getattr(record, "trace_id", None)
        span_id = getattr(record, "span_id", None)
        if not trace_id:
            try:
                from app.core.tracing import current_trace_ids

                trace_id, span_id = current_trace_ids()
            except Exception:
                trace_id, span_id = None, None
        if trace_id:
            log_obj["trace_id"] = trace_id
        if span_id:
            log_obj["span_id"] = span_id
        if hasattr(record, "investigation_id"):
            log_obj["investigation_id"] = record.investigation_id
        if record.exc_info:
            log_obj["exception"] = redact_log_text(self.formatException(record.exc_info))
        return json.dumps(log_obj)


def setup_logging(log_level: str = "INFO", json_format: bool = True) -> None:
    """Configure sanitized structured logging with request/tenant/job correlation."""
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))

    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(RequestIDFilter())
    handler.addFilter(SanitizingFilter())

    if json_format:
        handler.setFormatter(JSONFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s - %(name)s - %(levelname)s - [req=%(request_id)s tenant=%(tenant_id)s job=%(job_id)s] - %(message)s"
            )
        )

    root_logger.addHandler(handler)


logger = logging.getLogger("sentinel")

__all__ = [
    "JSONFormatter",
    "RequestIDFilter",
    "SanitizingFilter",
    "get_job_id",
    "get_request_id",
    "get_tenant_id",
    "logger",
    "redact_log_text",
    "reset_job_id",
    "reset_request_id",
    "reset_tenant_id",
    "set_job_id",
    "set_request_id",
    "set_tenant_id",
    "setup_logging",
]
