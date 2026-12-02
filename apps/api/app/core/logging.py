"""Structured and sanitized logging with request-ID correlation for SENTINEL."""

from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
from typing import Any

_request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)

# Patterns matching sensitive keys or bearer credentials in text
_SENSITIVE_KEY_RE = re.compile(
    r'(?i)(api[_-]?key|secret|password|auth[_-]?token|authorization)["\']?\s*[:=]\s*["\']?([^"\'\s,;]+)',
)
_BEARER_RE = re.compile(
    r'(?i)\b(bearer)\s+([a-zA-Z0-9_\-\.]+)',
)


def get_request_id() -> str | None:
    """Return the active request correlation ID for the current execution context."""
    return _request_id_var.get()


def set_request_id(request_id: str | None) -> contextvars.Token[str | None]:
    """Bind request_id to the current async/thread context and return reset token."""
    return _request_id_var.set(request_id)


def reset_request_id(token: contextvars.Token[str | None]) -> None:
    """Restore previous request_id context."""
    _request_id_var.reset(token)


class RequestIDFilter(logging.Filter):
    """Attach the active context request_id to every emitted LogRecord."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not getattr(record, "request_id", None):
            setattr(record, "request_id", get_request_id() or "-")
        return True


class SanitizingFilter(logging.Filter):
    """Redact passwords, API keys, and authorization tokens from all log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _SENSITIVE_KEY_RE.sub(r'\1: [REDACTED]', record.msg)
            record.msg = _BEARER_RE.sub(r'\1 [REDACTED]', record.msg)
        if record.args:
            if isinstance(record.args, dict):
                clean_args = {}
                for k, v in record.args.items():
                    if any(term in str(k).lower() for term in ("key", "secret", "password", "token", "auth")):
                        clean_args[k] = "[REDACTED]"
                    else:
                        clean_args[k] = v
                record.args = clean_args
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    "[REDACTED]" if any(term in str(arg).lower() for term in ("bearer ", "key=")) else arg
                    for arg in record.args
                )
        return True


class JSONFormatter(logging.Formatter):
    """Emit structured JSON log entries for log collectors."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj: dict[str, Any] = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        req_id = getattr(record, "request_id", None) or get_request_id()
        if req_id and req_id != "-":
            log_obj["request_id"] = req_id
        if hasattr(record, "investigation_id"):
            log_obj["investigation_id"] = getattr(record, "investigation_id")
        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_obj)


def setup_logging(log_level: str = "INFO", json_format: bool = False) -> None:
    """Configure sanitized logging with request correlation and optional JSON output."""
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
            logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - [req=%(request_id)s] - %(message)s")
        )

    root_logger.addHandler(handler)


logger = logging.getLogger("sentinel")

__all__ = [
    "JSONFormatter",
    "RequestIDFilter",
    "SanitizingFilter",
    "get_request_id",
    "logger",
    "reset_request_id",
    "set_request_id",
    "setup_logging",
]
