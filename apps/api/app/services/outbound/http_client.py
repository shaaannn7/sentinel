"""Shared SSRF-safe HTTP delivery client with bounded jittered retries for outbound channels."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
import random
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.models.outbound import OutboundIntegration
from app.services.connectors.base import sanitize_connector_error, validate_connector_endpoint
from app.services.threat_intel import resolve_and_validate_addresses


@dataclass
class HttpDeliveryResult:
    ok: bool
    status_code: int | None = None
    attempt_count: int = 0
    response_json: dict[str, Any] | None = None
    error_summary: str | None = None


def resolve_integration_url(
    integration: OutboundIntegration,
    credentials: dict[str, Any] | None = None,
) -> str:
    """Resolve and SSRF-validate the target HTTPS (or loopback test) endpoint URL."""
    creds = credentials or {}
    cfg = integration.config or {}
    raw_url = str(
        creds.get("webhook_url")
        or cfg.get("webhook_url")
        or cfg.get("url")
        or cfg.get("base_url")
        or ""
    ).strip()
    if not raw_url:
        raise ValueError(f"Integration {integration.integration_type!r} requires a target endpoint URL")
    return validate_connector_endpoint(raw_url)


def pin_url_to_resolved_ip(url: str) -> tuple[str, str]:
    """Replace a hostname with one validated IP and return the original hostname."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        return url, host
    except ValueError:
        pass

    addresses = resolve_and_validate_addresses(host)
    if not addresses:
        raise ValueError("Connector endpoint hostname could not be resolved safely")

    pinned_ip = addresses[0]
    pinned = httpx.URL(url).copy_with(host=pinned_ip)
    return str(pinned), host


def send_json_with_retries(
    url: str,
    *,
    method: str = "POST",
    body_bytes: bytes,
    headers: dict[str, str],
    max_attempts: int | None = None,
) -> HttpDeliveryResult:
    """Execute a bounded JSON HTTP request with exponential jittered retries on transient failures."""
    validated_url = validate_connector_endpoint(url)
    pinned_url, host = pin_url_to_resolved_ip(validated_url)
    parsed_url = urlsplit(validated_url)
    host_header = host
    if parsed_url.port is not None:
        host_header = f"{host}:{parsed_url.port}"
    pinned_headers = dict(headers)
    pinned_headers["Host"] = host_header
    attempts_limit = max(1, int(max_attempts or (settings.PROVIDER_RETRY_ATTEMPTS + 1)))

    last_status: int | None = None
    last_error: str | None = None

    with httpx.Client(
        timeout=settings.OUTBOUND_HTTP_TIMEOUT_SECONDS,
        follow_redirects=False,
        trust_env=host not in {"127.0.0.1", "localhost", "::1"},
    ) as client:
        for attempt in range(1, attempts_limit + 1):
            try:
                request_kwargs: dict[str, Any] = {
                    "method": method.upper(),
                    "url": pinned_url,
                    "content": body_bytes,
                    "headers": pinned_headers,
                }
                if parsed_url.scheme.lower() == "https":
                    try:
                        ipaddress.ip_address(host)
                    except ValueError:
                        request_kwargs["extensions"] = {"sni_hostname": host}
                response = client.request(**request_kwargs)
                last_status = response.status_code
                if 200 <= response.status_code < 300:
                    parsed: dict[str, Any] | None = None
                    try:
                        data = response.json()
                        if isinstance(data, dict):
                            parsed = data
                    except Exception:
                        parsed = None
                    return HttpDeliveryResult(
                        ok=True,
                        status_code=response.status_code,
                        attempt_count=attempt,
                        response_json=parsed,
                    )

                retryable = response.status_code in {408, 429} or response.status_code >= 500
                last_error = sanitize_connector_error(f"HTTP {response.status_code}")
                if not retryable or attempt >= attempts_limit:
                    return HttpDeliveryResult(
                        ok=False,
                        status_code=response.status_code,
                        attempt_count=attempt,
                        error_summary=last_error,
                    )

                retry_after = response.headers.get("Retry-After", "").strip()
                if retry_after.isdigit():
                    delay = min(float(retry_after), 2.0)
                else:
                    delay = settings.PROVIDER_RETRY_BASE_SECONDS * (2 ** (attempt - 1))
                    delay += random.uniform(0.0, settings.PROVIDER_RETRY_BASE_SECONDS)  # noqa: S311
                time.sleep(delay)
            except httpx.HTTPError as exc:
                last_error = sanitize_connector_error(exc)
                if attempt >= attempts_limit:
                    return HttpDeliveryResult(
                        ok=False,
                        status_code=last_status,
                        attempt_count=attempt,
                        error_summary=last_error,
                    )
                delay = settings.PROVIDER_RETRY_BASE_SECONDS * (2 ** (attempt - 1))
                delay += random.uniform(0.0, settings.PROVIDER_RETRY_BASE_SECONDS)  # noqa: S311
                time.sleep(delay)

    return HttpDeliveryResult(
        ok=False,
        status_code=last_status,
        attempt_count=attempts_limit,
        error_summary=last_error or "Delivery failed",
    )
