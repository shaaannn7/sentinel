"""Signed (HMAC-SHA256), versioned JSON webhook payload builder and delivery."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import time
from typing import Any

from app.models.investigation import Investigation
from app.models.outbound import OutboundIntegration
from app.services.outbound.defang import (
    bounded_risk_score,
    defang_email,
    defang_text,
    extract_defanged_indicators,
    extract_top_evidence,
    investigation_url,
    resolve_model_version,
    sanitize_single_line,
)
from app.services.outbound.http_client import (
    HttpDeliveryResult,
    resolve_integration_url,
    send_json_with_retries,
)

WEBHOOK_SCHEMA_VERSION = "1.0"


def sign_webhook_payload(
    signing_secret: str,
    body_bytes: bytes,
    *,
    timestamp: int | None = None,
) -> tuple[int, str, str]:
    """Compute canonical `t=<ts>,v1=<hmac_sha256>` header for webhook verification."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    signed_message = f"{ts}.".encode("utf-8") + body_bytes
    digest = hmac.new(
        signing_secret.encode("utf-8"),
        signed_message,
        hashlib.sha256,
    ).hexdigest()
    return ts, digest, f"t={ts},v1={digest}"


def build_webhook_payload(
    inv: Investigation,
    *,
    event_type: str,
    delivery_id: str,
) -> dict[str, Any]:
    """Construct versioned (`schema_version: '1.0'`), defanged webhook payload without raw email bodies."""
    return {
        "schema_version": WEBHOOK_SCHEMA_VERSION,
        "event_type": sanitize_single_line(event_type, max_len=64),
        "delivery_id": delivery_id,
        "sent_at": datetime.now(timezone.utc).isoformat(),
        "tenant_id": inv.tenant_id,
        "investigation": {
            "id": inv.id,
            "external_id": sanitize_single_line(inv.external_id, max_len=64),
            "status": sanitize_single_line(inv.status, max_len=32),
            "verdict": sanitize_single_line(inv.verdict, max_len=32),
            "risk_score": bounded_risk_score(inv.risk_score),
            "confidence": round(max(0.0, min(100.0, float(inv.confidence or 0.0))), 1),
            "confidence_level": sanitize_single_line(inv.confidence_level, max_len=16),
            "score_version": sanitize_single_line(inv.score_version, max_len=32),
            "model_version": resolve_model_version(inv),
            "subject_defanged": defang_text(inv.subject, max_len=256),
            "sender_defanged": defang_email(inv.sender) if inv.sender else "",
            "investigation_url": investigation_url(inv.id),
            "evidence_top3": extract_top_evidence(inv, limit=3),
            "indicators_defanged": extract_defanged_indicators(inv, limit=20),
        },
    }


def deliver_webhook(
    integration: OutboundIntegration,
    credentials: dict[str, Any],
    inv: Investigation,
    *,
    event_type: str,
    delivery_id: str,
) -> tuple[HttpDeliveryResult, bytes]:
    """Serialize, HMAC-sign, and deliver a versioned webhook payload with bounded retries."""
    target_url = resolve_integration_url(integration, credentials)
    signing_secret = str(credentials.get("signing_secret") or "").strip()
    if not signing_secret:
        raise ValueError("Webhook integration requires credentials.signing_secret")

    payload = build_webhook_payload(inv, event_type=event_type, delivery_id=delivery_id)
    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    _, _, sig_header = sign_webhook_payload(signing_secret, body_bytes)

    headers = {
        "Content-Type": "application/json",
        "X-Sentinel-Event": sanitize_single_line(event_type, max_len=64),
        "X-Sentinel-Delivery-Id": delivery_id,
        "X-Sentinel-Schema-Version": WEBHOOK_SCHEMA_VERSION,
        "X-Sentinel-Signature": sig_header,
    }
    max_attempts = int((integration.config or {}).get("max_retries", 2)) + 1
    result = send_json_with_retries(
        target_url,
        method="POST",
        body_bytes=body_bytes,
        headers=headers,
        max_attempts=max_attempts,
    )
    return result, body_bytes
