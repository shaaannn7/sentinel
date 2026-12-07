"""Unified outbound dispatch, delivery logging, and integration health updates."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import logging
import uuid

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.metrics import record_outbound_delivery

from app.db.tenant import TenantRepository
from app.models.investigation import Investigation
from app.models.outbound import OutboundDeliveryLog, OutboundIntegration
from app.services.connectors.base import sanitize_connector_error
from app.services.connectors.secrets import unseal_outbound_credentials
from app.services.outbound.chat import deliver_chat_notification
from app.services.outbound.http_client import HttpDeliveryResult
from app.services.outbound.rules import build_routing_context, matches_routing_rules
from app.services.outbound.ticketing import deliver_ticket
from app.services.outbound.webhooks import deliver_webhook


def _record_delivery_health(
    integration: OutboundIntegration,
    *,
    ok: bool,
    error_summary: str | None,
) -> None:
    now = datetime.now(timezone.utc)
    if ok:
        integration.health_status = "healthy"
        integration.last_delivery_at = now
        integration.last_error = None
    else:
        integration.health_status = "degraded" if integration.health_status == "healthy" else "error"
        integration.last_error = error_summary


def _find_existing_ticket_reference(
    db: Session,
    *,
    tenant_id: str,
    integration_id: str,
    investigation_id: str,
) -> str | None:
    row = (
        TenantRepository(db, tenant_id)
        .query_delivery_logs()
        .filter(
            OutboundDeliveryLog.integration_id == integration_id,
            OutboundDeliveryLog.investigation_id == investigation_id,
            OutboundDeliveryLog.external_reference.isnot(None),
        )
        .order_by(OutboundDeliveryLog.created_at.desc())
        .first()
    )
    return row.external_reference if row is not None else None


def dispatch_for_integration(
    db: Session,
    *,
    integration: OutboundIntegration,
    inv: Investigation,
    event_type: str,
    link_investigation: bool = True,
) -> OutboundDeliveryLog:
    """Execute one outbound delivery attempt for an integration and persist its delivery log."""
    delivery_id = str(uuid.uuid4())
    creds = unseal_outbound_credentials(db, integration)
    body_bytes = b""
    external_reference: str | None = None
    if link_investigation and integration.integration_type in {"jira", "servicenow"}:
        external_reference = _find_existing_ticket_reference(
            db,
            tenant_id=integration.tenant_id,
            integration_id=integration.id,
            investigation_id=inv.id,
        )

    try:
        if integration.integration_type in {"slack", "teams"}:
            result, body_bytes = deliver_chat_notification(integration, creds, inv)
        elif integration.integration_type == "webhook":
            result, body_bytes = deliver_webhook(
                integration,
                creds,
                inv,
                event_type=event_type,
                delivery_id=delivery_id,
            )
        elif integration.integration_type in {"jira", "servicenow"}:
            result, body_bytes, external_reference = deliver_ticket(
                integration,
                creds,
                inv,
                existing_reference=external_reference,
            )
        else:
            result = HttpDeliveryResult(
                ok=False,
                attempt_count=1,
                error_summary=f"Unsupported integration type: {integration.integration_type}",
            )
    except Exception as exc:
        result = HttpDeliveryResult(
            ok=False,
            attempt_count=1,
            error_summary=sanitize_connector_error(exc),
        )

    now = datetime.now(timezone.utc)
    digest = hashlib.sha256(body_bytes).hexdigest() if body_bytes else None
    log = OutboundDeliveryLog(
        id=delivery_id,
        tenant_id=integration.tenant_id,
        integration_id=integration.id,
        investigation_id=inv.id if link_investigation else None,
        event_type=event_type,
        status="delivered" if result.ok else "failed",
        attempt_count=max(1, result.attempt_count),
        http_status=result.status_code,
        external_reference=external_reference,
        error_summary=result.error_summary,
        payload_digest=digest,
        delivered_at=now if result.ok else None,
    )
    db.add(log)
    _record_delivery_health(integration, ok=result.ok, error_summary=result.error_summary)
    record_outbound_delivery(integration.integration_type, log.status)
    db.flush()
    return log


def dispatch_investigation_events(
    db: Session,
    *,
    inv: Investigation,
    event_type: str = "investigation.completed",
    integration_id: str | None = None,
    ignore_rules: bool = False,
) -> list[OutboundDeliveryLog]:
    """Dispatch matching tenant outbound integrations for an investigation."""
    repo = TenantRepository(db, inv.tenant_id)
    integrations = repo.query_outbound_integrations().all()
    if integration_id is not None:
        integrations = [i for i in integrations if i.id == integration_id]

    ctx = build_routing_context(db, inv, event_type=event_type)
    logs: list[OutboundDeliveryLog] = []
    for integration in integrations:
        if not ignore_rules and not matches_routing_rules(integration, inv, ctx):
            continue
        if ignore_rules and not integration.enabled and integration_id is None:
            continue
        logs.append(
            dispatch_for_integration(
                db,
                integration=integration,
                inv=inv,
                event_type=event_type,
            )
        )
    return logs


_OUTBOUND_LOGGER = logging.getLogger(__name__)


def trigger_post_analysis_outbound(db: Session, inv: Investigation) -> list[OutboundDeliveryLog]:
    """Best-effort post-analysis outbound dispatch hook executed after an investigation commits."""
    if not settings.OUTBOUND_INTEGRATIONS_ENABLED:
        return []
    if inv.status not in {"completed", "partial"}:
        return []
    try:
        logs = dispatch_investigation_events(
            db,
            inv=inv,
            event_type="investigation.completed",
        )
        if logs:
            db.commit()
        return logs
    except Exception as exc:
        db.rollback()
        _OUTBOUND_LOGGER.warning(
            "post_analysis_outbound_dispatch_failed investigation_id=%s err=%s",
            inv.id,
            type(exc).__name__,
        )
        return []
