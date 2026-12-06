"""Routing rule evaluation for outbound notifications, webhooks, and ticketing."""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.db.tenant import TenantRepository
from app.models.connector import IngestedMessage
from app.models.investigation import Investigation
from app.models.outbound import OutboundIntegration
from app.services.outbound.defang import bounded_risk_score


@dataclass
class RoutingContext:
    """Resolved investigation provenance used to evaluate tenant outbound routing rules."""

    tenant_id: str
    event_type: str = "investigation.completed"
    connector_ids: set[str] = field(default_factory=set)
    mailboxes: set[str] = field(default_factory=set)


def build_routing_context(
    db: Session,
    inv: Investigation,
    *,
    event_type: str = "investigation.completed",
) -> RoutingContext:
    """Collect connector IDs and mailbox identifiers linked to an investigation within its tenant."""
    ctx = RoutingContext(tenant_id=inv.tenant_id, event_type=event_type)
    repo = TenantRepository(db, inv.tenant_id)
    ingested_rows = (
        repo.query_ingested_messages()
        .filter(IngestedMessage.investigation_id == inv.id)
        .all()
    )
    if ingested_rows:
        connector_ids = {row.connector_id for row in ingested_rows if row.connector_id}
        ctx.connector_ids.update(connector_ids)
        if connector_ids:
            for conn in repo.query_connectors().all():
                if conn.id not in connector_ids:
                    continue
                cfg = conn.config or {}
                for key in ("mailbox", "user_id", "mailbox_id", "address", "folder"):
                    val = str(cfg.get(key) or "").strip().lower()
                    if val:
                        ctx.mailboxes.add(val)

    for art in list(getattr(inv, "artifacts", []) or []):
        for hdr in list(getattr(art, "headers", []) or []):
            if str(getattr(hdr, "name", "")).strip().lower() in {"to", "delivered-to", "x-original-to"}:
                raw_val = str(getattr(hdr, "value", "")).strip().lower()
                if raw_val:
                    ctx.mailboxes.add(raw_val)

    return ctx


def matches_routing_rules(
    integration: OutboundIntegration,
    inv: Investigation,
    ctx: RoutingContext,
    *,
    ignore_enabled: bool = False,
) -> bool:
    """Return True when the integration's configured rules match the investigation and provenance."""
    if not ignore_enabled and not integration.enabled:
        return False

    rules = integration.rules or {}
    if not isinstance(rules, dict):
        return False

    allowed_tenants = rules.get("tenants") or []
    if allowed_tenants and ctx.tenant_id not in {str(t) for t in allowed_tenants}:
        return False

    allowed_events = rules.get("event_types") or []
    if allowed_events and ctx.event_type not in {str(e) for e in allowed_events}:
        return False

    allowed_verdicts = rules.get("verdicts") or []
    if allowed_verdicts:
        verdicts_lower = {str(v).strip().lower() for v in allowed_verdicts if str(v).strip()}
        if (inv.verdict or "").strip().lower() not in verdicts_lower:
            return False

    min_score = rules.get("min_risk_score")
    if min_score is not None:
        if bounded_risk_score(inv.risk_score) < float(min_score):
            return False

    rule_connectors = rules.get("connector_ids") or []
    if rule_connectors:
        expected_conns = {str(cid).strip() for cid in rule_connectors if str(cid).strip()}
        if expected_conns.isdisjoint(ctx.connector_ids):
            return False

    rule_mailboxes = rules.get("mailboxes") or []
    if rule_mailboxes:
        expected_boxes = [str(m).strip().lower() for m in rule_mailboxes if str(m).strip()]
        if not any(
            expected == observed or expected in observed
            for expected in expected_boxes
            for observed in ctx.mailboxes
        ):
            return False

    return True
