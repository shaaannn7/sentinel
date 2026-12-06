"""Jira Cloud/Server & ServiceNow ticketing integrations with configurable field mapping & idempotent updates."""

from __future__ import annotations

import base64
import json
import re
from typing import Any
from urllib.parse import quote

from app.models.investigation import Investigation
from app.models.outbound import OutboundIntegration
from app.services.outbound.defang import (
    bounded_risk_score,
    defang_email,
    defang_text,
    extract_defanged_indicators,
    extract_top_evidence,
    investigation_url,
    sanitize_single_line,
)
from app.services.outbound.http_client import (
    HttpDeliveryResult,
    resolve_integration_url,
    send_json_with_retries,
)

_SAFE_TABLE_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_SAFE_ISSUE_REF_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,128}$")

_DEFAULT_PRIORITY_MAP = {
    "malicious": "Highest",
    "suspicious": "High",
    "benign": "Low",
    "unknown": "Medium",
}
_DEFAULT_URGENCY_MAP = {
    "malicious": "1",
    "suspicious": "2",
    "benign": "3",
    "unknown": "2",
}
_CONTEXT_FIELD_KEYS = frozenset({
    "verdict",
    "risk_score",
    "confidence",
    "investigation_id",
    "external_id",
    "investigation_url",
    "sender_defanged",
    "subject_defanged",
    "summary",
})


def build_ticket_context(inv: Investigation) -> tuple[dict[str, Any], list[str]]:
    """Build normalized, defanged ticket context values and formatted description lines (zero raw bodies)."""
    verdict_lower = sanitize_single_line(inv.verdict, max_len=32).lower() or "unknown"
    verdict_upper = verdict_lower.upper()
    score = bounded_risk_score(inv.risk_score)
    confidence = round(max(0.0, min(100.0, float(inv.confidence or 0.0))), 1)
    ext_id = sanitize_single_line(inv.external_id, max_len=64)
    subject = defang_text(inv.subject, max_len=160) or "(no subject)"
    sender = defang_email(inv.sender) if inv.sender else "(unknown sender)"
    inv_link = investigation_url(inv.id)
    summary = f"[SENTINEL] {verdict_upper} ({score}/100): {subject}"[:240]

    evidence_items = extract_top_evidence(inv, limit=3)
    indicators = extract_defanged_indicators(inv, limit=10)

    lines = [
        f"SENTINEL Investigation: {ext_id} ({inv.id})",
        f"Verdict: {verdict_upper} | Risk Score: {score}/100 | Confidence: {confidence}% ({inv.confidence_level})",
        f"Sender (Defanged): {sender}",
        f"Subject (Defanged): {subject}",
        f"Investigation Link: {inv_link}",
        "",
        "Top Evidence (Defanged):",
    ]
    if evidence_items:
        for idx, item in enumerate(evidence_items, start=1):
            detail = item["description"] or item["value"] or item["type"]
            lines.append(f"{idx}. [{item['type']}] {detail}")
    else:
        lines.append("1. No deterministic evidence items recorded.")

    if indicators:
        lines.append("")
        lines.append("Indicators (Defanged):")
        for ind in indicators:
            lines.append(f"- [{ind['type']}] {ind['value']} ({ind['threat_verdict']})")

    context = {
        "verdict": verdict_upper,
        "verdict_lower": verdict_lower,
        "risk_score": score,
        "confidence": confidence,
        "investigation_id": inv.id,
        "external_id": ext_id,
        "investigation_url": inv_link,
        "sender_defanged": sender,
        "subject_defanged": subject,
        "summary": summary,
    }
    return context, lines


def apply_field_mapping(
    target_fields: dict[str, Any],
    field_mapping: Any,
    context: dict[str, Any],
) -> dict[str, Any]:
    """Apply tenant-configured context field renames and static field defaults."""
    if not isinstance(field_mapping, dict):
        return target_fields

    for source_key, dest_field in field_mapping.items():
        if source_key in _CONTEXT_FIELD_KEYS and isinstance(dest_field, str) and dest_field.strip():
            target_fields[dest_field.strip()] = context[source_key]

    static_fields = field_mapping.get("static_fields")
    if isinstance(static_fields, dict):
        for k, v in static_fields.items():
            if isinstance(k, str) and k.strip():
                target_fields[k.strip()] = v

    return target_fields


def _build_basic_or_bearer_headers(credentials: dict[str, Any]) -> dict[str, str]:
    username = str(credentials.get("email") or credentials.get("username") or "").strip()
    secret = str(
        credentials.get("api_token")
        or credentials.get("password")
        or credentials.get("access_token")
        or ""
    ).strip()
    if not secret:
        raise ValueError("Ticketing integration requires encrypted API token or password credentials")

    auth_type = str(credentials.get("auth_type") or "").strip().lower()
    if auth_type == "bearer" or not username:
        auth_header = f"Bearer {secret}"
    else:
        raw_basic = f"{username}:{secret}".encode("utf-8")
        auth_header = "Basic " + base64.b64encode(raw_basic).decode("ascii")

    return {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": auth_header,
    }


def _jira_adf_description(lines: list[str]) -> dict[str, Any]:
    paragraphs = []
    for line in lines:
        content = [{"type": "text", "text": line}] if line else [{"type": "text", "text": " "}]
        paragraphs.append({"type": "paragraph", "content": content})
    return {"type": "doc", "version": 1, "content": paragraphs}


def _resolve_dict(parent: dict[str, Any], key: str, default: dict[str, str] | None = None) -> dict[str, Any]:
    val = parent.get(key)
    if isinstance(val, dict):
        return val
    return dict(default) if default is not None else {}


def _deliver_jira_ticket(
    integration: OutboundIntegration,
    credentials: dict[str, Any],
    inv: Investigation,
    *,
    existing_reference: str | None,
) -> tuple[HttpDeliveryResult, bytes, str | None]:
    base_url = resolve_integration_url(integration, credentials).rstrip("/")
    cfg = integration.config or {}
    project_key = str(cfg.get("project_key") or "").strip()
    if not project_key:
        raise ValueError("Jira integration requires config.project_key")

    issue_type = str(cfg.get("issue_type") or "Security").strip() or "Security"
    context, lines = build_ticket_context(inv)
    field_mapping = _resolve_dict(cfg, "field_mapping")
    priority_map = _resolve_dict(field_mapping, "priority_map", _DEFAULT_PRIORITY_MAP)
    priority_name = str(
        priority_map.get(context["verdict_lower"]) or _DEFAULT_PRIORITY_MAP.get(context["verdict_lower"], "Medium")
    )

    desc_format = str(cfg.get("description_format") or "adf").strip().lower()
    description_value: Any = "\n".join(lines) if desc_format == "plain" else _jira_adf_description(lines)

    fields: dict[str, Any] = {
        "summary": context["summary"],
        "description": description_value,
        "priority": {"name": priority_name},
        "labels": ["sentinel", f"verdict-{context['verdict_lower']}"],
    }
    if not existing_reference:
        fields["project"] = {"key": project_key}
        fields["issuetype"] = {"name": issue_type}

    apply_field_mapping(fields, field_mapping, context)

    payload = {"fields": fields}
    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = _build_basic_or_bearer_headers(credentials)
    max_attempts = int(cfg.get("max_retries", 2)) + 1

    if existing_reference:
        if not _SAFE_ISSUE_REF_RE.match(existing_reference):
            raise ValueError("Invalid stored Jira issue key format")
        url = f"{base_url}/rest/api/3/issue/{quote(existing_reference, safe='')}"
        method = "PUT"
    else:
        url = f"{base_url}/rest/api/3/issue"
        method = "POST"

    result = send_json_with_retries(
        url,
        method=method,
        body_bytes=body_bytes,
        headers=headers,
        max_attempts=max_attempts,
    )
    ref = existing_reference
    if result.ok and not ref and isinstance(result.response_json, dict):
        created_ref = result.response_json.get("key") or result.response_json.get("id")
        if created_ref:
            ref = str(created_ref)[:128]
    return result, body_bytes, ref


def _deliver_servicenow_incident(
    integration: OutboundIntegration,
    credentials: dict[str, Any],
    inv: Investigation,
    *,
    existing_reference: str | None,
) -> tuple[HttpDeliveryResult, bytes, str | None]:
    base_url = resolve_integration_url(integration, credentials).rstrip("/")
    cfg = integration.config or {}
    table = str(cfg.get("table") or "incident").strip()
    if not _SAFE_TABLE_RE.match(table):
        raise ValueError("ServiceNow table name contains disallowed characters")

    context, lines = build_ticket_context(inv)
    field_mapping = _resolve_dict(cfg, "field_mapping")
    urgency_map = _resolve_dict(field_mapping, "urgency_map", _DEFAULT_URGENCY_MAP)
    urgency_val = str(
        urgency_map.get(context["verdict_lower"]) or _DEFAULT_URGENCY_MAP.get(context["verdict_lower"], "2")
    )

    fields: dict[str, Any] = {
        "short_description": context["summary"][:160],
        "description": "\n".join(lines),
        "urgency": urgency_val,
        "impact": urgency_val,
    }
    apply_field_mapping(fields, field_mapping, context)

    body_bytes = json.dumps(fields, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = _build_basic_or_bearer_headers(credentials)
    max_attempts = int(cfg.get("max_retries", 2)) + 1

    if existing_reference:
        if not _SAFE_ISSUE_REF_RE.match(existing_reference):
            raise ValueError("Invalid stored ServiceNow sys_id format")
        url = f"{base_url}/api/now/table/{table}/{quote(existing_reference, safe='')}"
        method = "PATCH"
    else:
        url = f"{base_url}/api/now/table/{table}"
        method = "POST"

    result = send_json_with_retries(
        url,
        method=method,
        body_bytes=body_bytes,
        headers=headers,
        max_attempts=max_attempts,
    )
    ref = existing_reference
    if result.ok and not ref and isinstance(result.response_json, dict):
        inner = result.response_json.get("result")
        if isinstance(inner, dict):
            created_ref = inner.get("sys_id") or inner.get("number")
        else:
            created_ref = result.response_json.get("sys_id") or result.response_json.get("number")
        if created_ref:
            ref = str(created_ref)[:128]
    return result, body_bytes, ref


_TICKET_DELIVERY_HANDLERS = {
    "jira": _deliver_jira_ticket,
    "servicenow": _deliver_servicenow_incident,
}


def deliver_ticket(
    integration: OutboundIntegration,
    credentials: dict[str, Any],
    inv: Investigation,
    *,
    existing_reference: str | None = None,
) -> tuple[HttpDeliveryResult, bytes, str | None]:
    """Create or idempotently update a Jira issue or ServiceNow incident."""
    handler = _TICKET_DELIVERY_HANDLERS.get(integration.integration_type)
    if handler is None:
        raise ValueError(f"Unsupported ticketing integration type: {integration.integration_type!r}")
    return handler(integration, credentials, inv, existing_reference=existing_reference)
