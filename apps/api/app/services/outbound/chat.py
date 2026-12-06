"""Slack Block Kit & Microsoft Teams Adaptive Card builders and delivery."""

from __future__ import annotations

import json
from typing import Any

from app.models.investigation import Investigation
from app.models.outbound import OutboundIntegration
from app.services.outbound.defang import (
    bounded_risk_score,
    defang_email,
    defang_text,
    extract_top_evidence,
    investigation_url,
    sanitize_single_line,
)
from app.services.outbound.http_client import (
    HttpDeliveryResult,
    resolve_integration_url,
    send_json_with_retries,
)


def _format_evidence_lines(inv: Investigation) -> list[str]:
    items = extract_top_evidence(inv, limit=3)
    if not items:
        return ["No deterministic evidence items recorded."]
    lines: list[str] = []
    for idx, item in enumerate(items, start=1):
        desc = item["description"] or item["value"] or item["type"]
        lines.append(f"{idx}. [{item['type']}] {desc}")
    return lines


def build_slack_payload(inv: Investigation) -> dict[str, Any]:
    """Build a Slack Block Kit alert without raw bodies or live clickable malicious URLs."""
    score = bounded_risk_score(inv.risk_score)
    verdict = sanitize_single_line(inv.verdict, max_len=32).upper() or "UNKNOWN"
    ext_id = sanitize_single_line(inv.external_id, max_len=64)
    subject = defang_text(inv.subject, max_len=160) or "(no subject)"
    sender = defang_email(inv.sender) if inv.sender else "(unknown sender)"
    inv_link = investigation_url(inv.id)
    evidence_lines = _format_evidence_lines(inv)

    summary_text = f"SENTINEL Alert: {ext_id} | {verdict} ({score}/100)"
    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": summary_text[:150], "emoji": False},
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Verdict:*\n{verdict}"},
                {"type": "mrkdwn", "text": f"*Risk Score:*\n{score}/100"},
                {"type": "mrkdwn", "text": f"*Sender:*\n{sender}"},
                {"type": "mrkdwn", "text": f"*Subject:*\n{subject}"},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "*Top Evidence (Defanged):*\n" + "\n".join(evidence_lines),
            },
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"<{inv_link}|Open Investigation in SENTINEL>",
            },
        },
    ]
    return {"text": summary_text, "blocks": blocks}


def build_teams_payload(inv: Investigation) -> dict[str, Any]:
    """Build a Microsoft Teams Adaptive Card alert without raw bodies or clickable malicious URLs."""
    score = bounded_risk_score(inv.risk_score)
    verdict = sanitize_single_line(inv.verdict, max_len=32).upper() or "UNKNOWN"
    ext_id = sanitize_single_line(inv.external_id, max_len=64)
    subject = defang_text(inv.subject, max_len=160) or "(no subject)"
    sender = defang_email(inv.sender) if inv.sender else "(unknown sender)"
    inv_link = investigation_url(inv.id)
    evidence_lines = _format_evidence_lines(inv)

    card = {
        "$schema": "https://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [
            {
                "type": "TextBlock",
                "size": "Medium",
                "weight": "Bolder",
                "text": f"SENTINEL Alert: {ext_id} — {verdict} ({score}/100)",
                "wrap": True,
            },
            {
                "type": "FactSet",
                "facts": [
                    {"title": "Verdict", "value": verdict},
                    {"title": "Risk Score", "value": f"{score}/100"},
                    {"title": "Sender", "value": sender},
                    {"title": "Subject", "value": subject},
                ],
            },
            {
                "type": "TextBlock",
                "weight": "Bolder",
                "text": "Top Evidence (Defanged)",
                "wrap": True,
            },
            {
                "type": "TextBlock",
                "text": "\n".join(evidence_lines),
                "wrap": True,
            },
        ],
        "actions": [
            {
                "type": "Action.OpenUrl",
                "title": "Open Investigation",
                "url": inv_link,
            }
        ],
    }
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }
        ],
    }


_CHAT_PAYLOAD_BUILDERS = {
    "slack": build_slack_payload,
    "teams": build_teams_payload,
}


def deliver_chat_notification(
    integration: OutboundIntegration,
    credentials: dict[str, Any],
    inv: Investigation,
) -> tuple[HttpDeliveryResult, bytes]:
    """Build and post a Slack or Teams notification and return delivery result + serialized bytes."""
    builder = _CHAT_PAYLOAD_BUILDERS.get(integration.integration_type)
    if builder is None:
        raise ValueError(f"Unsupported chat notification type: {integration.integration_type!r}")
    target_url = resolve_integration_url(integration, credentials)
    payload = builder(inv)
    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    max_attempts = int((integration.config or {}).get("max_retries", 2)) + 1
    result = send_json_with_retries(
        target_url,
        method="POST",
        body_bytes=body_bytes,
        headers={"Content-Type": "application/json"},
        max_attempts=max_attempts,
    )
    return result, body_bytes
