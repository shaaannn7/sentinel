"""Configurable, evidence-backed content signal rules including QR and callback phishing cues."""

from __future__ import annotations

import re

from app.services.analysis.evidence import evidence, safe_excerpt
from app.services.analysis.models import AnalyzerResult, EvidenceItem
from app.services.email_parser.body import strip_html
from app.services.email_parser.models import ParsedEmail
from app.services.scoring.rules import make_finding

RULES = (
    (
        "CNT-URGENCY",
        re.compile(r"\b(within\s+\d+\s*(hours?|days?)|immediately|urgent|act now|final warning)\b", re.I),
        "urgency",
    ),
    (
        "CNT-SUSPENSION",
        re.compile(r"\b(account|access).{0,30}(suspend|disabled|locked)\b", re.I),
        "suspension",
    ),
    (
        "CNT-CREDENTIALS",
        re.compile(r"\b(verify|confirm|provide|enter|re-verify).{0,40}(password|login|credential|security code|one[- ]time code|mfa)\b", re.I),
        "credentials",
    ),
    (
        "CNT-PAYMENT",
        re.compile(r"\b(gift cards?|wire transfer|payment|invoice|bank account|bank routing)\b", re.I),
        "payment",
    ),
    (
        "CNT-RESET",
        re.compile(r"\b(password reset|reset your password|security verification)\b", re.I),
        "reset",
    ),
)

_QR_CUE_RE = re.compile(r"\b(scan.{0,45}qr\s*code|qr\s*code.{0,45}(camera|smartphone|verify|mfa|2fa|login))\b", re.I)
_QR_CONTEXT_RE = re.compile(r"\b(password|mfa|2fa|authenticator|login|verify|re-verify|token|expires)\b", re.I)
_PHONE_RE = re.compile(r"(?:\+\d{1,3}[\-\s.]?)?(?:\(\d{3}\)|\d{3})[\-\s.]\d{3}[\-\s.]\d{3,4}\b")
_CALLBACK_PRETEXT_RE = re.compile(
    r"\b(auto[- ]?renewal|debited|dispute|refund|unauthorized|helpline|support|toll[- ]?free|cancel)\b",
    re.I,
)


def _is_esp_aligned_bulk(parsed: ParsedEmail) -> bool:
    has_list_unsub = any(h.name.lower() == "list-unsubscribe" for h in parsed.headers)
    dkim_pass = any(a.protocol.upper() == "DKIM" and a.result.upper() == "PASS" for a in parsed.auth_results)
    dmarc_pass = any(a.protocol.upper() == "DMARC" and a.result.upper() == "PASS" for a in parsed.auth_results)
    return has_list_unsub and dkim_pass and dmarc_pass


def analyze(parsed: ParsedEmail) -> AnalyzerResult:
    result = AnalyzerResult(stage="CONTENT_ANALYSIS")
    body_text = parsed.plain_body or strip_html(parsed.html_body or "")
    text = f"{parsed.subject or ''} {body_text}".strip()
    if not body_text:
        result.warnings.append("No plain-text content observed")

    esp_bulk = _is_esp_aligned_bulk(parsed)
    for rule_id, pattern, key in RULES:
        if esp_bulk and rule_id in {"CNT-URGENCY", "CNT-PAYMENT"}:
            continue
        match = pattern.search(text)
        if not match:
            continue
        excerpt = safe_excerpt(text[max(0, match.start() - 60) : match.end() + 100])
        ev = evidence(
            EvidenceItem(
                "CONTENT",
                "plain-text body",
                excerpt,
                f"Content excerpt matched the configured {key} rule.",
                {"rule": key, "rule_id": rule_id},
            )
        )
        result.evidence.append(ev)
        result.findings.append(make_finding(rule_id, [ev], "content"))

    # Inline HTML smuggling cues preserved before HTML sanitization
    smuggle_cues = list(getattr(parsed, "html_smuggling_cues", []) or [])
    if smuggle_cues:
        ev_smug = evidence(
            EvidenceItem(
                "CONTENT",
                "html body",
                ", ".join(smuggle_cues),
                f"Inline HTML smuggling cues observed: {', '.join(smuggle_cues)}.",
                {"rule_id": "CNT-HTML-SMUGGLE", "cues": smuggle_cues},
            )
        )
        result.evidence.append(ev_smug)
        result.findings.append(make_finding("CNT-HTML-SMUGGLE", [ev_smug], "content", confidence="HIGH"))

    # Zero-link QR phishing cues paired with image attachment or credential/MFA pretext
    has_image_att = any((att.extension or "").lower() in {"png", "jpg", "jpeg", "gif", "svg"} for att in parsed.attachments)
    qr_match = _QR_CUE_RE.search(text)
    if qr_match and (_QR_CONTEXT_RE.search(text) or has_image_att):
        ev_qr = evidence(
            EvidenceItem(
                "CONTENT",
                "plain-text body",
                safe_excerpt(text[max(0, qr_match.start() - 40) : qr_match.end() + 80]),
                "Email instructs recipient to scan a QR code alongside credential/MFA or image-attachment cues.",
                {"rule_id": "CNT-QR-PHISH", "has_image_attachment": has_image_att},
            )
        )
        result.evidence.append(ev_qr)
        result.findings.append(make_finding("CNT-QR-PHISH", [ev_qr], "content"))

    # Zero-link callback phishing cues (phone helpline + billing dispute/cancellation pretext)
    if not esp_bulk:
        phone_match = _PHONE_RE.search(text)
        pretext_hits = len(set(m.lower() for m in _CALLBACK_PRETEXT_RE.findall(text)))
        if phone_match and pretext_hits >= 2:
            ev_cb = evidence(
                EvidenceItem(
                    "CONTENT",
                    "plain-text body",
                    safe_excerpt(text[max(0, phone_match.start() - 60) : phone_match.end() + 80]),
                    f"Callback number {phone_match.group(0)} paired with billing dispute/cancellation cues.",
                    {"rule_id": "CNT-CALLBACK", "phone": phone_match.group(0)},
                )
            )
            result.evidence.append(ev_cb)
            result.findings.append(make_finding("CNT-CALLBACK", [ev_cb], "content"))

    result.data = {"rules_evaluated": len(RULES) + 3, "content_available": bool(text)}
    return result
