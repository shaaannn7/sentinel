"""Transparent deterministic rule catalog: every rule has an ID, category, weight, severity, and rationale."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from app.services.analysis.models import EvidenceItem, FindingDraft


@dataclass(frozen=True)
class RuleDefinition:
    rule_id: str
    category: str
    weight: int
    severity: str
    title: str
    rationale: str


RULE_CATALOG: dict[str, RuleDefinition] = {
    # Authentication & Sender Alignment
    "AUTH-SPF-FAIL": RuleDefinition(
        "AUTH-SPF-FAIL", "AUTHENTICATION", 10, "MEDIUM",
        "SPF authentication failed",
        "Receiving MTA recorded SPF=FAIL; sending host IP is unauthorized by domain policy.",
    ),
    "AUTH-SPF-SOFTFAIL": RuleDefinition(
        "AUTH-SPF-SOFTFAIL", "AUTHENTICATION", 6, "MEDIUM",
        "SPF authentication softfail",
        "Receiving MTA recorded SPF=SOFTFAIL; domain owner marks sender host as suspicious.",
    ),
    "AUTH-SPF-PERMERROR": RuleDefinition(
        "AUTH-SPF-PERMERROR", "AUTHENTICATION", 8, "MEDIUM",
        "SPF authentication permerror",
        "SPF DNS record evaluation hit a permanent syntax or lookup error.",
    ),
    "AUTH-SPF-TEMPERROR": RuleDefinition(
        "AUTH-SPF-TEMPERROR", "AUTHENTICATION", 4, "LOW",
        "SPF authentication temperror",
        "SPF evaluation hit a transient DNS lookup error.",
    ),
    "AUTH-SPF-FORWARDED": RuleDefinition(
        "AUTH-SPF-FORWARDED", "AUTHENTICATION", 0, "INFO",
        "SPF mismatch mitigated by verified forwarding/DKIM alignment",
        "SPF failed or Return-Path differed across a relay/mailing list, while aligned DKIM/ARC passed.",
    ),
    "AUTH-DKIM-FAIL": RuleDefinition(
        "AUTH-DKIM-FAIL", "AUTHENTICATION", 10, "MEDIUM",
        "DKIM authentication failed",
        "DKIM signature verification failed, indicating header/body tampering or key mismatch.",
    ),
    "AUTH-DKIM-PERMERROR": RuleDefinition(
        "AUTH-DKIM-PERMERROR", "AUTHENTICATION", 8, "MEDIUM",
        "DKIM authentication permerror",
        "DKIM verification encountered a permanent signature or key format error.",
    ),
    "AUTH-DMARC-FAIL": RuleDefinition(
        "AUTH-DMARC-FAIL", "AUTHENTICATION", 15, "HIGH",
        "DMARC authentication failed",
        "Both SPF and DKIM failed to align with the visible RFC5322.From domain under DMARC.",
    ),
    "AUTH-DMARC-PERMERROR": RuleDefinition(
        "AUTH-DMARC-PERMERROR", "AUTHENTICATION", 8, "MEDIUM",
        "DMARC authentication permerror",
        "DMARC policy record evaluation encountered a permanent syntax/DNS error.",
    ),
    "AUTH-RETURN-PATH-MISMATCH": RuleDefinition(
        "AUTH-RETURN-PATH-MISMATCH", "SENDER", 10, "MEDIUM",
        "Sender domain alignment mismatch",
        "Envelope Return-Path domain differs from visible From domain without aligned DKIM/DMARC.",
    ),
    "AUTH-REPLY-TO-DIVERGENCE": RuleDefinition(
        "AUTH-REPLY-TO-DIVERGENCE", "SENDER", 12, "MEDIUM",
        "Reply-To domain mismatch",
        "Reply-To domain diverges from displayed From domain, routing replies to a different party.",
    ),
    "AUTH-DISP-DOMAIN": RuleDefinition(
        "AUTH-DISP-DOMAIN", "SENDER", 16, "HIGH",
        "Display name embeds spoofed external domain",
        "From display name contains a domain or email address whose domain differs from the actual sender domain.",
    ),
    "AUTH-DISP-BRAND": RuleDefinition(
        "AUTH-DISP-BRAND", "SENDER", 14, "MEDIUM",
        "Display name impersonates protected brand or executive role",
        "From display name asserts a protected brand or finance/IT authority from an unaligned external domain.",
    ),
    # Header Forensics
    "HDR-TIMESTAMP-MALFORMED": RuleDefinition(
        "HDR-TIMESTAMP-MALFORMED", "HEADER", 2, "LOW",
        "Malformed Received timestamp",
        "Received relay header contains an unparseable timestamp.",
    ),
    "HDR-TIMESTAMP-ORDER": RuleDefinition(
        "HDR-TIMESTAMP-ORDER", "HEADER", 3, "LOW",
        "Received timestamp ordering anomaly",
        "Observed Received hop timestamps appear out of chronological sequence.",
    ),
    # URL Forensics
    "URL-IP-LITERAL": RuleDefinition(
        "URL-IP-LITERAL", "URL", 10, "LOW",
        "URL uses an IP address instead of a domain.",
        "Direct IP URL bypasses domain reputation and DNS transparency.",
    ),
    "URL-NONSTANDARD-PORT": RuleDefinition(
        "URL-NONSTANDARD-PORT", "URL", 3, "INFO",
        "Non-standard web port observed.",
        "Link targets a TCP port other than 80/443.",
    ),
    "URL-SHORTENER": RuleDefinition(
        "URL-SHORTENER", "URL", 5, "LOW",
        "URL shortening service detected.",
        "Shortened URL masks true landing host without expansion.",
    ),
    "URL-ENCODED": RuleDefinition(
        "URL-ENCODED", "URL", 5, "LOW",
        "Encoded URL characteristics observed.",
        "Repeated percent-encoding can conceal path targets or parameters.",
    ),
    "URL-TEXT-MISMATCH": RuleDefinition(
        "URL-TEXT-MISMATCH", "URL", 25, "HIGH",
        "Mismatched anchor link text and target URL",
        "HTML link displays a trusted domain/URL in visible text while href navigates to an unrelated host.",
    ),
    # Domain & Lookalike Analysis
    "DOM-LOOKALIKE": RuleDefinition(
        "DOM-LOOKALIKE", "DOMAIN", 16, "MEDIUM",
        "Potential lookalike domain",
        "Domain resembles a protected brand via edit-distance or visual substitution (0/o, 1/l, rn/m).",
    ),
    "DOM-HOMOGLYPH": RuleDefinition(
        "DOM-HOMOGLYPH", "DOMAIN", 25, "HIGH",
        "Unicode homoglyph or IDN punycode impersonation signal",
        "Domain mixes non-ASCII Unicode confusable characters or xn-- punycode labels with brand/phishing context.",
    ),
    "DOM-PUNYCODE": RuleDefinition(
        "DOM-PUNYCODE", "DOMAIN", 4, "INFO",
        "Internationalized/punycode domain observed.",
        "URL host contains punycode (xn--) label.",
    ),
    "DOM-SUBDOMAINS": RuleDefinition(
        "DOM-SUBDOMAINS", "DOMAIN", 2, "INFO",
        "Many hostname labels observed.",
        "Deep subdomain nesting can mask the true registrable domain.",
    ),
    # Attachment Forensics
    "ATT-EXECUTABLE": RuleDefinition(
        "ATT-EXECUTABLE", "ATTACHMENT", 20, "HIGH",
        "Executable extension detected in attachment filename.",
        "Attachment uses a directly executable script or binary extension.",
    ),
    "ATT-DOUBLE-EXT": RuleDefinition(
        "ATT-DOUBLE-EXT", "ATTACHMENT", 15, "MEDIUM",
        "Double extension observed in attachment filename.",
        "Masqueraded dual-extension filename tries to disguise an executable payload.",
    ),
    "ATT-MIME-MISMATCH": RuleDefinition(
        "ATT-MIME-MISMATCH", "ATTACHMENT", 8, "MEDIUM",
        "Attachment extension and MIME type differ.",
        "Declared MIME type conflicts with filename extension.",
    ),
    "ATT-NO-EXT": RuleDefinition(
        "ATT-NO-EXT", "ATTACHMENT", 1, "INFO",
        "Attachment has no file extension.",
        "Attachment omits a standard file extension.",
    ),
    "ATT-HTML-SMUGGLED": RuleDefinition(
        "ATT-HTML-SMUGGLED", "ATTACHMENT", 25, "HIGH",
        "HTML smuggling payload indicators detected in attachment",
        "Attached HTML/SVG file contains JavaScript payload assembly cues (atob/Blob/createObjectURL/data URI).",
    ),
    "ATT-ACTIVE-MARKUP": RuleDefinition(
        "ATT-ACTIVE-MARKUP", "ATTACHMENT", 10, "MEDIUM",
        "Active HTML or SVG markup attachment detected",
        "Attached .html, .htm, or .svg file renders active browser markup when opened locally.",
    ),
    "ATT-CREDENTIAL-FORM": RuleDefinition(
        "ATT-CREDENTIAL-FORM", "ATTACHMENT", 25, "HIGH",
        "Credential form or active script detected in HTML/SVG attachment",
        "Attached HTML/SVG markup contains password input fields, external form actions, or inline script handlers.",
    ),
    # Content & Social Engineering Cues
    "CNT-URGENCY": RuleDefinition(
        "CNT-URGENCY", "CONTENT", 5, "MEDIUM",
        "Urgency-based social engineering language detected.",
        "Time-pressure phrasing tries to rush recipient action without verification.",
    ),
    "CNT-SUSPENSION": RuleDefinition(
        "CNT-SUSPENSION", "CONTENT", 4, "LOW",
        "Account suspension language observed.",
        "Threat of account lock/suspension used as coercion pretext.",
    ),
    "CNT-CREDENTIALS": RuleDefinition(
        "CNT-CREDENTIALS", "CONTENT", 10, "MEDIUM",
        "Credential request language observed.",
        "Message solicits password, login, MFA code, or credential re-entry.",
    ),
    "CNT-CREDENTIAL-LINK": RuleDefinition(
        "CNT-CREDENTIAL-LINK", "CONTENT", 25, "MEDIUM",
        "Account/password expiry pretext paired with external link",
        "Message warns of password expiry or requests account verification alongside a link to an external domain.",
    ),
    "CNT-FREEMAIL-PAYMENT": RuleDefinition(
        "CNT-FREEMAIL-PAYMENT", "CONTENT", 25, "MEDIUM",
        "Payment or wire-transfer request from free-mail provider",
        "Message solicits a payment, wire transfer, gift card, or invoice settlement from a public free-mail address.",
    ),
    "CNT-PAYMENT": RuleDefinition(
        "CNT-PAYMENT", "CONTENT", 5, "LOW",
        "Payment-related request language observed.",
        "Message involves wire transfers, bank accounts, invoices, or gift cards.",
    ),
    "CNT-RESET": RuleDefinition(
        "CNT-RESET", "CONTENT", 4, "LOW",
        "Password-reset or security-verification language observed.",
        "Message prompts security verification or password reset.",
    ),
    "CNT-HTML-SMUGGLE": RuleDefinition(
        "CNT-HTML-SMUGGLE", "CONTENT", 25, "HIGH",
        "HTML smuggling script cues detected in email body",
        "HTML message contains encoded payload assembly primitives (atob/Blob/createObjectURL).",
    ),
    "CNT-QR-PHISH": RuleDefinition(
        "CNT-QR-PHISH", "CONTENT", 25, "MEDIUM",
        "QR-code credential verification pretext observed",
        "Message directs recipient to scan an attached/embedded QR code to verify login/MFA without standard URLs.",
    ),
    "CNT-CALLBACK": RuleDefinition(
        "CNT-CALLBACK", "CONTENT", 25, "MEDIUM",
        "Callback phishing billing dispute helpline observed",
        "Zero-link billing/subscription renewal charge notice urges calling an inline phone helpline to cancel.",
    ),
}


def get_rule_rationale(rule_id: str | None) -> str:
    """Return human-readable rationale for a registered rule ID."""
    if not rule_id:
        return "Deterministic analyzer finding."
    defn = RULE_CATALOG.get(rule_id)
    return defn.rationale if defn is not None else "Deterministic analyzer finding."


def make_finding(
    rule_id: str,
    evidence: Iterable[EvidenceItem],
    source: str,
    *,
    title_override: str | None = None,
    description_override: str | None = None,
    points_override: int | None = None,
    severity_override: str | None = None,
    confidence: str = "MEDIUM",
) -> FindingDraft:
    """Build a FindingDraft backed by RULE_CATALOG metadata and tag primary evidence metadata with rule_id."""
    defn = RULE_CATALOG[rule_id]
    ev_list = list(evidence)
    if ev_list:
        meta = dict(ev_list[0].metadata or {})
        meta.setdefault("rule_id", defn.rule_id)
        ev_list[0].metadata = meta
    return FindingDraft(
        severity=severity_override or defn.severity,
        category=defn.category,
        title=title_override or defn.title,
        description=description_override or defn.rationale,
        evidence=ev_list,
        source=source,
        points=defn.weight if points_override is None else points_override,
        confidence=confidence,
        rule_id=defn.rule_id,
    )
