"""Transparent bounded score and conservative verdict calculation."""

from collections import defaultdict

from app.services.analysis.models import FindingDraft, ScoreResult

CATEGORY_CAPS = {
    "AUTHENTICATION": 25,
    "SENDER": 25,
    "URL": 25,
    "DOMAIN": 25,
    "ATTACHMENT": 25,
    "CONTENT": 25,
    "INFRASTRUCTURE": 15,
    "HEADER": 15,
    "IP": 10,
}

_HIGH_SIGNAL_TECH_CATEGORIES = {"AUTHENTICATION", "SENDER", "DOMAIN", "URL", "ATTACHMENT"}


def calculate(findings: list[FindingDraft], evidence_count: int, parsed) -> ScoreResult:
    raw = defaultdict(float)
    for finding in findings:
        raw[finding.category] += max(0, finding.points)
    capped = {category: min(value, CATEGORY_CAPS.get(category, 15)) for category, value in raw.items()}
    breakdown = {category: capped.get(category, 0) for category in CATEGORY_CAPS}
    score = min(100.0, float(sum(breakdown.values())))
    # Derive severity level and verdict from one monotonic score scale so a higher
    # score can never produce a safer verdict.
    if evidence_count == 0 or (not parsed.headers and not parsed.plain_body and not parsed.indicators):
        verdict = "INCONCLUSIVE"
        level = "LOW"
    elif score >= 70:
        verdict = "MALICIOUS"
        level = "CRITICAL"
    elif score >= 45:
        verdict = "PHISHING"
        level = "HIGH"
    elif score >= 25:
        verdict = "SUSPICIOUS"
        level = "MEDIUM"
    else:
        verdict = "BENIGN"
        level = "LOW"

    completeness_parts = [
        bool(parsed.headers),
        bool(parsed.auth_results),
        bool(parsed.hops),
        bool(parsed.plain_body or parsed.html_body),
        bool(parsed.indicators),
        bool(parsed.attachments),
    ]
    completeness = round(sum(completeness_parts) / len(completeness_parts) * 100, 1)
    confidence = (
        "HIGH"
        if completeness >= 80 and evidence_count >= 4
        else "MEDIUM"
        if completeness >= 40
        else "LOW"
    )
    from app.core.config import settings

    return ScoreResult(
        score,
        level,
        verdict,
        confidence,
        completeness,
        breakdown,
        score_version=settings.SCORE_VERSION,
    )
