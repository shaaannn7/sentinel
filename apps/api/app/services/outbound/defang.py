"""Indicator/text defanging and safe investigation summary extractors (no raw bodies or live links)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.core.config import settings
from app.models.investigation import Investigation

_CONTROL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]+")
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'`]+")
_MAILTO_RE = re.compile(r"(?i)\bmailto:([^\s<>\"'`]+)")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,24})\b")
_IPV4_RE = re.compile(r"(?<![\[0-9])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\]0-9])")
_DOMAIN_RE = re.compile(
    r"(?<![\[@A-Za-z0-9_\-])([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,24})(?![\]A-Za-z0-9_\-])"
)
_SCHEME_MAP = {
    "http": "hxxp",
    "https": "hxxps",
    "ftp": "fxp",
    "ftps": "fxps",
}


def sanitize_single_line(value: str | None, *, max_len: int = 512) -> str:
    """Strip ASCII control characters and collapse runs of whitespace safely."""
    if not value:
        return ""
    cleaned = _CONTROL_RE.sub(" ", str(value)).strip()
    cleaned = re.sub(r"\s{2,}", " ", cleaned)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def defang_dots(value: str) -> str:
    """Replace bare dots with [.] without double-escaping existing [.] markers."""
    return re.sub(r"(?<!\[)\.(?!\])", "[.]", value)


def defang_url(raw_url: str) -> str:
    """Defang HTTP/HTTPS/FTP URL scheme and authority dots so chat/ticket clients never auto-link."""
    cleaned = sanitize_single_line(raw_url, max_len=1024)
    if not cleaned:
        return ""
    try:
        parsed = urlsplit(cleaned)
    except Exception:
        return defang_dots(re.sub(r"(?i)^http(s?)://", r"hxxp\1://", cleaned))

    scheme = _SCHEME_MAP.get(parsed.scheme.lower(), parsed.scheme.lower())
    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
        netloc = f"{userinfo}[@]{defang_dots(hostport)}"
    else:
        netloc = defang_dots(netloc)

    path = defang_dots(parsed.path) if parsed.path else ""
    query = defang_dots(parsed.query) if parsed.query else ""
    return urlunsplit((scheme, netloc, path, query, ""))


def defang_email(address: str) -> str:
    """Defang an email address so clients never convert it to a live mailto: link."""
    cleaned = sanitize_single_line(address, max_len=320)
    if "@" not in cleaned:
        return defang_dots(cleaned)
    local, _, domain = cleaned.rpartition("@")
    return f"{local}[@]{defang_dots(domain)}"


def defang_indicator_value(indicator_type: str, value: str) -> str:
    """Defang an indicator uniformly based on its indicator type."""
    kind = (indicator_type or "").strip().upper()
    cleaned = sanitize_single_line(value, max_len=1024)
    if not cleaned:
        return ""
    if kind == "URL" or cleaned.lower().startswith(("http://", "https://", "ftp://")):
        return defang_url(cleaned)
    if kind == "EMAIL" or "@" in cleaned:
        return defang_email(cleaned)
    if kind in {"DOMAIN", "IP"}:
        return defang_dots(cleaned)
    return defang_text(cleaned, max_len=512)


def defang_text(value: str | None, *, max_len: int = 512) -> str:
    """Defang untrusted URLs, email addresses, IPs, and hostnames inside free-form text."""
    text = sanitize_single_line(value, max_len=max_len * 2)
    if not text:
        return ""

    text = _MAILTO_RE.sub(lambda m: f"mailt0:{defang_email(m.group(1))}", text)
    text = _URL_RE.sub(lambda m: defang_url(m.group(0)), text)
    text = _EMAIL_RE.sub(lambda m: f"{m.group(1)}[@]{defang_dots(m.group(2))}", text)
    text = _IPV4_RE.sub(lambda m: defang_dots(m.group(1)), text)
    text = _DOMAIN_RE.sub(lambda m: defang_dots(m.group(1)), text)
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def bounded_risk_score(score: float | None) -> float:
    """Clamp risk score strictly to [0.0, 100.0] rounded to 1 decimal place."""
    numeric = float(score or 0.0)
    return round(max(0.0, min(100.0, numeric)), 1)


def investigation_url(investigation_id: str) -> str:
    """Build the trusted SENTINEL UI deep link for an investigation."""
    base = (settings.UI_BASE_URL or "http://localhost:3000").strip().rstrip("/")
    return f"{base}/investigations/{investigation_id}"


def resolve_model_version(inv: Investigation) -> str | None:
    """Resolve active ML classifier version or audit fallback without failing if artifacts are absent."""
    for audit in reversed(list(getattr(inv, "ai_audits", []) or [])):
        ver = getattr(audit, "model_name", None)
        if ver:
            return str(ver)[:64]
    try:
        from app.brain.ml.classifier import BrainClassifier

        meta = BrainClassifier.get().meta
        if isinstance(meta, dict) and meta.get("model_version"):
            return str(meta["model_version"])[:64]
    except Exception:
        return None
    return None


def extract_top_evidence(inv: Investigation, *, limit: int = 3) -> list[dict[str, str]]:
    """Return top evidence summaries strictly defanged and free of raw email bodies."""
    items: list[dict[str, str]] = []
    for ev in list(getattr(inv, "evidence", []) or [])[:limit]:
        items.append(
            {
                "type": sanitize_single_line(getattr(ev, "type", "evidence"), max_len=32),
                "source": sanitize_single_line(getattr(ev, "source", "analyzer"), max_len=64),
                "value": defang_text(getattr(ev, "value", ""), max_len=200),
                "description": defang_text(getattr(ev, "description", ""), max_len=240),
            }
        )
    if len(items) < limit:
        remaining = limit - len(items)
        for finding in list(getattr(inv, "findings", []) or [])[:remaining]:
            items.append(
                {
                    "type": sanitize_single_line(getattr(finding, "category", "finding"), max_len=32),
                    "source": sanitize_single_line(getattr(finding, "source", "analyzer"), max_len=64),
                    "value": defang_text(getattr(finding, "title", ""), max_len=200),
                    "description": defang_text(getattr(finding, "description", ""), max_len=240),
                }
            )
    return items[:limit]


def extract_defanged_indicators(inv: Investigation, *, limit: int = 20) -> list[dict[str, Any]]:
    """Return bounded, defanged indicator summaries for outbound payloads."""
    result: list[dict[str, Any]] = []
    for ind in list(getattr(inv, "indicators", []) or [])[:limit]:
        raw = str(getattr(ind, "normalized_value", None) or getattr(ind, "raw_value", "") or "")
        kind = str(getattr(ind, "type", "OTHER"))
        result.append(
            {
                "type": kind,
                "value": defang_indicator_value(kind, raw),
                "threat_verdict": sanitize_single_line(getattr(ind, "threat_verdict", "unknown"), max_len=32),
                "reputation_score": float(getattr(ind, "reputation_score", 0.0) or 0.0),
            }
        )
    return result
