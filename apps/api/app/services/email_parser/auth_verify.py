"""Opt-in cryptographic DKIM, SPF, DMARC, and ARC-Seal chain verification helpers.

Network DNS checks run ONLY when ``settings.AUTH_LIVE_DNS_ENABLED`` is enabled
(or explicitly forced in unit tests with mocked resolvers). Missing DKIM keys,
missing trusted boundary IPs, and DNS lookup failures always report
``UNVERIFIABLE`` rather than ``FAIL`` because DNS records can rotate or be
unreachable after message delivery.
"""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parseaddr
import ipaddress
import re
from typing import Any, Callable

from app.core.config import settings
from app.services.email_parser.domains import registrable_domain
from app.services.email_parser.models import EmailHeader, ParsedEmail

_DNS_NOTE = "DNS records may have changed since delivery."
_ARC_INDEX_RE = re.compile(r"\bi\s*=\s*(\d+)", re.IGNORECASE)
_ARC_CV_RE = re.compile(r"\bcv\s*=\s*(pass|fail|none)\b", re.IGNORECASE)
_DKIM_DOMAIN_RE = re.compile(r"\bd\s*=\s*([^\s;]+)", re.IGNORECASE)
_DMARC_TAG_RE = re.compile(r"\b(p|adkim|aspf)\s*=\s*([^\s;]+)", re.IGNORECASE)


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_public_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_global


def verify_arc_seal_chain(headers: list[EmailHeader]) -> str | None:
    """Return the chain validation ('pass', 'fail', 'none') from the highest ARC-Seal index, or None if absent."""
    seals: list[tuple[int, str]] = []
    for hdr in headers:
        if hdr.name.lower() != "arc-seal" or not hdr.value:
            continue
        idx_match = _ARC_INDEX_RE.search(hdr.value)
        cv_match = _ARC_CV_RE.search(hdr.value)
        if idx_match and cv_match:
            seals.append((int(idx_match.group(1)), cv_match.group(1).lower()))
    if not seals:
        return None
    seals.sort(key=lambda pair: pair[0])
    return seals[-1][1]


def _default_txt_lookup(name: str, timeout: float = 5.0) -> bytes | None:
    import dns.resolver

    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=timeout)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    chunks: list[bytes] = []
    for rdata in answers:
        strings = getattr(rdata, "strings", None)
        if strings:
            chunks.append(b"".join(bytes(part) for part in strings))
        else:
            chunks.append(str(rdata).strip('"').encode("utf-8", errors="ignore"))
    return b"".join(chunks) if chunks else None


def verify_dkim_live(
    raw_bytes: bytes | None,
    *,
    headers: list[EmailHeader] | None = None,
    dnsfunc: Callable[..., bytes | None] | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Independently verify DKIM-Signature via dkimpy, marking missing/errored DNS keys as UNVERIFIABLE."""
    checked_at = _now_utc_iso()
    has_sig = any(h.name.lower() == "dkim-signature" for h in (headers or [])) or (
        raw_bytes is not None and b"dkim-signature:" in raw_bytes.lower()
    )
    if not has_sig:
        return {
            "protocol": "DKIM",
            "result": "NONE",
            "reason": "No DKIM-Signature header present.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }
    if not raw_bytes:
        return {
            "protocol": "DKIM",
            "result": "UNVERIFIABLE",
            "reason": "Raw RFC 822 bytes are unavailable for cryptographic DKIM verification.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }

    signing_domain: str | None = None
    for hdr in headers or []:
        if hdr.name.lower() == "dkim-signature" and hdr.value:
            m = _DKIM_DOMAIN_RE.search(hdr.value)
            if m:
                signing_domain = m.group(1).strip().lower().rstrip(".")
                break
    if signing_domain is None and raw_bytes:
        m_raw = re.search(rb"(?im)^dkim-signature\s*:.*?(?=\r?\n[^\s]|\r?\n\r?\n|\Z)", raw_bytes, re.DOTALL)
        if m_raw:
            m_dom = _DKIM_DOMAIN_RE.search(m_raw.group(0).decode("ascii", errors="ignore"))
            if m_dom:
                signing_domain = m_dom.group(1).strip().lower().rstrip(".")

    lookup = dnsfunc or _default_txt_lookup
    key_found = False
    lookup_error: str | None = None

    def _tracking_dns(name: bytes | str, timeout: float = timeout) -> bytes | None:
        nonlocal key_found, lookup_error
        qname = name.decode("ascii", errors="ignore") if isinstance(name, bytes) else name
        try:
            record = lookup(qname, timeout=timeout)
        except Exception as exc:
            lookup_error = f"{type(exc).__name__}: {exc}"
            return None
        if record:
            key_found = True
        return record

    import dkim

    try:
        verified = bool(dkim.verify(raw_bytes, dnsfunc=_tracking_dns, timeout=timeout))
    except Exception as exc:
        if not key_found or lookup_error:
            return {
                "protocol": "DKIM",
                "result": "UNVERIFIABLE",
                "domain": signing_domain,
                "reason": lookup_error or f"DKIM key could not be verified ({type(exc).__name__}).",
                "checked_at": checked_at,
                "note": _DNS_NOTE,
            }
        return {
            "protocol": "DKIM",
            "result": "FAIL",
            "domain": signing_domain,
            "reason": f"DKIM verification error ({type(exc).__name__}).",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }

    if not verified and not key_found:
        return {
            "protocol": "DKIM",
            "result": "UNVERIFIABLE",
            "domain": signing_domain,
            "reason": lookup_error or "DKIM selector DNS public key was missing or rotated.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }

    return {
        "protocol": "DKIM",
        "result": "PASS" if verified else "FAIL",
        "domain": signing_domain,
        "reason": "Cryptographic DKIM signature verified against live DNS key." if verified else "DKIM signature failed cryptographic verification.",
        "checked_at": checked_at,
        "note": _DNS_NOTE,
    }


def verify_spf_live(
    boundary_ip: str | None,
    mail_from: str | None,
    helo: str | None = None,
    *,
    spf_func: Callable[..., tuple[str, str]] | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Evaluate SPF against a trusted boundary IP using pyspf."""
    checked_at = _now_utc_iso()
    if not _is_public_ip(boundary_ip):
        return {
            "protocol": "SPF",
            "result": "UNVERIFIABLE",
            "reason": "No trusted public boundary IP available to evaluate SPF.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }
    sender = parseaddr(mail_from or "")[1].strip()
    if "@" not in sender:
        return {
            "protocol": "SPF",
            "result": "UNVERIFIABLE",
            "reason": "No Return-Path sender address available to evaluate SPF.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }
    sender_domain = sender.rsplit("@", 1)[1].lower().rstrip(".")
    helo_host = (helo or sender_domain).strip().lower().rstrip(".")

    try:
        if spf_func is not None:
            raw_res, explanation = spf_func(i=boundary_ip, s=sender, h=helo_host, timeout=timeout)
        else:
            import spf

            raw_res, explanation = spf.check2(i=boundary_ip, s=sender, h=helo_host, timeout=int(max(1, timeout)))
    except Exception as exc:
        return {
            "protocol": "SPF",
            "result": "UNVERIFIABLE",
            "domain": sender_domain,
            "boundary_ip": boundary_ip,
            "reason": f"SPF lookup failed ({type(exc).__name__}).",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }

    normalized = str(raw_res or "temperror").strip().upper()
    if normalized not in {"PASS", "FAIL", "SOFTFAIL", "NEUTRAL", "NONE", "TEMPERROR", "PERMERROR"}:
        normalized = "UNVERIFIABLE"
    return {
        "protocol": "SPF",
        "result": normalized,
        "domain": sender_domain,
        "boundary_ip": boundary_ip,
        "reason": str(explanation or f"SPF evaluated as {normalized}."),
        "checked_at": checked_at,
        "note": _DNS_NOTE,
    }


def _domain_aligned(from_domain: str, auth_domain: str | None, mode: str) -> bool:
    if not auth_domain:
        return False
    f_low = from_domain.lower().rstrip(".")
    a_low = auth_domain.lower().rstrip(".")
    if mode == "s":
        return f_low == a_low
    return registrable_domain(f_low) == registrable_domain(a_low)


def verify_dmarc_live(
    from_domain: str | None,
    *,
    dkim_result: str,
    dkim_domain: str | None,
    spf_result: str,
    spf_domain: str | None,
    resolver_func: Callable[..., bytes | None] | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Evaluate DMARC policy alignment using PSL registrable domains and live TXT DNS lookup."""
    checked_at = _now_utc_iso()
    if not from_domain:
        return {
            "protocol": "DMARC",
            "result": "UNVERIFIABLE",
            "reason": "Missing From domain.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }
    reg = registrable_domain(from_domain)
    qname = f"_dmarc.{reg}"
    lookup = resolver_func or _default_txt_lookup
    try:
        raw_txt = lookup(qname, timeout=timeout)
    except Exception as exc:
        return {
            "protocol": "DMARC",
            "result": "UNVERIFIABLE",
            "domain": reg,
            "reason": f"DMARC DNS lookup failed ({type(exc).__name__}).",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }
    if not raw_txt:
        return {
            "protocol": "DMARC",
            "result": "NONE",
            "domain": reg,
            "reason": f"No DMARC TXT record published at {qname}.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }

    txt = raw_txt.decode("utf-8", errors="ignore")
    tags = {k.lower(): v.lower() for k, v in _DMARC_TAG_RE.findall(txt)}
    policy = tags.get("p", "none")
    adkim = tags.get("adkim", "r")
    aspf = tags.get("aspf", "r")
    dkim_ok = dkim_result.upper() == "PASS" and _domain_aligned(from_domain, dkim_domain, adkim)
    spf_ok = spf_result.upper() == "PASS" and _domain_aligned(from_domain, spf_domain, aspf)
    if dkim_ok or spf_ok:
        return {
            "protocol": "DMARC",
            "result": "PASS",
            "domain": reg,
            "policy": policy,
            "reason": "DMARC passed via aligned live DKIM/SPF verification.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }
    if dkim_result.upper() == "UNVERIFIABLE" and spf_result.upper() == "UNVERIFIABLE":
        return {
            "protocol": "DMARC",
            "result": "UNVERIFIABLE",
            "domain": reg,
            "policy": policy,
            "reason": "DMARC policy exists, but both DKIM and SPF were unverifiable.",
            "checked_at": checked_at,
            "note": _DNS_NOTE,
        }
    return {
        "protocol": "DMARC",
        "result": "FAIL",
        "domain": reg,
        "policy": policy,
        "reason": f"Neither live DKIM nor live SPF aligned with {reg} (policy p={policy}).",
        "checked_at": checked_at,
        "note": _DNS_NOTE,
    }


def run_live_auth_checks(
    parsed: ParsedEmail,
    *,
    boundary_ip: str | None = None,
    force: bool = False,
    dnsfunc: Callable[..., bytes | None] | None = None,
    spf_func: Callable[..., tuple[str, str]] | None = None,
    dmarc_resolver_func: Callable[..., bytes | None] | None = None,
) -> dict[str, dict[str, Any]]:
    """Run opt-in live DKIM/SPF/DMARC checks; returns {} when AUTH_LIVE_DNS_ENABLED is false."""
    if not force and not settings.AUTH_LIVE_DNS_ENABLED:
        return {}
    from_addr = parseaddr(parsed.from_addr or "")[1]
    from_domain = from_addr.rsplit("@", 1)[1].lower().rstrip(".") if "@" in from_addr else None
    helo = parsed.hops[-1].from_host if parsed.hops else None

    dkim_res = verify_dkim_live(parsed.raw_bytes, headers=parsed.headers, dnsfunc=dnsfunc)
    spf_res = verify_spf_live(boundary_ip, parsed.return_path or parsed.from_addr, helo=helo, spf_func=spf_func)
    dmarc_res = verify_dmarc_live(
        from_domain,
        dkim_result=dkim_res["result"],
        dkim_domain=dkim_res.get("domain"),
        spf_result=spf_res["result"],
        spf_domain=spf_res.get("domain"),
        resolver_func=dmarc_resolver_func,
    )
    return {"DKIM": dkim_res, "SPF": spf_res, "DMARC": dmarc_res}


__all__ = [
    "run_live_auth_checks",
    "verify_arc_seal_chain",
    "verify_dkim_live",
    "verify_dmarc_live",
    "verify_spf_live",
]
