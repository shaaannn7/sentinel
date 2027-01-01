"""Email header parsing helpers."""

import re
from typing import Optional
from email.utils import getaddresses

from app.services.email_parser.models import EmailHeader, AuthenticationResult, ReceivedHop


# Patterns for Received hop parsing
_RE_FROM_RE = re.compile(r"from\s+([^\s]+)", re.IGNORECASE)
_RE_BY_RE = re.compile(r"by\s+([^\s]+)", re.IGNORECASE)
_RE_IP_RE = re.compile(r"\[([0-9a-fA-F\.:]+)\]")
_RE_DATE_RE = re.compile(r";\s*(.+)$", re.IGNORECASE)

# Authentication-Results parsing (strictly per clause after stripping comments/quotes)
_AUTH_DETAIL_RE = re.compile(r"\b(d|header\.d|smtp\.mailfrom|smtp\.helo|client-ip|policy|p)\s*=\s*([^\s;]+)", re.IGNORECASE)

# Email address regex
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def extract_addresses(value: str) -> list[str]:
    """Extract and normalize email addresses from header value."""
    if not value:
        return []
    addresses = getaddresses([value])
    return [addr for name, addr in addresses if addr]


def first_address(value: str) -> Optional[str]:
    """Return the first email address from a header value or None."""
    addrs = extract_addresses(value)
    return addrs[0] if addrs else None


def parse_received_hops(headers: list[EmailHeader]) -> list[ReceivedHop]:
    """Parse Received headers into ReceivedHop objects (in reverse order)."""
    received = [h.value for h in headers if h.name.lower() == "received"]
    hops = []
    for idx, value in enumerate(received):
        from_match = _RE_FROM_RE.search(value)
        by_match = _RE_BY_RE.search(value)
        ip_match = _RE_IP_RE.search(value)
        date_match = _RE_DATE_RE.search(value)

        from_host = from_match.group(1) if from_match else None
        by_host = by_match.group(1) if by_match else None
        ip_address = ip_match.group(1) if ip_match else None
        timestamp = date_match.group(1).strip() if date_match else None

        # Strip angle brackets from hosts
        if from_host:
            from_host = from_host.strip("<>")
        if by_host:
            by_host = by_host.strip("<>")

        hops.append(ReceivedHop(
            hop_number=idx + 1,
            from_host=from_host,
            by_host=by_host,
            ip_address=ip_address,
            timestamp=timestamp,
        ))
    return hops


def get_trusted_authserv_ids() -> frozenset[str]:
    """Return normalized receiving-MTA authserv-id values configured via TRUSTED_AUTHSERV_IDS."""
    from app.core.config import settings

    raw = settings.TRUSTED_AUTHSERV_IDS or ""
    return frozenset(
        item.strip().lower().rstrip(".")
        for item in raw.split(",")
        if item.strip()
    )


def _strip_rfc5322_comments(value: str, *, strip_quotes: bool = False) -> str:
    """Strip nested RFC 5322 parenthesized comments (and optionally quoted strings) in linear time."""
    out: list[str] = []
    comment_depth = 0
    in_quote = False
    escaped = False
    for ch in value:
        if escaped:
            if comment_depth == 0 and not (strip_quotes and in_quote):
                out.append(ch)
            escaped = False
            continue
        if ch == "\\" and (comment_depth > 0 or in_quote):
            escaped = True
            continue
        if not in_quote:
            if ch == "(":
                comment_depth += 1
                out.append(" ")
                continue
            if ch == ")" and comment_depth > 0:
                comment_depth -= 1
                out.append(" ")
                continue
        if comment_depth > 0:
            continue
        if ch == '"':
            in_quote = not in_quote
            if strip_quotes:
                out.append(" ")
                continue
        if strip_quotes and in_quote:
            continue
        out.append(ch)
    return "".join(out)


def extract_authserv_id(auth_header: str, *, skip_arc_index: bool = False) -> Optional[str]:
    """Extract RFC 8601 authserv-id from an Authentication-Results or ARC-Authentication-Results header."""
    if not auth_header or ";" not in auth_header:
        return None
    cleaned = _strip_rfc5322_comments(auth_header)
    segments = [seg.strip() for seg in cleaned.split(";")]
    prefix = segments[1] if (skip_arc_index and len(segments) >= 3 and segments[0].lower().startswith("i=")) else segments[0]
    prefix = prefix.strip()
    if not prefix:
        return None
    token = prefix.split()[0].strip('"').strip("'").lower().rstrip(".")
    return token or None


def parse_authentication_results(
    auth_header: str,
    *,
    trusted_authserv_ids: frozenset[str] | set[str] | None = None,
    skip_arc_index: bool = False,
) -> list[AuthenticationResult]:
    """Parse Authentication-Results / ARC-Authentication-Results clauses strictly by authserv-id."""
    if not auth_header:
        return []
    trusted_ids = (
        get_trusted_authserv_ids()
        if trusted_authserv_ids is None
        else frozenset(item.strip().lower().rstrip(".") for item in trusted_authserv_ids if item.strip())
    )
    authserv_id = extract_authserv_id(auth_header, skip_arc_index=skip_arc_index)
    is_trusted = bool(authserv_id and authserv_id in trusted_ids)

    sanitized = _strip_rfc5322_comments(auth_header, strip_quotes=True)
    segments = [seg.strip() for seg in sanitized.split(";")]
    start_idx = 2 if (skip_arc_index and len(segments) >= 3 and segments[0].lower().startswith("i=")) else 1
    clauses = segments[start_idx:] if len(segments) > start_idx else []
    details = {key.lower(): value.strip("()") for key, value in _AUTH_DETAIL_RE.findall(";".join(clauses))}

    results: list[AuthenticationResult] = []
    for clause in clauses:
        # Handle space-delimited shorthand like "mx.example; spf=fail dkim=fail dmarc=fail"
        # while keeping clause parsing immune to parenthesized comments and quoted reasons.
        for match in re.finditer(r"(?:^|\s)(spf|dkim|dmarc)\s*=\s*([a-z]+)\b", clause, re.IGNORECASE):
            protocol_upper = match.group(1).upper()
            result_lower = match.group(2).lower()
            if protocol_upper in ("SPF", "DKIM", "DMARC"):
                results.append(AuthenticationResult(
                    protocol=protocol_upper,
                    result=result_lower,
                    details=details.copy(),
                    authserv_id=authserv_id,
                    trusted=is_trusted,
                ))
    return results


def get_header(headers: list[EmailHeader], name: str) -> Optional[str]:
    """Case-insensitive header lookup."""
    name_lower = name.lower()
    for h in headers:
        if h.name.lower() == name_lower:
            return h.value
    return None
