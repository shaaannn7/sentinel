"""Main email parsing entry point."""

import email
import ipaddress
import re
import time
from email import policy
from email.message import Message

from app.core.config import settings
from app.services.email_parser.models import (
    ParsedEmail,
    EmailHeader,
    Indicator,
)
from app.services.email_parser.headers import (
    parse_received_hops,
    parse_authentication_results,
    extract_addresses,
    first_address,
    get_header,
)
from app.services.email_parser.body import (
    detect_html_smuggling_cues,
    extract_bodies,
    sanitize_html,
    strip_html,
)
from app.services.email_parser.urls import extract_urls, is_private_ip
from app.services.email_parser.attachments import extract_attachments

_IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:.]+(?![\w:])")
_DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MULTIPART_CT_RE = re.compile(rb"(?i)^content-type\s*:\s*multipart/")
_RFC822_CT_RE = re.compile(rb"(?i)^content-type\s*:\s*message/rfc822\b")
_BOUNDARY_PARAM_RE = re.compile(rb'(?i);\s*boundary\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([^\s;]+))')


def _check_deadline(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise ValueError("Email parsing exceeded configured parse time limit (timeout)")


def _sanitize_header_text(value: object, max_len: int) -> str:
    text = str(value)
    cleaned = _CONTROL_CHARS_RE.sub(" ", text).strip()
    return cleaned[:max_len]


def _extract_safe_headers(msg: Message, max_count: int, max_len: int) -> list[EmailHeader]:
    """Read message headers cleanly without collapsing duplicates or crashing on malformed encodings."""
    headers: list[EmailHeader] = []
    raw_pairs = list(getattr(msg, "_headers", []))
    if not raw_pairs:
        try:
            raw_pairs = list(msg.items())
        except Exception:
            raw_pairs = []

    for name, raw_val in raw_pairs[:max_count]:
        try:
            decoded_val = msg.policy.header_fetch_parse(name, raw_val) if isinstance(raw_val, str) else raw_val
            text_val = _sanitize_header_text(decoded_val, max_len)
        except Exception:
            text_val = _sanitize_header_text(raw_val, max_len)
        headers.append(
            EmailHeader(
                name=_sanitize_header_text(name, 200),
                value=text_val,
            )
        )
    return headers


def _check_raw_mime_depth(raw_bytes: bytes, max_depth: int, deadline: float) -> None:
    """Iteratively reject deeply nested multipart payloads before stdlib recursive parsing."""
    active_boundaries: list[bytes] = []
    in_headers = True
    current_ct_lines: list[bytes] = []
    pending_rfc822 = False

    def _flush_ct() -> None:
        nonlocal pending_rfc822
        if not current_ct_lines:
            return
        header = b" ".join(part.strip() for part in current_ct_lines)
        current_ct_lines.clear()
        if _RFC822_CT_RE.match(header):
            pending_rfc822 = True
            return
        if not _MULTIPART_CT_RE.match(header):
            return
        match = _BOUNDARY_PARAM_RE.search(header)
        if not match:
            return
        boundary = match.group(1) or match.group(2) or match.group(3)
        if not boundary:
            return
        active_boundaries.append(boundary)
        if len(active_boundaries) > max_depth:
            raise ValueError(f"MIME nesting exceeds the configured limit of {max_depth}")

    for line_idx, raw_line in enumerate(raw_bytes.split(b"\n")):
        if line_idx % 256 == 0:
            _check_deadline(deadline)
        line = raw_line.rstrip(b"\r")
        if in_headers:
            if not line:
                _flush_ct()
                if pending_rfc822:
                    # Re-enter header mode immediately so nested message/rfc822 headers are scanned.
                    pending_rfc822 = False
                    in_headers = True
                else:
                    in_headers = False
                continue
            if line[:1] in (b" ", b"\t"):
                if current_ct_lines:
                    current_ct_lines.append(line)
            else:
                _flush_ct()
                if line.lower().startswith(b"content-type:"):
                    current_ct_lines.append(line)
            continue

        if active_boundaries and line.startswith(b"--"):
            stripped = line.rstrip(b" \t")
            for idx in range(len(active_boundaries) - 1, -1, -1):
                bnd = active_boundaries[idx]
                if stripped == b"--" + bnd + b"--":
                    del active_boundaries[idx:]
                    break
                if stripped == b"--" + bnd:
                    del active_boundaries[idx + 1 :]
                    pending_rfc822 = False
                    in_headers = True
                    break
    _flush_ct()


def _validate_mime_tree(msg: Message, max_depth: int, max_parts: int, deadline: float) -> None:
    """Iteratively validate multipart depth and total MIME part count without recursion."""
    stack: list[tuple[Message, int]] = [(msg, 0)]
    parts_seen = 0
    while stack:
        _check_deadline(deadline)
        node, depth = stack.pop()
        parts_seen += 1
        if depth > max_depth:
            raise ValueError(f"MIME nesting exceeds the configured limit of {max_depth}")
        if parts_seen > max_parts:
            raise ValueError(f"Email MIME parts exceed the configured limit of {max_parts}")
        if node.is_multipart():
            try:
                payload = node.get_payload()
            except Exception:
                payload = None
            if isinstance(payload, list):
                for child in reversed(payload):
                    if isinstance(child, Message):
                        stack.append((child, depth + 1))


def _extract_attached_emails(
    msg: Message,
    *,
    effective_depth: int,
    nested_depth: int,
    deadline: float,
    remaining_budget: list[int],
    max_attached: int = 5,
    max_nested_depth: int = 3,
) -> list[ParsedEmail]:
    """Iteratively locate direct message/rfc822 parts and parse them within a shared deadline and global budget."""
    if nested_depth >= max_nested_depth or remaining_budget[0] <= 0:
        return []
    attached: list[ParsedEmail] = []
    stack: list[Message] = []
    if msg.is_multipart():
        payload = msg.get_payload()
        if isinstance(payload, list):
            stack.extend(reversed([child for child in payload if isinstance(child, Message)]))
    while stack and len(attached) < max_attached and remaining_budget[0] > 0:
        _check_deadline(deadline)
        part = stack.pop()
        if part.get_content_type().lower() == "message/rfc822":
            inner_payload = part.get_payload()
            inner_bytes: bytes | None = None
            if isinstance(inner_payload, list) and inner_payload and isinstance(inner_payload[0], Message):
                try:
                    inner_bytes = inner_payload[0].as_bytes()
                except Exception:
                    inner_bytes = None
            elif isinstance(inner_payload, (bytes, bytearray)):
                inner_bytes = bytes(inner_payload)
            elif isinstance(inner_payload, str):
                inner_bytes = inner_payload.encode("utf-8", errors="replace")
            if inner_bytes:
                remaining_budget[0] -= 1
                attached.append(
                    parse_email(
                        inner_bytes,
                        max_mime_depth=max(1, effective_depth - 1),
                        _nested_depth=nested_depth + 1,
                        _deadline=deadline,
                        _remaining_budget=remaining_budget,
                    )
                )
            continue
        if part.is_multipart():
            child_payload = part.get_payload()
            if isinstance(child_payload, list):
                stack.extend(reversed([child for child in child_payload if isinstance(child, Message)]))
    return attached


def parse_email(
    raw_bytes: bytes,
    max_mime_depth: int | None = None,
    *,
    _nested_depth: int = 0,
    _deadline: float | None = None,
    _remaining_budget: list[int] | None = None,
) -> ParsedEmail:
    """Perform deterministic parsing of an .eml payload.

    Delegates to sub-modules for headers, body, URLs, and attachments.
    Ensures bounded, fail-safe handling of untrusted input.
    """
    max_upload = int(settings.MAX_UPLOAD_SIZE)
    if len(raw_bytes) > max_upload:
        raise ValueError(f"Email size ({len(raw_bytes)} bytes) exceeds limit of {max_upload} bytes")

    if _deadline is not None:
        deadline = _deadline
    else:
        timeout = float(settings.MAX_PARSE_SECONDS)
        if timeout <= 0:
            raise ValueError("Email parsing exceeded configured parse time limit (timeout)")
        deadline = time.monotonic() + timeout
    _check_deadline(deadline)
    budget = _remaining_budget if _remaining_budget is not None else [10]

    effective_depth = settings.MAX_MIME_DEPTH if max_mime_depth is None else max_mime_depth
    _check_raw_mime_depth(raw_bytes, max_depth=effective_depth, deadline=deadline)
    try:
        msg: Message = email.message_from_bytes(raw_bytes, policy=policy.default)
    except RecursionError as exc:
        raise ValueError(f"MIME nesting exceeds the configured limit of {effective_depth}") from exc
    _validate_mime_tree(
        msg,
        max_depth=effective_depth,
        max_parts=int(settings.MAX_EMAIL_PARTS),
        deadline=deadline,
    )

    # 1. Extract headers (strictly capped and control-character sanitized)
    headers = _extract_safe_headers(
        msg,
        max_count=int(settings.MAX_HEADER_COUNT),
        max_len=int(settings.MAX_HEADER_LENGTH),
    )

    # 2. Extract bodies safely within time and part limits
    _check_deadline(deadline)
    plain_body, html_body = extract_bodies(
        msg,
        max_parts=int(settings.MAX_EMAIL_PARTS),
        deadline=deadline,
    )
    html_smuggling_cues = detect_html_smuggling_cues(html_body or "")
    if html_body:
        try:
            html_body = sanitize_html(html_body)
        except Exception:
            html_body = strip_html(html_body)

    # 3. Extract indicators from bodies (bounded; preserve sanitized anchor href URLs)
    _check_deadline(deadline)
    max_urls = int(settings.MAX_URLS)
    max_indicators = int(settings.MAX_INDICATORS)
    header_text = "\n".join(header.value for header in headers)
    combined_text = (plain_body or "") + "\n" + strip_html(html_body or "") + "\n" + header_text
    url_source_text = (plain_body or "") + "\n" + (html_body or "") + "\n" + header_text
    urls = extract_urls(url_source_text)[:max_urls]

    indicators: list[Indicator] = []
    for url in urls:
        if len(indicators) >= max_indicators:
            break
        indicators.append(Indicator(type="URL", raw_value=url, normalized_value=url))

    seen_values = {indicator.normalized_value for indicator in indicators}
    for value in _IP_RE.findall(combined_text):
        _check_deadline(deadline)
        if len(indicators) >= max_indicators:
            break
        try:
            ipaddress.ip_address(value)
        except ValueError:
            continue
        if value not in seen_values:
            indicators.append(
                Indicator(type="IP", raw_value=value, normalized_value=value, is_private=is_private_ip(value))
            )
            seen_values.add(value)
    for value in _IPV6_RE.findall(combined_text):
        _check_deadline(deadline)
        if len(indicators) >= max_indicators:
            break
        try:
            ipaddress.ip_address(value)
        except ValueError:
            continue
        if value not in seen_values:
            indicators.append(
                Indicator(type="IP", raw_value=value, normalized_value=value, is_private=is_private_ip(value))
            )
            seen_values.add(value)
    for value in _DOMAIN_RE.findall(combined_text):
        _check_deadline(deadline)
        if len(indicators) >= max_indicators:
            break
        normalized = value.lower().rstrip(".")
        if normalized not in seen_values and normalized != "localhost":
            indicators.append(Indicator(type="DOMAIN", raw_value=value, normalized_value=normalized))
            seen_values.add(normalized)

    # 4. Extract attachments (bounded, inspects archive metadata safely without execution)
    attachments = extract_attachments(
        msg,
        max_attachments=int(settings.MAX_ATTACHMENTS),
        max_decompression_bytes=int(settings.MAX_DECOMPRESSION_BYTES),
        max_decompression_ratio=float(settings.MAX_DECOMPRESSION_RATIO),
        deadline=deadline,
    )
    for att in attachments:
        if len(indicators) < max_indicators:
            indicators.append(Indicator(
                type="HASH",
                raw_value=att.filename,
                normalized_value=att.sha256
            ))

    # 5. Parse structured header data across ALL Authentication-Results headers
    hops = parse_received_hops(headers)
    auth_results = []
    for hdr in headers:
        if hdr.name.lower() == "authentication-results" and hdr.value:
            auth_results.extend(parse_authentication_results(hdr.value))

    # 5b. Parse attached message/rfc822 emails independently (shared deadline & global budget)
    attached_emails = _extract_attached_emails(
        msg,
        effective_depth=effective_depth,
        nested_depth=_nested_depth,
        deadline=deadline,
        remaining_budget=budget,
    )

    # 6. Build final result
    return ParsedEmail(
        from_addr=first_address(get_header(headers, "From") or ""),
        to_addrs=extract_addresses(get_header(headers, "To") or ""),
        cc_addrs=extract_addresses(get_header(headers, "Cc") or ""),
        reply_to=first_address(get_header(headers, "Reply-To") or ""),
        return_path=first_address(get_header(headers, "Return-Path") or ""),
        subject=get_header(headers, "Subject"),
        date=get_header(headers, "Date"),
        message_id=get_header(headers, "Message-ID"),
        headers=headers,
        plain_body=plain_body,
        html_body=html_body,
        attachments=attachments,
        indicators=indicators,
        auth_results=auth_results,
        hops=hops,
        html_smuggling_cues=html_smuggling_cues,
        attached_emails=attached_emails,
        raw_bytes=raw_bytes,
    )
