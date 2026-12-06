"""5a 'Report Phishing' intake extractor (attached message/rfc822 or inline forward) and safe reply."""

from __future__ import annotations

import email
from email import policy
from email.message import EmailMessage, Message
import hashlib
import re

from app.core.config import settings
from app.schemas.connector import SafeAcknowledgment
from app.services.email_parser.body import strip_html
from app.services.email_parser.headers import first_address

_FORWARD_MARKERS = (
    "---------- forwarded message ---------",
    "----- forwarded message -----",
    "begin forwarded message:",
    "-----original message-----",
    "________________________________",
)
_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]+")
_HEADER_LINE_RE = re.compile(r"^(From|Sent|Date|To|Cc|Subject|Reply-To|Message-ID)\s*:\s*(.+)$", re.IGNORECASE)


def _sanitize_header_val(raw: str, max_len: int = 500) -> str:
    return _CTRL_RE.sub(" ", raw).strip()[:max_len]


def _extract_body_text(msg: Message) -> str:
    """Walk MIME parts iteratively (bounded) to retrieve readable text or stripped HTML."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    stack: list[tuple[Message, int]] = [(msg, 0)]
    seen = 0
    while stack:
        part, depth = stack.pop()
        seen += 1
        if depth > settings.MAX_MIME_DEPTH or seen > settings.MAX_EMAIL_PARTS:
            break
        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                for child in reversed(payload):
                    if isinstance(child, Message):
                        stack.append((child, depth + 1))
            continue
        ctype = (part.get_content_type() or "").lower()
        if ctype in {"text/plain", "text/html"}:
            raw_payload = part.get_payload(decode=True)
            if isinstance(raw_payload, (bytes, bytearray)):
                charset = part.get_content_charset() or "utf-8"
                decoded = bytes(raw_payload).decode(charset, errors="replace")
            else:
                decoded = str(part.get_payload() or "")
            if ctype == "text/plain":
                plain_parts.append(decoded)
            else:
                html_parts.append(strip_html(decoded))
    return "\n".join(plain_parts) if plain_parts else "\n".join(html_parts)


def _find_attached_rfc822(outer: Message) -> bytes | None:
    """Iteratively inspect MIME tree for an attached message/rfc822 part, keeping original headers."""
    stack: list[tuple[Message, int]] = [(outer, 0)]
    seen = 0
    while stack:
        node, depth = stack.pop()
        seen += 1
        if depth > settings.MAX_MIME_DEPTH or seen > settings.MAX_EMAIL_PARTS:
            raise ValueError("Forwarded message wrapper exceeded MIME depth or part limits")
        if node is not outer and (node.get_content_type() or "").lower() == "message/rfc822":
            payload = node.get_payload()
            if isinstance(payload, list) and payload and isinstance(payload[0], Message):
                return payload[0].as_bytes(policy=policy.SMTP)
            if isinstance(payload, Message):
                return payload.as_bytes(policy=policy.SMTP)
            if isinstance(payload, (bytes, bytearray)):
                return bytes(payload)
            if isinstance(payload, str):
                return payload.encode("utf-8", errors="replace")
        if node.is_multipart():
            payload = node.get_payload()
            if isinstance(payload, list):
                for child in reversed(payload):
                    if isinstance(child, Message):
                        stack.append((child, depth + 1))
    return None


def _extract_inline_forward(body_text: str, outer: Message) -> bytes | None:
    """Reconstruct a normalized RFC 5322 email from inline forwarded header blocks."""
    if not body_text.strip():
        return None
    lines = body_text.splitlines()
    start_idx = 0
    found_marker = False
    for idx, line in enumerate(lines):
        low = line.strip().lower()
        if any(marker in low for marker in _FORWARD_MARKERS):
            start_idx = idx + 1
            found_marker = True
            break

    candidate_lines = lines[start_idx:]
    # Skip leading blanks after marker
    while candidate_lines and not candidate_lines[0].strip():
        candidate_lines.pop(0)

    if not found_marker:
        # Also detect inline header blocks starting cleanly with "From:"
        for idx, line in enumerate(lines):
            if line.lower().startswith("from:"):
                candidate_lines = lines[idx:]
                break

    extracted_headers: dict[str, str] = {}
    body_start = 0
    for idx, line in enumerate(candidate_lines):
        stripped = line.strip()
        if not stripped:
            body_start = idx + 1
            break
        match = _HEADER_LINE_RE.match(stripped)
        if not match:
            if extracted_headers:
                body_start = idx
                break
            return None
        h_name = match.group(1).lower()
        h_val = _sanitize_header_val(match.group(2))
        extracted_headers[h_name] = h_val
        body_start = idx + 1

    if "from" not in extracted_headers or not any(
        k in extracted_headers for k in ("subject", "sent", "date", "to")
    ):
        return None

    inner_body = "\n".join(candidate_lines[body_start:]).strip()
    rebuilt = EmailMessage()
    rebuilt["From"] = extracted_headers["from"]
    if "to" in extracted_headers:
        rebuilt["To"] = extracted_headers["to"]
    rebuilt["Subject"] = extracted_headers.get("subject") or _sanitize_header_val(str(outer.get("Subject") or "Forwarded phishing report"))
    if "date" in extracted_headers or "sent" in extracted_headers:
        rebuilt["Date"] = extracted_headers.get("date") or extracted_headers["sent"]
    if "reply-to" in extracted_headers:
        rebuilt["Reply-To"] = extracted_headers["reply-to"]
    orig_msg_id = extracted_headers.get("message-id")
    if orig_msg_id:
        rebuilt["Message-ID"] = orig_msg_id
    else:
        digest = hashlib.sha256((inner_body or extracted_headers["from"]).encode("utf-8")).hexdigest()[:24]
        rebuilt["Message-ID"] = f"<inline-{digest}@sentinel.local>"
    rebuilt["X-Sentinel-Source"] = "inline-forward"
    rebuilt.set_content(inner_body or "(Empty forwarded message body)")
    return rebuilt.as_bytes(policy=policy.SMTP)


def extract_forwarded_message(raw_payload: bytes) -> tuple[bytes, str, str | None]:
    """Extract forwarded original message from attached message/rfc822, inline forward, or direct .eml.

    Returns (extracted_eml_bytes, source_type, sanitized_reporter_email).
    """
    if not raw_payload:
        raise ValueError("Submitted phishing intake payload is empty")
    if len(raw_payload) > settings.MAX_UPLOAD_SIZE:
        raise ValueError(f"Payload exceeds MAX_UPLOAD_SIZE ({settings.MAX_UPLOAD_SIZE} bytes)")

    outer = email.message_from_bytes(raw_payload, policy=policy.compat32)
    raw_from = outer.get("From")
    reporter = first_address(str(raw_from)) if raw_from else None
    if reporter:
        reporter = _sanitize_header_val(reporter, max_len=256)

    attached = _find_attached_rfc822(outer)
    if attached is not None:
        return attached, "attached_rfc822", reporter

    body_text = _extract_body_text(outer)
    inline = _extract_inline_forward(body_text, outer)
    if inline is not None:
        return inline, "inline_forward", reporter

    return raw_payload, "direct_eml", reporter


def build_safe_acknowledgment(
    *,
    recipient: str | None,
    external_id: str,
    status: str,
    verdict: str,
    duplicate: bool,
) -> SafeAcknowledgment:
    """Build a fixed, injection-safe acknowledgment reply that never echoes untrusted content."""
    safe_ext = _sanitize_header_val(external_id, max_len=64)
    safe_status = _sanitize_header_val(status, max_len=32)
    safe_verdict = _sanitize_header_val(verdict, max_len=32)
    if duplicate:
        body = (
            f"Thank you. This reported message matches an existing SENTINEL investigation "
            f"({safe_ext}, current status: {safe_status})."
        )
    else:
        body = (
            f"Thank you. Your reported phishing submission has been logged by SENTINEL "
            f"as {safe_ext} (status: {safe_status}). SENTINEL never opens attachments or fetches links."
        )
    if safe_status in {"completed", "partial"} and safe_verdict:
        body += f" Current automated verdict: {safe_verdict}."
    return SafeAcknowledgment(
        recipient=_sanitize_header_val(recipient, max_len=256) if recipient else None,
        subject=f"[SENTINEL] Phishing report logged ({safe_ext})",
        body=body,
    )
