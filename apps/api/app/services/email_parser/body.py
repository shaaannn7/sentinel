"""Email body extraction helpers."""

import re
import time
from html import escape
from html import unescape
from html.parser import HTMLParser
from typing import Optional
from email.message import Message

# Maximum body size to load (5 MB)
_MAX_BODY_SIZE = 5 * 1024 * 1024


def _is_safe_payload(part: Message) -> bool:
    """Return True if part is text/* content type."""
    ctype = part.get_content_type()
    return ctype in ("text/plain", "text/html")


def _decode_part(part: Message) -> str:
    """Decode a text part payload safely."""
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        raw_payload = part.get_payload()
        return raw_payload if isinstance(raw_payload, str) else ""
    if not payload:
        return ""
    if isinstance(payload, (bytes, bytearray)):
        try:
            charset = part.get_content_charset() or "utf-8"
        except Exception:
            charset = "utf-8"
        try:
            return bytes(payload).decode(charset, errors="replace")
        except (LookupError, UnicodeDecodeError, TypeError, ValueError):
            return bytes(payload).decode("utf-8", errors="replace")
    return str(payload)


def extract_bodies(
    msg: Message,
    max_parts: int = 500,
    deadline: float | None = None,
) -> tuple[Optional[str], Optional[str]]:
    """Walk the email tree and extract text/plain and text/html bodies.

    Returns (plain_body, html_body). Either may be None if absent.
    """
    plain: Optional[str] = None
    html: Optional[str] = None

    if msg.is_multipart():
        stack: list[Message] = [msg]
        part_count = 0
        while stack:
            if deadline is not None and time.monotonic() > deadline:
                raise ValueError("Email body parsing exceeded time limit")
            part = stack.pop(0)
            part_count += 1
            if part_count > max_parts:
                break
            # Do not let attached message/rfc822 bodies overwrite outer message content.
            if part is not msg and part.get_content_type().lower() == "message/rfc822":
                continue
            if part.is_multipart():
                payload = part.get_payload()
                if isinstance(payload, list):
                    children = [child for child in payload if isinstance(child, Message)]
                    stack = children + stack
                continue
            if not _is_safe_payload(part):
                continue
            content = _decode_part(part)
            if len(content.encode("utf-8", errors="ignore")) > _MAX_BODY_SIZE:
                content = content[: _MAX_BODY_SIZE]
            ctype = part.get_content_type()
            if ctype == "text/plain" and plain is None:
                plain = content
            elif ctype == "text/html" and html is None:
                html = content
    else:
        if _is_safe_payload(msg):
            content = _decode_part(msg)
            if len(content.encode("utf-8", errors="ignore")) > _MAX_BODY_SIZE:
                content = content[: _MAX_BODY_SIZE]
            ctype = msg.get_content_type()
            if ctype == "text/plain":
                plain = content
            elif ctype == "text/html":
                html = content

    return plain, html


def strip_html(html: str) -> str:
    """Lightweight HTML-to-text conversion for analysis (not for display)."""
    if not html:
        return ""
    # Remove comments and closed or unclosed script/style blocks
    cleaned = re.sub(r"<!--.*?-->", "", html, flags=re.DOTALL)
    cleaned = re.sub(
        r"<(script|style)\b[^>]*>.*?(?:</\1[^>]*>|$)",
        "",
        cleaned,
        flags=re.DOTALL | re.IGNORECASE,
    )
    # Remove tags
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    # Decode HTML entities (minimal)
    cleaned = unescape(cleaned)
    # Collapse whitespace
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


class _SafeHTMLParser(HTMLParser):
    _allowed_tags = {
        "a", "b", "br", "code", "div", "em", "i", "li", "ol", "p", "pre",
        "span", "strong", "table", "tbody", "td", "th", "thead", "tr", "ul",
    }
    _void_tags = {"br"}
    _blocked_tags = {
        "iframe", "object", "embed", "script", "style", "form", "svg",
        "math", "noscript", "template", "base", "meta", "link", "textarea",
        "title", "xmp",
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.output: list[str] = []
        self._blocked_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self._blocked_tags:
            self._blocked_depth += 1
            return
        if self._blocked_depth or tag not in self._allowed_tags:
            return
        safe_attrs = []
        for name, value in attrs:
            name = name.lower()
            if name.startswith("on") or name in {"style", "src", "srcdoc"}:
                continue
            if name == "href":
                href = re.sub(r"[\x00-\x20\x7f]+", "", value or "").strip()
                if not href.lower().startswith(("http://", "https://", "mailto:")):
                    continue
                safe_attrs.append(f' href="{escape(href, quote=True)}"')
            elif name == "title":
                safe_attrs.append(f' title="{escape(value or "", quote=True)}"')
        self.output.append(f"<{tag}{''.join(safe_attrs)}>")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self._blocked_tags:
            self._blocked_depth = max(0, self._blocked_depth - 1)
        elif not self._blocked_depth and tag in self._allowed_tags and tag not in self._void_tags:
            self.output.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if not self._blocked_depth:
            self.output.append(escape(data))


def sanitize_html(html: str) -> str:
    """Return a restricted HTML fragment safe for isolated UI rendering."""
    if not html:
        return ""
    parser = _SafeHTMLParser()
    parser.feed(html)
    parser.close()
    return "".join(parser.output)


_HTML_SMUGGLING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("atob_decode", re.compile(r"(?i)\batob\s*\(")),
    ("blob_constructor", re.compile(r"(?i)\bnew\s+Blob\s*\(")),
    ("object_url", re.compile(r"(?i)URL\.createObjectURL\s*\(")),
    ("ms_save_blob", re.compile(r"(?i)msSave(?:OrOpen)?Blob\s*\(")),
    ("data_octet_stream", re.compile(r"(?i)data:application/(?:octet-stream|x-msdownload|zip)")),
)


def detect_html_smuggling_cues(raw_html: str) -> list[str]:
    """Statically scan bounded HTML text for JavaScript payload smuggling primitives without execution."""
    if not raw_html:
        return []
    sample = raw_html[:524288]
    return [name for name, pat in _HTML_SMUGGLING_PATTERNS if pat.search(sample)]


_EVENT_HANDLER_ATTRS = frozenset({"onload", "onerror", "onsubmit", "onclick", "onfocus", "onmouseover"})
_EXTERNAL_ACTION_PREFIXES = ("http://", "https://", "//", "data:")


class _CredentialFormParser(HTMLParser):
    """Linear-time HTML/SVG parser detecting credential-form and active-script cues without regex backtracking."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.cues: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l == "script":
            self.cues.add("inline_script")
        elif tag_l == "foreignobject":
            self.cues.add("svg_foreign_object")

        for name, value in attrs:
            attr_l = name.lower()
            val_l = (value or "").strip().lower()
            if attr_l in _EVENT_HANDLER_ATTRS:
                self.cues.add("inline_event_handler")
            elif tag_l == "input" and attr_l == "type" and val_l == "password":
                self.cues.add("password_input")
            elif tag_l == "form" and attr_l == "action" and val_l.startswith(_EXTERNAL_ACTION_PREFIXES):
                self.cues.add("external_form_action")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


_CREDENTIAL_CUE_ORDER = (
    "password_input",
    "external_form_action",
    "inline_script",
    "inline_event_handler",
    "svg_foreign_object",
)


def detect_html_credential_form_cues(raw_html: str) -> list[str]:
    """Statically inspect bounded HTML/SVG attachment markup for credential forms and active scripts."""
    if not raw_html:
        return []
    sample = raw_html[:524288]
    parser = _CredentialFormParser()
    try:
        parser.feed(sample)
        parser.close()
    except Exception:
        return []
    return [cue for cue in _CREDENTIAL_CUE_ORDER if cue in parser.cues]
