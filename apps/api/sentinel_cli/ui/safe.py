"""Sanitization, Rich markup neutralization, and URL/IP defanging for untrusted email data."""

from __future__ import annotations

import html
import re
from typing import Any

from rich.markup import escape as rich_escape
from rich.text import Text

# Strip ANSI CSI, OSC, DCS/PM/APC, 2-byte ESC sequences, C0/C1 controls (except \n, \t),
# bidi overrides (U+202A..U+202E, U+2066..U+2069), and zero-width characters.
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_BIDI_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

_URL_RE = re.compile(r"\b(https?)://([^\s/$.?#].[^\s]*)", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def strip_control_chars(value: Any, *, preserve_newlines: bool = False) -> str:
    """Remove terminal escape sequences, control characters, bidi overrides, and zero-width chars."""
    if value is None:
        return ""
    text = str(value)
    text = _OSC_RE.sub("", text)
    text = _CSI_RE.sub("", text)
    text = _ESC_RE.sub("", text)
    text = _BIDI_ZW_RE.sub("", text)
    text = _CONTROL_RE.sub("", text)
    if not preserve_newlines:
        text = text.replace("\n", " ").replace("\r", " ")
    else:
        text = text.replace("\r", "")
    return text


def defang_text(text: str) -> str:
    """Defang URLs (hxxp://, [.]) and IPv4 addresses ([.]) in untrusted text."""
    if not text:
        return ""

    def _defang_url(match: re.Match[str]) -> str:
        scheme = match.group(1)
        rest = match.group(2)
        defanged_scheme = "hxxps" if scheme.lower() == "https" else "hxxp"
        if "/" in rest:
            host, path = rest.split("/", 1)
            return f"{defanged_scheme}://{host.replace('.', '[.]')}/{path}"
        return f"{defanged_scheme}://{rest.replace('.', '[.]')}"

    out = _URL_RE.sub(_defang_url, text)
    out = _IPV4_RE.sub(r"\1[.]\2[.]\3[.]\4", out)
    return out


def safe_str(
    value: Any,
    *,
    defang: bool = True,
    preserve_newlines: bool = False,
) -> str:
    """Sanitize untrusted text for plain output (strips control chars, optionally defangs)."""
    cleaned = strip_control_chars(value, preserve_newlines=preserve_newlines)
    return defang_text(cleaned) if defang else cleaned


def safe_markup(
    value: Any,
    *,
    defang: bool = True,
    preserve_newlines: bool = False,
) -> str:
    """Sanitize and Rich-escape untrusted text so it cannot inject Rich markup."""
    return rich_escape(safe_str(value, defang=defang, preserve_newlines=preserve_newlines))


def safe_text(
    value: Any,
    *,
    style: str = "",
    defang: bool = True,
    preserve_newlines: bool = False,
) -> Text:
    """Return a Rich Text object from untrusted input (never parsed as markup)."""
    return Text(safe_str(value, defang=defang, preserve_newlines=preserve_newlines), style=style)


def safe_html(value: Any, *, defang: bool = True) -> str:
    """Sanitize and HTML-escape untrusted text for --export."""
    return html.escape(safe_str(value, defang=defang, preserve_newlines=True), quote=True)
