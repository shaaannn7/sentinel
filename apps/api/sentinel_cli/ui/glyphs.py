"""Single-width glyphs with automatic ASCII fallback for non-UTF8/dumb terminals."""

from __future__ import annotations

import locale
import os
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class GlyphSet:
    unicode_mode: bool
    bullet: str
    circle: str
    up: str
    down: str
    check: str
    cross: str
    bang: str
    chevron: str
    pointer: str
    h_line: str
    v_line: str
    corner_tl: str
    corner_bl: str
    diamond: str
    unknown: str


UNICODE_GLYPHS = GlyphSet(
    unicode_mode=True,
    bullet="●",
    circle="○",
    up="▲",
    down="▼",
    check="✓",
    cross="✗",
    bang="!",
    chevron="›",
    pointer="▸",
    h_line="─",
    v_line="│",
    corner_tl="┌",
    corner_bl="└",
    diamond="◆",
    unknown="?",
)

ASCII_GLYPHS = GlyphSet(
    unicode_mode=False,
    bullet="*",
    circle="o",
    up="^",
    down="v",
    check="+",
    cross="x",
    bang="!",
    chevron=">",
    pointer=">",
    h_line="-",
    v_line="|",
    corner_tl="+",
    corner_bl="+",
    diamond="*",
    unknown="?",
)


def supports_unicode() -> bool:
    """Detect whether the current terminal/locale reliably supports UTF-8 glyphs."""
    term = os.environ.get("TERM", "").lower()
    if term in ("dumb", "linux"):
        return False
    encoding = getattr(sys.stdout, "encoding", None) or locale.getpreferredencoding(False) or ""
    return "utf" in encoding.lower()


def get_glyphs(force_ascii: bool | None = None) -> GlyphSet:
    """Return Unicode or ASCII glyph set."""
    if force_ascii is True:
        return ASCII_GLYPHS
    if force_ascii is False:
        return UNICODE_GLYPHS
    return UNICODE_GLYPHS if supports_unicode() else ASCII_GLYPHS
