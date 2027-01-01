"""Sparkline component for score/volume trends with ASCII fallback."""

from __future__ import annotations

from typing import Sequence

from rich.text import Text

from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.theme import ThemePalette

_UNI_BARS = "▁▂▃▄▅▆▇█"
_ASCII_BARS = "._-:=+*#"


def render_sparkline(
    values: Sequence[int | float],
    *,
    width: int = 24,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
) -> Text:
    """Render a compact sparkline sized to width with ASCII fallback."""
    g = glyphs or get_glyphs()
    if not values:
        return Text("-", style=theme.get("text.muted"))

    series = list(values[-max(1, width):])
    lo = min(series)
    hi = max(series)
    span = hi - lo
    charset = _UNI_BARS if g.unicode_mode else _ASCII_BARS

    out = Text()
    for val in series:
        idx = int(round(((val - lo) / span) * (len(charset) - 1))) if span > 0 else (len(charset) // 2 if val > 0 else 0)
        idx = max(0, min(len(charset) - 1, idx))
        style = (
            theme.get("verdict.malicious")
            if val >= 70
            else theme.get("verdict.suspicious")
            if val >= 40
            else theme.get("accent")
        )
        out.append(charset[idx], style=style)
    return out
