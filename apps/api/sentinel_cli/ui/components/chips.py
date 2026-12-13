"""Authentication and status chips."""

from __future__ import annotations

from rich.text import Text

from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.safe import safe_str
from sentinel_cli.ui.theme import ThemePalette


def render_auth_chip(
    label: str,
    status: str,
    *,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
) -> Text:
    """Render a compact authentication chip like 'SPF ✓ pass'."""
    g = glyphs or get_glyphs()
    norm = (status or "unknown").strip().lower()
    if norm in ("pass", "ok", "valid", "none_pass"):
        sym, style = g.check, theme.get("ok")
    elif norm in ("fail", "hardfail", "permerror", "invalid"):
        sym, style = g.cross, theme.get("error")
    elif norm in ("softfail", "neutral", "temperror", "warn"):
        sym, style = g.bang, theme.get("warn")
    else:
        sym, style = g.circle, theme.get("text.muted")

    chip = Text()
    chip.append(f"{safe_str(label, defang=False)} ", style=theme.get("text.secondary"))
    chip.append(f"{sym} {safe_str(norm, defang=False)}", style=style)
    return chip
