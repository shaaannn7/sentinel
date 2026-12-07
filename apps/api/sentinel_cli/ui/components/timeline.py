"""Delivery path timeline component."""

from __future__ import annotations

from typing import Any, Iterable

from rich.text import Text

from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.safe import safe_str
from sentinel_cli.ui.theme import ThemePalette


def render_delivery_summary(
    hops: Iterable[Any],
    *,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
) -> Text:
    """Render a compact one-line delivery summary."""
    g = glyphs or get_glyphs()
    hop_list = list(hops or [])
    if not hop_list:
        return Text("none", style=theme.get("text.muted"))

    arrow = " -> " if not g.unicode_mode else " \u2192 "
    names: list[str] = []
    total_delay = 0.0
    for hop in hop_list:
        by_host = safe_str(getattr(hop, "by_host", None) or getattr(hop, "from_host", None) or "?", defang=False)
        names.append(by_host[:24])
        delay = getattr(hop, "delay_seconds", None)
        if isinstance(delay, (int, float)) and delay > 0:
            total_delay += float(delay)

    if len(names) > 4:
        path_str = f"{names[0]}{arrow}...{arrow}{names[-1]}"
    else:
        path_str = arrow.join(names)

    out = Text()
    out.append(path_str, style=theme.get("text.primary"))
    out.append(f"  {len(hop_list)} hops", style=theme.get("text.muted"))
    if total_delay > 0:
        out.append(f" {g.bullet} {total_delay:.1f} s", style=theme.get("text.muted"))
    return out
