"""Horizontal signal/category contribution bar chart component."""

from __future__ import annotations

from typing import Mapping

from rich.table import Table
from rich.text import Text

from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.layout import truncate_text
from sentinel_cli.ui.safe import safe_str
from sentinel_cli.ui.theme import ThemePalette


def render_signal_bars(
    breakdown: Mapping[str, int | float],
    *,
    width: int = 72,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
    max_items: int = 8,
    unit: str = " pts",
    scale_floor: float = 25.0,
) -> Table:
    """Render horizontal contribution bars cleanly without borders."""
    g = glyphs or get_glyphs()
    items = sorted(
        ((str(k), float(v)) for k, v in breakdown.items() if float(v) > 0),
        key=lambda kv: -kv[1],
    )[:max_items]

    max_val = max((v for _, v in items), default=1.0) or 1.0
    label_w = 18 if width >= 72 else 14
    pts_w = 8
    bar_w = max(8, min(32, width - label_w - pts_w - 6))
    block = "█" if g.unicode_mode else "#"
    empty = "░" if g.unicode_mode else "-"

    tbl = Table(box=None, show_header=False, padding=(0, 1), expand=False)
    tbl.add_column("Signal", width=label_w, no_wrap=True, style=theme.get("text.secondary"))
    tbl.add_column("Points", width=pts_w, justify="right", no_wrap=True, style=f"bold {theme.get('text.primary')}")
    tbl.add_column("Bar", width=bar_w, no_wrap=True)

    for name, pts in items:
        filled = int(round((pts / max(max_val, scale_floor)) * bar_w))
        filled = max(1 if pts > 0 else 0, min(bar_w, filled))
        bar_color = (
            theme.get("verdict.malicious")
            if unit == " pts" and pts >= 20
            else theme.get("verdict.suspicious")
            if unit == " pts" and pts >= 10
            else theme.get("accent")
        )
        bar_txt = Text()
        bar_txt.append(block * filled, style=bar_color)
        bar_txt.append(empty * (bar_w - filled), style=theme.get("border.subtle"))
        num_str = f"{pts:.0f}" if pts == int(pts) else f"{pts:.1f}"
        pts_label = f"{num_str}{unit}"
        tbl.add_row(truncate_text(safe_str(name, defang=False), label_w), pts_label, bar_txt)

    return tbl
