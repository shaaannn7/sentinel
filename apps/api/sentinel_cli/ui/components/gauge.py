"""Sub-cell precision score gauge with ASCII fallback."""

from __future__ import annotations

from rich.text import Text

from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.theme import ThemePalette

_BLOCKS = ("", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█")


def render_gauge(
    score: int | float,
    *,
    max_score: float = 100.0,
    width: int = 24,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
) -> Text:
    """Render a horizontal score gauge using eighth-block characters or ASCII."""
    g = glyphs or get_glyphs()
    clamped = max(0.0, min(float(score), max_score))
    ratio = clamped / max_score if max_score > 0 else 0.0

    if clamped >= 70:
        fill_style = theme.get("verdict.malicious")
    elif clamped >= 40:
        fill_style = theme.get("verdict.suspicious")
    else:
        fill_style = theme.get("verdict.benign")
    empty_style = theme.get("border.subtle")

    if not g.unicode_mode:
        filled = int(round(ratio * width))
        bar = Text()
        bar.append("[", style=empty_style)
        bar.append("#" * filled, style=fill_style)
        bar.append("-" * max(0, width - filled), style=empty_style)
        bar.append("]", style=empty_style)
        return bar

    total_eighths = int(round(ratio * width * 8))
    full_cells = total_eighths // 8
    remainder = total_eighths % 8
    empty_cells = max(0, width - full_cells - (1 if remainder else 0))

    bar = Text()
    if full_cells:
        bar.append("█" * full_cells, style=fill_style)
    if remainder:
        bar.append(_BLOCKS[remainder], style=fill_style)
    if empty_cells:
        bar.append("░" * empty_cells, style=empty_style)
    return bar
