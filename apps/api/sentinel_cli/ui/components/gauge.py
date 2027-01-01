"""Sub-cell precision score gauge with threshold markers and ASCII fallback."""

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
    show_thresholds: bool = False,
) -> Text:
    """Render a horizontal score gauge using eighth-block characters or ASCII."""
    g = glyphs or get_glyphs()
    width = max(8, int(width))
    clamped = max(0.0, min(float(score), max_score))
    ratio = clamped / max_score if max_score > 0 else 0.0

    if clamped >= 70:
        fill_style = theme.get("verdict.malicious")
    elif clamped >= 40:
        fill_style = theme.get("verdict.suspicious")
    else:
        fill_style = theme.get("verdict.benign")
    empty_style = theme.get("border.subtle")

    bar = Text()
    if not g.unicode_mode:
        filled = int(round(ratio * width))
        bar.append("[", style=empty_style)
        bar.append("#" * filled, style=fill_style)
        bar.append("-" * max(0, width - filled), style=empty_style)
        bar.append("]", style=empty_style)
    else:
        total_eighths = int(round(ratio * width * 8))
        full_cells = total_eighths // 8
        remainder = total_eighths % 8
        empty_cells = max(0, width - full_cells - (1 if remainder else 0))

        if full_cells:
            bar.append("█" * full_cells, style=fill_style)
        if remainder:
            bar.append(_BLOCKS[remainder], style=fill_style)
        if empty_cells:
            bar.append("░" * empty_cells, style=empty_style)

    if show_thresholds and width >= 16:
        offset = 0 if g.unicode_mode else 1
        tick40 = max(0, min(width - 1, int(round(0.40 * width)))) + offset
        tick70 = max(0, min(width - 1, int(round(0.70 * width)))) + offset
        bar.append("\n")
        ruler = [" "] * (width + (2 if not g.unicode_mode else 0))
        if tick40 < len(ruler):
            ruler[tick40] = g.up
        if tick70 < len(ruler):
            ruler[tick70] = g.up
        bar.append("".join(ruler), style=theme.get("text.muted"))
        bar.append("  40/70", style=theme.get("text.muted"))

    return bar
