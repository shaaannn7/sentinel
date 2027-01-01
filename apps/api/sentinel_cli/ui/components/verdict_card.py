"""Verdict badge and verdict-first summary row."""

from __future__ import annotations

from typing import Optional

from rich.text import Text

from sentinel_cli.ui.components.gauge import render_gauge
from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.theme import ThemePalette


def verdict_symbol_and_style(
    verdict: str,
    *,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
) -> tuple[str, str, str]:
    """Return (symbol, label, style) for a verdict string."""
    g = glyphs or get_glyphs()
    v = (verdict or "unknown").strip().upper()
    if v == "MALICIOUS":
        return g.up, "MALICIOUS", f"bold {theme.get('verdict.malicious')}"
    if v == "PHISHING":
        return g.up, "PHISHING", f"bold {theme.get('verdict.malicious')}"
    if v == "SUSPICIOUS":
        return g.bullet, "SUSPICIOUS", f"bold {theme.get('verdict.suspicious')}"
    if v == "BENIGN":
        return g.check, "BENIGN", f"bold {theme.get('verdict.benign')}"
    if v in ("SCORING", "SCANNING"):
        return g.bullet, v, theme.get("accent")
    return g.unknown, v or "UNKNOWN", f"bold {theme.get('verdict.unknown')}"


def render_verdict_row(
    verdict: str,
    score: int | float,
    *,
    confidence: Optional[str] = None,
    width: int = 80,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
) -> Text:
    """Render the verdict-first headline row."""
    g = glyphs or get_glyphs()
    sym, label, style = verdict_symbol_and_style(verdict, theme=theme, glyphs=g)

    row = Text()
    row.append(f" {sym} {label:<10} ", style=style)
    row.append(f"{int(round(float(score))):>3}/100  ", style=f"bold {theme.get('text.primary')}")

    if width >= 72:
        gauge_w = 22 if width >= 88 else 14
        row.append_text(render_gauge(score, width=gauge_w, theme=theme, glyphs=g))
    if confidence and width >= 80:
        row.append(f"   confidence: {confidence}", style=theme.get("text.muted"))
    return row
