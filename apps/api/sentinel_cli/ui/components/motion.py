"""Purposeful motion animations gated by should_animate(), skippable and bounded."""

from __future__ import annotations

import os
import select
import sys
import time
from typing import Callable

from rich.console import Console
from rich.live import Live

from sentinel_cli.ui.components.banner import WORDMARK_LINES, build_wordmark_panel
from sentinel_cli.ui.components.verdict_card import render_verdict_row
from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.theme import ThemePalette


def _key_pressed() -> bool:
    """Non-blocking stdin check to allow skipping animations cleanly."""
    try:
        if not sys.stdin.isatty():
            return False
        rlist, _, _ = select.select([sys.stdin], [], [], 0)
        if rlist:
            os.read(sys.stdin.fileno(), 32)
            return True
    except Exception:
        return False
    return False


def _ease_out_cubic(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 1.0 - (1.0 - t) ** 3


def verdict_reveal_frames(
    verdict: str,
    target_score: float,
    *,
    confidence: str | None = None,
    width: int = 80,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
    steps: int = 10,
) -> list:
    """Produce deterministic animation frames ending identically to the static verdict row."""
    g = glyphs or get_glyphs()
    frames = []
    for idx in range(1, steps + 1):
        frac = _ease_out_cubic(idx / steps)
        cur = target_score * frac
        v_label = verdict if idx == steps else "SCANNING"
        frames.append(
            render_verdict_row(
                v_label,
                cur,
                confidence=confidence if idx == steps else None,
                width=width,
                theme=theme,
                glyphs=g,
            )
        )
    return frames


def play_verdict_reveal(
    console: Console,
    verdict: str,
    target_score: float,
    *,
    confidence: str | None = None,
    width: int = 80,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
    animate: bool = True,
    duration: float = 0.45,
) -> None:
    """Animate gauge fill to final score, ending on the exact static verdict row."""
    g = glyphs or get_glyphs()
    final_row = render_verdict_row(
        verdict,
        target_score,
        confidence=confidence,
        width=width,
        theme=theme,
        glyphs=g,
    )
    if not animate:
        console.print(final_row)
        return

    frames = verdict_reveal_frames(
        verdict,
        target_score,
        confidence=confidence,
        width=width,
        theme=theme,
        glyphs=g,
        steps=10,
    )
    step_delay = min(duration / max(1, len(frames)), 0.05)
    with Live(frames[0], console=console, auto_refresh=False, transient=True) as live:
        for frame in frames[:-1]:
            if _key_pressed():
                break
            live.update(frame, refresh=True)
            time.sleep(step_delay)
    console.print(final_row)


def play_banner_reveal(
    console: Console,
    *,
    width: int,
    theme: ThemePalette,
    animate: bool = True,
    duration: float = 0.55,
    on_done: Callable[[], None] | None = None,
) -> None:
    """Briefly reveal the full wordmark (<700 ms) ending on the exact static Panel."""
    final_panel = build_wordmark_panel(width=width, theme=theme)
    if not animate:
        console.print(final_panel)
        if on_done:
            on_done()
        return

    total_cols = max(len(line) for line in WORDMARK_LINES)
    steps = 8
    step_delay = min(duration / steps, 0.065)
    with Live(
        build_wordmark_panel(width=width, theme=theme, lines=tuple(" " * len(l) for l in WORDMARK_LINES)),
        console=console,
        auto_refresh=False,
        transient=True,
    ) as live:
        for s in range(1, steps):
            if _key_pressed():
                break
            cutoff = int((s / steps) * total_cols)
            partial = tuple(line[:cutoff] + " " * max(0, len(line) - cutoff) for line in WORDMARK_LINES)
            live.update(build_wordmark_panel(width=width, theme=theme, lines=partial), refresh=True)
            time.sleep(step_delay)
    console.print(final_panel)
    if on_done:
        on_done()
