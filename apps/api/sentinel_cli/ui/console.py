"""Console factory, color-depth/TTY detection, and animation gating."""

from __future__ import annotations

import os
import sys
from typing import Literal, Optional

from rich.console import Console

ColorMode = Literal["auto", "always", "never"]


def detect_color_system(color_mode: ColorMode = "auto") -> Optional[str]:
    """Resolve Rich color_system from flags and environment."""
    if color_mode == "never":
        return None
    if os.environ.get("NO_COLOR") is not None:
        return None
    term = os.environ.get("TERM", "").lower()
    if term == "dumb" and color_mode != "always":
        return None

    if color_mode == "always" or os.environ.get("FORCE_COLOR"):
        colorterm = os.environ.get("COLORTERM", "").lower()
        return "truecolor" if colorterm in ("truecolor", "24bit") else "256"

    if not sys.stdout.isatty():
        return None

    clicolor = os.environ.get("CLICOLOR")
    if clicolor == "0":
        return None

    colorterm = os.environ.get("COLORTERM", "").lower()
    if colorterm in ("truecolor", "24bit"):
        return "truecolor"
    if "256color" in term:
        return "256"
    return "standard"


def should_animate(
    *,
    no_animation: bool = False,
    config_animations: bool = True,
) -> bool:
    """Single gate for all terminal animations."""
    if no_animation or not config_animations:
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("CI"):
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    return sys.stdout.isatty()


def create_consoles(
    *,
    color_mode: ColorMode = "auto",
    record: bool = False,
    width: Optional[int] = None,
) -> tuple[Console, Console]:
    """Create (stdout_console, stderr_console) with consistent capabilities."""
    color_system = detect_color_system(color_mode)
    no_color = color_system is None
    force_terminal = color_mode == "always"

    stdout_console = Console(
        color_system=color_system,
        no_color=no_color,
        force_terminal=True if force_terminal else None,
        record=record,
        width=width,
        soft_wrap=False,
    )
    stderr_console = Console(
        stderr=True,
        color_system=color_system,
        no_color=no_color,
        force_terminal=True if force_terminal else None,
        width=width,
        soft_wrap=False,
    )
    return stdout_console, stderr_console
