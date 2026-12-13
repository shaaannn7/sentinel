"""Console factory, color-depth/TTY/background detection, terminal hygiene, and animation gating."""

from __future__ import annotations

import os
import select
import sys
from contextlib import contextmanager
from typing import Iterator, Literal, Optional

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

    if os.environ.get("CLICOLOR") == "0":
        return None

    colorterm = os.environ.get("COLORTERM", "").lower()
    if colorterm in ("truecolor", "24bit"):
        return "truecolor"
    if "256color" in term:
        return "256"
    return "standard"


def detect_background_is_dark(timeout: float = 0.04) -> bool:
    """Safely probe terminal background via OSC 11 on TTYs with fast fallback to dark."""
    if not (sys.stdout.isatty() and sys.stdin.isatty()):
        return True
    term = os.environ.get("TERM", "").lower()
    if term in ("dumb", "linux", ""):
        return True

    # COLORFGBG heuristic first (avoids writing escape probe when available)
    colorfgbg = os.environ.get("COLORFGBG", "")
    if ";" in colorfgbg:
        try:
            bg = int(colorfgbg.rsplit(";", 1)[-1])
            return bg < 7 or bg == 8
        except ValueError:
            pass

    try:
        import termios
        import tty

        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            sys.stdout.write("\x1b]11;?\x07")
            sys.stdout.flush()
            rlist, _, _ = select.select([fd], [], [], timeout)
            if not rlist:
                return True
            resp = os.read(fd, 64).decode("ascii", errors="ignore")
            if "rgb:" in resp:
                part = resp.split("rgb:", 1)[1].split("\x07")[0].split("\x1b")[0]
                chans = part.split("/")
                if len(chans) == 3:
                    vals = [int(c[:2], 16) for c in chans]
                    luma = 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2]
                    return luma < 128
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    except Exception:
        return True
    return True


def supports_osc8_hyperlinks() -> bool:
    """Detect whether terminal likely supports OSC 8 hyperlinks."""
    if not sys.stdout.isatty():
        return False
    term_prog = os.environ.get("TERM_PROGRAM", "").lower()
    if term_prog in ("iterm.app", "wezterm", "vscode", "ghostty", "apple_terminal"):
        return False if term_prog == "apple_terminal" else True
    return os.environ.get("WT_SESSION") is not None or os.environ.get("KITTY_WINDOW_ID") is not None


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


def restore_terminal_state(stream=None, *, reset_title: bool = False) -> None:
    """Ensure cursor is visible and alternate screen is closed if TTY."""
    out = stream or sys.stdout
    try:
        if hasattr(out, "isatty") and out.isatty():
            out.write("\x1b[?25h")
            if reset_title:
                out.write("\x1b]0;\x07")
            out.flush()
    except Exception:
        pass


@contextmanager
def terminal_session(*, title: Optional[str] = None) -> Iterator[None]:
    """Context manager setting a clean window title on TTYs and restoring state on exit."""
    set_title = bool(title and sys.stdout.isatty() and os.environ.get("TERM", "").lower() not in ("dumb", ""))
    if set_title and title:
        safe_title = "".join(ch for ch in title if ch.isprintable())
        try:
            sys.stdout.write(f"\x1b]0;{safe_title}\x07")
            sys.stdout.flush()
        except Exception:
            set_title = False
    try:
        yield
    finally:
        restore_terminal_state(reset_title=set_title)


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
