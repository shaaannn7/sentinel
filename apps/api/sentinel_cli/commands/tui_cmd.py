"""Optional Textual TUI command entrypoint (`sentinel tui`)."""

from __future__ import annotations

import importlib.util

from rich.console import Console

from sentinel_cli.ui.theme import ThemePalette


def run_tui(console: Console, err_console: Console, *, theme: ThemePalette) -> int:
    """Launch full-screen Textual TUI if installed as an optional dependency."""
    if importlib.util.find_spec("textual") is None:
        err_console.print(
            f"[{theme.get('error')}]! Textual TUI dependency is not installed.[/]\n"
            f"[{theme.get('text.secondary')}]Why: 'textual' is kept as an optional extra so the base CLI stays fast and lightweight.[/]\n"
            f"[{theme.get('text.muted')}]Next: Install textual cleanly (for example: pip install textual) and re-run 'sentinel tui'.[/]"
        )
        return 1
    err_console.print(f"[{theme.get('warn')}]! Launching Textual TUI is not enabled in headless mode.[/]")
    return 1
