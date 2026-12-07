"""Interactive shell for SENTINEL."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Callable, List

from rich.console import Console

from sentinel_cli.ui.components.banner import compute_status_summary, render_banner
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.theme import ThemePalette


def run_interactive(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    dispatch: Callable[[List[str]], int],
    no_banner: bool = False,
) -> int:
    """Run the interactive sentinel › prompt."""
    g = get_glyphs()
    if not no_banner:
        st = compute_status_summary()
        render_banner(console, theme=theme, glyphs=g, status=st, show_hints=True)
        console.print()

    prompt_fn = None
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import WordCompleter
        from prompt_toolkit.history import FileHistory

        hist_path = Path.home() / ".sentinel_history"
        session = PromptSession(
            history=FileHistory(str(hist_path)),
            completer=WordCompleter(
                ["analyze", "list", "view", "status", "doctor", "themes", "config", "help", "exit", "quit"],
                ignore_case=True,
            ),
        )
        prompt_fn = lambda: session.prompt("sentinel > " if not g.unicode_mode else "sentinel \u203a ")
    except Exception:
        prompt_fn = lambda: input("sentinel > " if not g.unicode_mode else "sentinel \u203a ")

    while True:
        try:
            raw = prompt_fn().strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return 0
        if not raw:
            continue
        if raw.lower() in ("exit", "quit", "q"):
            return 0
        if raw.lower() in ("help", "?"):
            dispatch(["--help"])
            continue
        if raw.lower() == "clear":
            console.clear()
            continue
        try:
            parts = shlex.split(raw)
        except ValueError as exc:
            err_console.print(f"[{theme.get('error')}]! Invalid input: {exc}[/]")
            continue
        try:
            dispatch(parts)
        except SystemExit:
            pass
