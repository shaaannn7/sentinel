"""Interactive shell for SENTINEL with prompt_toolkit completion, history, and banner reveal."""

from __future__ import annotations

import difflib
import os
import shlex
import signal
import sys
from pathlib import Path
from typing import Callable, Iterable, List

from rich.console import Console

from sentinel_cli.ui.components.banner import compute_status_summary, render_banner, render_status_line
from sentinel_cli.ui.components.motion import play_banner_reveal
from sentinel_cli.ui.console import restore_terminal_state, should_animate
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.layout import effective_width
from sentinel_cli.ui.theme import THEMES, ThemePalette

_SHELL_COMMANDS = (
    "analyze",
    "list",
    "view",
    "status",
    "dashboard",
    "doctor",
    "themes",
    "theme",
    "config",
    "brain",
    "explain",
    "watch",
    "samples",
    "clear",
    "help",
    "exit",
    "quit",
)


def _complete_paths(prefix: str) -> Iterable[str]:
    p = Path(prefix or ".")
    parent = p if p.is_dir() else p.parent
    stem = "" if p.is_dir() else p.name
    try:
        for entry in sorted(parent.iterdir()):
            if entry.name.startswith(stem):
                yield str(entry) + ("/" if entry.is_dir() else "")
    except OSError:
        return


def _build_prompt_fn(status_summary: str, unicode_mode: bool):
    prompt_str = "sentinel \u203a " if unicode_mode else "sentinel > "
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import Completer, Completion
        from prompt_toolkit.history import FileHistory

        class _SentinelCompleter(Completer):
            def get_completions(self, document, complete_event):
                text = document.text_before_cursor.lstrip()
                parts = text.split()
                if len(parts) == 0 or (len(parts) == 1 and not text.endswith(" ")):
                    word = parts[0] if parts else ""
                    for cmd in _SHELL_COMMANDS:
                        if cmd.startswith(word.lower()):
                            yield Completion(cmd, start_position=-len(word))
                    return
                last = "" if text.endswith(" ") else parts[-1]
                if parts[0].lower() in ("analyze", "explain", "watch"):
                    for cand in _complete_paths(last):
                        yield Completion(cand, start_position=-len(last))
                elif parts[0].lower() == "theme":
                    for name in THEMES:
                        if name.startswith(last.lower()):
                            yield Completion(name, start_position=-len(last))
                elif parts[0].lower() == "analyze" and last.startswith("-"):
                    for fl in ("--full", "--ai", "--json", "--raw", "--export"):
                        if fl.startswith(last):
                            yield Completion(fl, start_position=-len(last))

        hist_path = Path.home() / ".sentinel_history"
        session = PromptSession(
            history=FileHistory(str(hist_path)),
            completer=_SentinelCompleter(),
            bottom_toolbar=lambda: f" {status_summary} | Tab: complete | exit/Ctrl-D: quit ",
        )
        return lambda: session.prompt(prompt_str), False
    except Exception:
        return lambda: input(prompt_str), True


def run_interactive(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    dispatch: Callable[[List[str]], int],
    no_banner: bool = False,
    no_animation: bool = False,
) -> int:
    """Run the interactive sentinel › prompt."""
    g = get_glyphs()
    st = compute_status_summary()
    w = effective_width(console, min_width=40, max_width=100)

    if not no_banner:
        anim = should_animate(no_animation=no_animation) and w >= 70 and console.color_system in ("truecolor", "256")
        if anim and g.unicode_mode and os.environ.get("TERM", "").lower() != "dumb":
            play_banner_reveal(console, width=w, theme=theme, animate=True)
            console.print(render_status_line(st, theme=theme, glyphs=g))
            render_banner(console, theme=theme, glyphs=g, status=None, show_hints=True)
        else:
            render_banner(console, theme=theme, glyphs=g, status=st, show_hints=True)
        console.print()

    mode_str = "DEMO" if st.demo_mode else "PROD"
    toolbar = f"v{st.version} | {mode_str} | {st.db_kind} | AI:{st.ai_provider}"
    prompt_fn, used_fallback = _build_prompt_fn(toolbar, g.unicode_mode)
    if used_fallback:
        err_console.print(f"[{theme.get('text.muted')}]Note: using basic input line (prompt_toolkit inactive).[/]")

    saved_termios = None
    stdin_fd = None
    try:
        import termios
        if sys.stdin.isatty():
            stdin_fd = sys.stdin.fileno()
            saved_termios = termios.tcgetattr(stdin_fd)
    except Exception:
        saved_termios = None

    prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _on_sigterm(_signum, _frame) -> None:
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _on_sigterm)
    try:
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
                if not no_banner:
                    render_banner(console, theme=theme, glyphs=g, status=st, show_hints=True)
                continue
            if raw.lower() == "samples":
                fixtures_dir = Path(__file__).resolve().parents[2] / "app" / "tests" / "fixtures"
                if fixtures_dir.exists():
                    for f in sorted(fixtures_dir.glob("*.eml")):
                        console.print(f"  {g.bullet} {f.name:<26} {f}")
                else:
                    console.print(f"[{theme.get('warn')}]No fixtures directory found.[/]")
                continue

            try:
                parts = shlex.split(raw)
            except ValueError as exc:
                err_console.print(f"[{theme.get('error')}]{g.cross} Invalid command quoting: {exc}[/]")
                continue

            cmd = parts[0].lower()
            if cmd == "theme":
                parts = ["config", "set", "theme", parts[1]] if len(parts) > 1 else ["themes"]
            elif cmd not in _SHELL_COMMANDS:
                close = difflib.get_close_matches(cmd, _SHELL_COMMANDS, n=1, cutoff=0.5)
                hint = f" Did you mean '{close[0]}'?" if close else ""
                err_console.print(
                    f"[{theme.get('error')}]{g.cross} Unknown command '{cmd}'.{hint} Type 'help' for commands.[/]"
                )
                continue

            try:
                dispatch(parts)
            except SystemExit:
                pass
    finally:
        signal.signal(signal.SIGTERM, prev_sigterm)
        if saved_termios is not None and stdin_fd is not None:
            try:
                import termios
                termios.tcsetattr(stdin_fd, termios.TCSADRAIN, saved_termios)
            except Exception:
                pass
        restore_terminal_state()
