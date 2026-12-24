"""Real-time folder watch mode with safe text rendering and live heartbeat."""

from __future__ import annotations

import signal
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Deque, Optional, Set, Tuple

from rich.console import Console, Group
from rich.live import Live
from rich.rule import Rule
from rich.text import Text

from sentinel_cli.ui.components.verdict_card import verdict_symbol_and_style
from sentinel_cli.ui.console import create_consoles, restore_terminal_state, should_animate
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.layout import truncate_text
from sentinel_cli.ui.safe import safe_str
from sentinel_cli.ui.theme import ThemePalette, get_theme

console, err_console = create_consoles()


class WatchStats:
    def __init__(self) -> None:
        self.total = 0
        self.threats = 0
        self.safe = 0
        self.suspicious = 0
        self.lock = threading.Lock()
        self.feed: Deque[Tuple[str, str, str, int, str]] = deque(maxlen=15)

    def record(self, verdict: str, *, filename: str = "", score: int = 0, ts: str = "") -> None:
        with self.lock:
            self.total += 1
            if verdict in ("PHISHING", "MALICIOUS"):
                self.threats += 1
            elif verdict == "SUSPICIOUS":
                self.suspicious += 1
            else:
                self.safe += 1
            if filename:
                self.feed.appendleft((ts, filename, verdict, score, ""))


def _resolve_palette(theme: dict | ThemePalette | None) -> ThemePalette:
    if isinstance(theme, ThemePalette):
        return theme
    return get_theme("default")


def _build_watch_view(
    watch_path: Path,
    stats: WatchStats,
    pal: ThemePalette,
    *,
    pulse: bool = True,
    max_width: int = 80,
) -> Group:
    g = get_glyphs()
    dot_style = f"bold {pal.get('ok')}" if pulse else pal.get("text.muted")
    header = Text(" ")
    header.append(g.bullet, style=dot_style)
    header.append(" SENTINEL Watch  ", style=f"bold {pal.get('accent')}")
    header.append(truncate_text(safe_str(str(watch_path), defang=False), max(20, max_width - 42)), style=pal.get("text.secondary"))

    counters = Text(" ")
    counters.append(f"Scanned: {stats.total}   ", style=pal.get("text.primary"))
    counters.append(f"Threats: {stats.threats}   ", style=pal.get("verdict.malicious"))
    counters.append(f"Suspicious: {stats.suspicious}   ", style=pal.get("verdict.suspicious"))
    counters.append(f"Safe: {stats.safe}", style=pal.get("verdict.benign"))

    rows: list[Text] = [header, counters, Rule(style=pal.get("border.subtle"))]
    with stats.lock:
        snapshot = list(stats.feed)
    if not snapshot:
        rows.append(Text(" Waiting for .eml files... (Ctrl-C to stop)", style=pal.get("text.muted")))
    else:
        for ts, fname, verdict, score, _ in snapshot:
            sym, label, style = verdict_symbol_and_style(verdict, theme=pal, glyphs=g)
            r = Text(" ")
            r.append(f"[{ts}] ", style=pal.get("text.muted"))
            r.append(f"{sym} {label:<10} ", style=style)
            r.append(f"{score:>3}/100  ", style=pal.get("text.primary"))
            r.append(truncate_text(safe_str(fname, defang=False), max(16, max_width - 34)), style=pal.get("text.secondary"))
            rows.append(r)
    return Group(*rows)


def run_watch(
    folder: str | Path,
    alert_only: Set[str] | None = None,
    theme: dict | ThemePalette | None = None,
    sound: bool = False,
    recursive: bool = False,
) -> None:
    """Start watching a folder for .eml files until SIGINT/SIGTERM."""
    from watchdog.events import FileCreatedEvent, FileMovedEvent, FileSystemEventHandler
    from watchdog.observers import Observer

    watch_path = Path(folder).expanduser().resolve()
    pal = _resolve_palette(theme)
    g = get_glyphs()

    if not watch_path.is_dir():
        err_console.print(
            f"[{pal.get('error')}]{g.cross} Cannot watch '{watch_path}': directory not found. "
            "Pass an existing folder path.[/]"
        )
        sys.exit(1)

    stats = WatchStats()
    seen: Set[str] = set()
    stop_event = threading.Event()
    animate = should_animate()

    def _on_signal(_signum, _frame) -> None:
        stop_event.set()

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    class Handler(FileSystemEventHandler):
        def on_created(self, event) -> None:
            if isinstance(event, FileCreatedEvent):
                _handle_new_file(Path(event.src_path), stats, seen, alert_only, pal, None, sound)

        def on_moved(self, event) -> None:
            if isinstance(event, FileMovedEvent):
                _handle_new_file(Path(event.dest_path), stats, seen, alert_only, pal, None, sound)

    observer = Observer()
    observer.schedule(Handler(), str(watch_path), recursive=recursive)
    observer.start()

    try:
        if animate:
            pulse = True
            with Live(
                _build_watch_view(watch_path, stats, pal, pulse=pulse, max_width=console.width),
                console=console,
                refresh_per_second=4,
                transient=False,
            ) as live:
                while not stop_event.is_set():
                    stop_event.wait(0.8)
                    pulse = not pulse
                    live.update(_build_watch_view(watch_path, stats, pal, pulse=pulse, max_width=console.width))
        else:
            console.print(f"[{pal.get('accent')}]{g.bullet} Watching {safe_str(str(watch_path), defang=False)} (Ctrl-C to stop)[/]")
            while not stop_event.is_set():
                stop_event.wait(0.5)
    finally:
        observer.stop()
        observer.join(timeout=2.0)
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
        restore_terminal_state()
        _print_watch_summary(stats, pal, None)


def _handle_new_file(
    path: Path,
    stats: WatchStats,
    seen: Set[str],
    alert_only: Set[str] | None,
    t: dict | ThemePalette,
    bx,
    sound: bool,
) -> None:
    _ = bx
    if path.suffix.lower() != ".eml":
        return
    key = str(path)
    if key in seen:
        return
    seen.add(key)

    time.sleep(0.3)
    if not path.exists():
        return

    pal = _resolve_palette(t)
    g = get_glyphs()
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    safe_name = safe_str(path.name, defang=False)

    try:
        verdict, risk_score, _confidence, explanation, elapsed = _analyse_file(path)
    except Exception as exc:
        err_console.print(
            f"[{pal.get('text.muted')}][{ts}][/] [{pal.get('error')}]{g.cross} ERROR[/] "
            f"{safe_name}: {safe_str(exc, defang=True)}"
        )
        return

    stats.record(verdict, filename=safe_name, score=risk_score, ts=ts)

    if alert_only and verdict not in alert_only:
        return

    if not should_animate():
        sym, label, style = verdict_symbol_and_style(verdict, theme=pal, glyphs=g)
        console.print(
            f"[{pal.get('text.muted')}][{ts}][/] [{style}]{sym} {label}[/] "
            f"{risk_score}/100  {safe_name}  ({elapsed}ms)  "
            f"[{pal.get('text.muted')}]{truncate_text(safe_str(explanation, defang=True), 80)}[/]"
        )

    if sound and verdict in ("MALICIOUS", "PHISHING"):
        console.bell()


def _analyse_file(path: Path):
    """Run deterministic analysis and advisory brain enrichment on an .eml file."""
    from app.core.config import settings
    from app.services.analysis.orchestrator import run as run_deterministic_analysis
    from app.services.email_parser.parser import parse_email

    t0 = time.perf_counter()
    raw = path.read_bytes()
    parsed = parse_email(raw, max_mime_depth=settings.MAX_MIME_DEPTH)
    output = run_deterministic_analysis(parsed)
    score = output["score"]
    brain = output.get("brain") or {}
    explanation = brain.get("explanation") or (
        f"Deterministic {score.verdict} ({score.score:.0f}/100, {len(output['findings'])} finding(s))."
    )
    elapsed = int((time.perf_counter() - t0) * 1000)
    return score.verdict, int(score.score), score.confidence, explanation, elapsed


def _print_watch_summary(stats: WatchStats, t: dict | ThemePalette, bx) -> None:
    _ = bx
    pal = _resolve_palette(t)
    g = get_glyphs()
    console.print(
        f"\n[{pal.get('text.primary')}]Watch summary:[/] "
        f"total={stats.total}  "
        f"[{pal.get('verdict.malicious')}]{g.up} threats={stats.threats}[/]  "
        f"[{pal.get('verdict.suspicious')}]{g.bullet} suspicious={stats.suspicious}[/]  "
        f"[{pal.get('verdict.benign')}]{g.check} safe={stats.safe}[/]"
    )


def _default_theme() -> dict:
    """Minimal theme fallback if called outside CLI context."""
    return dict(get_theme("default").tokens)
