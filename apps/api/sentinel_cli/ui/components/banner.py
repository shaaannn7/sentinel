"""Responsive, honest startup banner and status summary."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from sentinel_cli import TAGLINE, __version__
from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.layout import effective_width
from sentinel_cli.ui.theme import ThemePalette

_WORDMARK_LINES = (
    " ___  ___ _  _ _____ ___ _  _ ___ _    ",
    "/ __|| __| \\| |_   _|_ _| \\| | __| |   ",
    "\\__ \\| _|| .` | | |  | || .` | _|| |__ ",
    "|___/|___|_|\\_| |_| |___|_|\\_|___|____|",
)


@dataclass(frozen=True)
class SystemStatus:
    version: str
    demo_mode: bool
    db_kind: str
    db_ok: bool
    db_error: str
    ai_provider: str
    ai_configured: bool
    intel_provider: str
    investigation_count: Optional[int]


def compute_status_summary() -> SystemStatus:
    """Compute real system status with a fast (<300 ms) check."""
    demo_mode = os.environ.get("SENTINEL_DEMO_MODE", "true").lower() in ("1", "true", "yes")
    db_url = os.environ.get("DATABASE_URL", "sqlite:///./sentinel.db")
    db_kind = "PostgreSQL" if "postgres" in db_url.lower() else "SQLite"
    ai_provider = os.environ.get("AI_PROVIDER", "mock")
    intel_provider = os.environ.get("THREAT_INTEL_PROVIDER", "mock")
    ai_configured = bool(
        ai_provider != "mock"
        or os.environ.get("OPENAI_API_KEY")
        or os.environ.get("GEMINI_API_KEY")
        or os.environ.get("ANTHROPIC_API_KEY")
    )

    db_ok = False
    db_error = ""
    inv_count: Optional[int] = None
    try:
        from sqlalchemy import text
        from app.db.session import SessionLocal

        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            db_ok = True
            row = db.execute(text("SELECT COUNT(*) FROM investigations")).fetchone()
            inv_count = int(row[0]) if row else 0
        finally:
            db.close()
    except Exception as exc:
        db_error = str(exc).splitlines()[0][:60]

    return SystemStatus(
        version=__version__,
        demo_mode=demo_mode,
        db_kind=db_kind,
        db_ok=db_ok,
        db_error=db_error,
        ai_provider=ai_provider,
        ai_configured=ai_configured,
        intel_provider=intel_provider,
        investigation_count=inv_count,
    )


def render_status_line(
    status: SystemStatus,
    *,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
) -> Text:
    """Render the single-line honest status summary."""
    g = glyphs or get_glyphs()
    sep = f" {g.bullet} " if g.unicode_mode else " * "
    line = Text()
    line.append(f" v{status.version}", style=theme.get("text.secondary"))
    line.append(sep, style=theme.get("text.muted"))

    if status.demo_mode:
        line.append("DEMO MODE", style=f"bold {theme.get('warn')}")
    else:
        line.append("PRODUCTION", style=f"bold {theme.get('ok')}")
    line.append(sep, style=theme.get("text.muted"))

    if status.db_ok:
        line.append(status.db_kind, style=theme.get("ok"))
    else:
        line.append(f"{status.db_kind} (unreachable)", style=theme.get("warn"))
    line.append(sep, style=theme.get("text.muted"))

    ai_label = f"AI: {status.ai_provider}"
    if status.ai_provider != "mock" and not status.ai_configured:
        ai_label += " (no key)"
    line.append(ai_label, style=theme.get("text.secondary"))
    line.append(sep, style=theme.get("text.muted"))
    line.append(f"Intel: {status.intel_provider}", style=theme.get("text.secondary"))

    if status.investigation_count is not None:
        line.append(sep, style=theme.get("text.muted"))
        line.append(f"{status.investigation_count} investigations", style=theme.get("text.primary"))
    return line


def render_banner(
    console: Console,
    *,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
    status: Optional[SystemStatus] = None,
    show_hints: bool = True,
) -> None:
    """Render responsive banner (full wordmark, compact mark, or plain text)."""
    g = glyphs or get_glyphs()
    w = effective_width(console, min_width=40, max_width=100)
    color_sys = console.color_system

    if not g.unicode_mode or os.environ.get("TERM", "").lower() == "dumb":
        console.print(f"SENTINEL v{__version__} - {TAGLINE}")
    elif w >= 70 and color_sys in ("truecolor", "256"):
        body = Text()
        for idx, line in enumerate(_WORDMARK_LINES):
            style = theme.get("accent") if idx < 2 else theme.get("text.primary")
            body.append(line + "\n", style=f"bold {style}")
        body.append(TAGLINE, style=theme.get("text.secondary"))
        console.print(
            Panel(
                body,
                border_style=theme.get("border.subtle"),
                box=box.ROUNDED,
                padding=(0, 2),
                width=min(w, 76),
            )
        )
    else:
        mark = Text()
        mark.append(f" {g.diamond} SENTINEL ", style=f"bold {theme.get('accent')}")
        mark.append(f"v{__version__}  ", style=theme.get("text.muted"))
        mark.append(TAGLINE, style=theme.get("text.secondary"))
        console.print(mark)

    if status is not None:
        console.print(render_status_line(status, theme=theme, glyphs=g))

    if show_hints:
        fixtures_dir = Path("apps/api/app/tests/fixtures")
        hint = Text()
        hint.append(f" {g.pointer} analyze <file.eml>   {g.pointer} list   {g.pointer} help", style=theme.get("text.muted"))
        if fixtures_dir.exists():
            hint.append(f"   (fixtures: {fixtures_dir})", style=theme.get("text.muted"))
        console.print(hint)
        if status is not None and status.demo_mode:
            console.print(
                Text(
                    " Demo mode active: using local mock AI/intel providers.",
                    style=theme.get("warn"),
                )
            )
