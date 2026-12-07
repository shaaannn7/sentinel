"""list command handler with borderless responsive table."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from rich.console import Console
from rich.table import Table

from sentinel_cli.ui.components.verdict_card import verdict_symbol_and_style
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.layout import effective_width, truncate_text
from sentinel_cli.ui.safe import safe_str
from sentinel_cli.ui.theme import ThemePalette


def _relative_time(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    secs = max(0, int((now - dt).total_seconds()))
    if secs < 60:
        return f"{secs}s ago"
    if secs < 3600:
        return f"{secs // 60}m ago"
    if secs < 86400:
        return f"{secs // 3600}h ago"
    return f"{secs // 86400}d ago"


def run_list(
    console: Console,
    *,
    theme: ThemePalette,
    limit: int = 20,
    output_mode: str = "table",
    defang: bool = True,
) -> int:
    from app.db.session import SessionLocal, ensure_local_schema
    from app.models.investigation import Investigation

    ensure_local_schema()
    db = SessionLocal()
    try:
        rows = (
            db.query(Investigation)
            .order_by(Investigation.created_at.desc())
            .limit(limit)
            .all()
        )
    finally:
        db.close()

    if output_mode == "json":
        payload = [
            {
                "id": r.id,
                "verdict": r.verdict,
                "score": r.score,
                "sender": r.sender,
                "subject": r.subject,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
        print(json.dumps(payload, indent=2))
        return 0

    if output_mode == "plain":
        for r in rows:
            print(f"{r.id}\t{r.verdict}\t{r.score}\t{safe_str(r.sender, defang=defang)}\t{safe_str(r.subject, defang=defang)}")
        return 0

    if not rows:
        console.print(f"[{theme.get('text.muted')}]No investigations recorded yet. Run: sentinel analyze <file.eml>[/]")
        return 0

    g = get_glyphs()
    w = effective_width(console, min_width=60, max_width=100)
    subj_w = max(16, w - 48)

    table = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 1))
    table.add_column("Verdict", width=12, no_wrap=True)
    table.add_column("Score", width=5, justify="right", no_wrap=True)
    table.add_column("ID", width=12, no_wrap=True)
    table.add_column("When", width=7, no_wrap=True)
    table.add_column("Subject", max_width=subj_w, no_wrap=True)

    for r in rows:
        sym, label, style = verdict_symbol_and_style(r.verdict or "UNKNOWN", theme=theme, glyphs=g)
        table.add_row(
            f"[{style}]{sym} {label}[/]",
            str(int(round(float(r.score or 0)))),
            safe_str(r.id, defang=False)[:12],
            _relative_time(r.created_at),
            truncate_text(safe_str(r.subject, defang=defang), subj_w),
        )
    console.print(table)
    return 0
