"""list command handler with borderless responsive table and filter flags."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from typing import Optional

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
    verdict: Optional[str] = None,
    status: Optional[str] = None,
    output_mode: str = "table",
    defang: bool = True,
) -> int:
    from app.db.session import SessionLocal
    from app.models.investigation import Investigation
    from sentinel_cli.db import ensure_cli_db

    ensure_cli_db()
    db = SessionLocal()
    try:
        query = db.query(Investigation)
        if verdict:
            query = query.filter(Investigation.verdict == verdict.lower())
        if status:
            query = query.filter(Investigation.status == status.lower())
        rows = query.order_by(Investigation.created_at.desc()).limit(limit).all()
    finally:
        db.close()

    if output_mode == "json":
        payload = [
            {
                "id": r.id,
                "external_id": r.external_id,
                "verdict": r.verdict,
                "score": int(round(float(r.risk_score or 0))),
                "sender": r.sender,
                "subject": r.subject,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    if output_mode == "plain":
        for r in rows:
            disp_id = safe_str(r.external_id or r.id, defang=False)
            ver = safe_str((r.verdict or "unknown").upper(), defang=False)
            sc = int(round(float(r.risk_score or 0)))
            snd = safe_str(r.sender or "-", defang=defang)
            sub = safe_str(r.subject or "(no subject)", defang=defang)
            sys.stdout.write(f"{disp_id}\t{ver}\t{sc}\t{snd}\t{sub}\n")
        return 0

    if not rows:
        console.print(f"[{theme.get('text.muted')}]No investigations recorded yet. Run: sentinel analyze <file.eml>[/]")
        return 0

    g = get_glyphs()
    ell = "\u2026" if g.unicode_mode else "..."
    w = effective_width(console, min_width=60, max_width=100)
    show_sender = w >= 78
    sender_w = 20 if w >= 100 else 16
    fixed_w = 12 + 5 + 12 + 8 + (sender_w if show_sender else 0) + 10
    subj_w = max(14, w - fixed_w)

    table = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 1))
    table.add_column("Verdict", width=12, no_wrap=True)
    table.add_column("Score", width=5, justify="right", no_wrap=True)
    table.add_column("ID", width=12, no_wrap=True)
    table.add_column("When", width=8, no_wrap=True)
    if show_sender:
        table.add_column("Sender", width=sender_w, no_wrap=True, style=theme.get("text.secondary"))
    table.add_column("Subject", width=subj_w, no_wrap=True)

    for r in rows:
        sym, label, style = verdict_symbol_and_style(r.verdict or "UNKNOWN", theme=theme, glyphs=g)
        disp_id = safe_str(r.external_id or r.id, defang=False)[:12]
        sc = str(int(round(float(r.risk_score or 0))))
        when = _relative_time(r.created_at)
        subj = truncate_text(safe_str(r.subject or "(no subject)", defang=defang), subj_w, ellipsis=ell)
        if show_sender:
            snd = truncate_text(safe_str(r.sender or "-", defang=defang), sender_w, ellipsis=ell)
            table.add_row(f"[{style}]{sym} {label}[/]", sc, disp_id, when, snd, subj)
        else:
            table.add_row(f"[{style}]{sym} {label}[/]", sc, disp_id, when, subj)

    console.print(table)
    return 0
