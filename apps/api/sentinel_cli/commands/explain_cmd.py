"""explain command handler with sanitized narrative, stderr progress, and clean tables."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table

from sentinel_cli.ui.components.verdict_card import render_verdict_row
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.layout import effective_width, safe_truncated_markup
from sentinel_cli.ui.safe import safe_markup, safe_str
from sentinel_cli.ui.theme import ThemePalette


def run_explain(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    file_path: Optional[str] = None,
    inv_id: Optional[str] = None,
    top: int = 10,
    output_mode: str = "table",
    defang: bool = True,
) -> int:
    from app.brain.explainer import explain
    from app.core.config import settings
    from app.db.session import SessionLocal
    from app.models.investigation import Investigation
    from app.services.email_parser.parser import parse_email
    from sentinel_cli.db import ensure_cli_db

    g = get_glyphs()
    w = effective_width(console, min_width=60, max_width=100)

    if file_path:
        eml = Path(file_path).expanduser().resolve()
        if not eml.is_file():
            err_console.print(f"[{theme.get('error')}]{g.cross} File not found: {safe_markup(eml, defang=False)}[/]")
            return 1
        parsed = parse_email(eml.read_bytes(), max_mime_depth=settings.MAX_MIME_DEPTH)
        resolved_inv_id = None
    elif inv_id:
        ensure_cli_db()
        db = SessionLocal()
        try:
            inv = (
                db.query(Investigation)
                .filter((Investigation.id == inv_id) | (Investigation.external_id == inv_id.upper()))
                .first()
            )
            if not inv or not inv.artifacts or not inv.artifacts[0].file_path:
                err_console.print(
                    f"[{theme.get('error')}]{g.cross} Artifact file not found for investigation "
                    f"'{safe_markup(inv_id, defang=False)}'. Analyze with --file or ensure STORE_RAW_EMAIL is enabled.[/]"
                )
                return 1
            art_path = Path(inv.artifacts[0].file_path).resolve()
            if not art_path.is_file():
                err_console.print(
                    f"[{theme.get('error')}]{g.cross} Stored raw email file missing at "
                    f"{safe_markup(art_path, defang=False)}[/]"
                )
                return 1
            parsed = parse_email(art_path.read_bytes(), max_mime_depth=settings.MAX_MIME_DEPTH)
            resolved_inv_id = inv.id
        finally:
            db.close()
    else:
        err_console.print(f"[{theme.get('error')}]{g.cross} Provide --file <eml> or --inv <id> to explain.[/]")
        return 1

    err_console.print(f"[{theme.get('text.muted')}]{g.pointer} Running explainer...[/]")
    try:
        report = explain(parsed, investigation_id=resolved_inv_id, top_n=top)
    except ModuleNotFoundError as exc:
        err_console.print(
            f"[{theme.get('error')}]{g.cross} Missing dependency for explainer: {safe_markup(exc, defang=False)}[/]\n"
            f"[{theme.get('text.secondary')}]Why: Feature attribution requires the ML model package.[/]\n"
            f"[{theme.get('text.muted')}]Next: Install requirements.lock in a virtualenv and re-run 'sentinel explain'.[/]"
        )
        return 1

    if output_mode == "json":
        payload = {
            "verdict": report.verdict,
            "risk_score": report.risk_score,
            "confidence": report.confidence,
            "ml_label": report.ml_label,
            "ml_confidence": report.ml_confidence,
            "narrative": report.narrative,
            "top_features": [
                {
                    "name": f.name,
                    "value": f.value,
                    "importance": f.importance,
                    "direction": f.direction,
                    "description": f.description,
                }
                for f in report.top_features
            ],
            "raw_proba": report.raw_proba,
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    if output_mode == "plain":
        sys.stdout.write(
            f"{report.verdict}\t{report.risk_score}\t{report.ml_label}\t{safe_str(report.narrative, defang=defang)}\n"
        )
        return 0

    console.print(
        render_verdict_row(
            report.verdict,
            report.risk_score,
            confidence=str(report.confidence),
            width=w,
            theme=theme,
            glyphs=g,
        )
    )
    ml_lbl = safe_markup(report.ml_label, defang=False)
    console.print(f" [{theme.get('text.muted')}]ML Model:[/] {ml_lbl} ({report.ml_confidence:.0%})")
    console.print(f" [{theme.get('text.secondary')}]{safe_markup(report.narrative, defang=defang)}[/]\n")

    feat_tbl = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 1))
    feat_tbl.add_column("#", width=3, justify="right")
    feat_tbl.add_column("Feature", style=theme.get("accent"), width=26, no_wrap=True)
    feat_tbl.add_column("Val", width=7, justify="right")
    feat_tbl.add_column("Weight", width=8, justify="right")
    feat_tbl.add_column("Dir", width=8, no_wrap=True)
    feat_tbl.add_column("Reason", max_width=max(16, w - 58))

    for i, f in enumerate(report.top_features, 1):
        d_sym = f"{g.up} risk" if f.direction == "increases_risk" else (f"{g.down} safe" if f.direction == "decreases_risk" else "-")
        d_style = theme.get("error") if f.direction == "increases_risk" else (theme.get("ok") if f.direction == "decreases_risk" else theme.get("text.muted"))
        feat_tbl.add_row(
            str(i),
            safe_truncated_markup(f.name, 26, defang=False),
            f"{f.value:.2f}",
            f"{f.importance:.4f}",
            f"[{d_style}]{d_sym}[/]",
            safe_truncated_markup(f.description, max(16, w - 58), defang=defang),
        )
    console.print(feat_tbl)
    return 0
