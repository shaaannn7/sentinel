"""analyze and view command handlers."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from rich.console import Console

from sentinel_cli.commands.report import export_safe_html, render_investigation_report, verdict_exit_code
from sentinel_cli.ui.components.spinner import PipelineProgress
from sentinel_cli.ui.console import should_animate
from sentinel_cli.ui.theme import ThemePalette


def run_analyze(
    file_path: str,
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    full: bool = False,
    defang: bool = True,
    output_mode: str = "table",
    export_path: Optional[str] = None,
    exit_code_mode: bool = False,
    no_animation: bool = False,
    no_pager: bool = False,
    quiet: bool = False,
) -> int:
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        err_console.print(f"[{theme.get('error')}]! File not found: {path}[/]")
        return 1

    from app.db.session import SessionLocal, ensure_local_schema
    from app.db.tenant import ensure_default_organization
    from app.models.tenant import DEFAULT_TENANT_ID
    from app.services.analysis.orchestrator import create_investigation_records
    from app.services.artifact_storage import LocalArtifactStorage
    from app.services.email_parser import parse_email
    from app.services.threat_intel import ThreatIntelProvider

    raw_bytes = path.read_bytes()
    t0 = time.perf_counter()
    animate = should_animate(no_animation=no_animation) and output_mode == "table"
    progress = PipelineProgress(err_console, theme=theme, animate=animate, quiet=quiet or output_mode != "table")

    progress.start("parse")
    parsed = parse_email(raw_bytes, filename=path.name)
    progress.finish("parse", path.name)

    ensure_local_schema()
    db = SessionLocal()
    try:
        ensure_default_organization(db)
        progress.start("analyze")
        inv = create_investigation_records(
            db=db,
            parsed=parsed,
            raw_bytes=raw_bytes,
            filename=path.name,
            tenant_id=DEFAULT_TENANT_ID,
            storage=LocalArtifactStorage(),
            intel_provider=ThreatIntelProvider(),
        )
        progress.finish("analyze", getattr(inv, "verdict", ""))
        elapsed = time.perf_counter() - t0

        render_investigation_report(
            inv,
            console,
            theme=theme,
            full=full,
            defang=defang,
            output_mode=output_mode,
            no_pager=no_pager,
            filename=path.name,
            size_bytes=len(raw_bytes),
            elapsed_seconds=elapsed,
        )
        if export_path:
            export_safe_html(inv, export_path, defang=defang)
        return verdict_exit_code(getattr(inv, "verdict", "")) if exit_code_mode else 0
    finally:
        db.close()


def run_view(
    inv_id: str,
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    full: bool = True,
    defang: bool = True,
    output_mode: str = "table",
    export_path: Optional[str] = None,
    no_pager: bool = False,
) -> int:
    from app.db.session import SessionLocal, ensure_local_schema
    from app.models.investigation import Investigation

    ensure_local_schema()
    db = SessionLocal()
    try:
        inv = db.query(Investigation).filter(Investigation.id == inv_id).first()
        if inv is None:
            err_console.print(f"[{theme.get('error')}]! Investigation not found: {inv_id}[/]")
            return 1
        render_investigation_report(
            inv,
            console,
            theme=theme,
            full=full,
            defang=defang,
            output_mode=output_mode,
            no_pager=no_pager,
        )
        if export_path:
            export_safe_html(inv, export_path, defang=defang)
        return 0
    finally:
        db.close()
