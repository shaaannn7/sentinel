"""analyze and view command handlers using real deterministic + advisory orchestrator."""

from __future__ import annotations

import hashlib
import time
import uuid
from pathlib import Path
from typing import Optional

from rich.console import Console

from sentinel_cli.commands.report import (
    export_safe_html,
    render_investigation_report,
    verdict_exit_code,
)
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
    run_ai: bool = False,
    verbose: bool = False,
) -> int:
    path = Path(file_path).resolve()
    if not path.exists() or not path.is_file():
        err_console.print(
            f"[{theme.get('error')}]! Could not analyze '{file_path}': file not found. "
            "Check the path or pass a valid .eml file.[/]"
        )
        return 1

    contents = path.read_bytes()
    if not contents:
        err_console.print(
            f"[{theme.get('error')}]! Could not analyze '{path.name}': file is empty. "
            "Provide a non-empty RFC 822 .eml message.[/]"
        )
        return 1

    from app.core.config import settings
    from app.db.session import SessionLocal
    from app.db.tenant import ensure_default_organization
    from sentinel_cli.db import ensure_cli_db
    from app.models.tenant import DEFAULT_TENANT_ID
    from app.services.ai_investigation import run_investigation_ai
    from app.services.analysis.orchestrator import create_investigation_records
    from app.services.artifact_storage import LocalArtifactStorage
    from app.services.email_parser.parser import parse_email
    from app.services.threat_intel import ThreatIntelProvider

    if len(contents) > settings.MAX_UPLOAD_SIZE:
        err_console.print(
            f"[{theme.get('error')}]! File size {len(contents)} exceeds max {settings.MAX_UPLOAD_SIZE} bytes.[/]"
        )
        return 1

    t0 = time.perf_counter()
    animate = should_animate(no_animation=no_animation) and output_mode == "table" and not quiet
    is_quiet = quiet or output_mode != "table"

    ensure_cli_db()
    with PipelineProgress(err_console, theme=theme, animate=animate, quiet=is_quiet) as progress:
        progress.start("PARSE")
        parsed = parse_email(contents, max_mime_depth=settings.MAX_MIME_DEPTH)
        progress.finish("PARSE", path.name)

        if settings.STORE_RAW_EMAIL:
            stored_path, sha256, file_size = LocalArtifactStorage().store(
                path.name, contents, tenant_id=DEFAULT_TENANT_ID
            )
        else:
            stored_path = ""
            sha256 = hashlib.sha256(contents).hexdigest()
            file_size = len(contents)

        inv_id = str(uuid.uuid4())
        ext_id = f"INV-{inv_id[:8].upper()}"

        db = SessionLocal()
        try:
            ensure_default_organization(db)
            inv, _artifact = create_investigation_records(
                db,
                investigation_id=inv_id,
                external_id=ext_id,
                subject=parsed.subject or "(no subject)",
                sender=parsed.from_addr or "(unknown)",
                filename=path.name,
                file_path=stored_path,
                file_size=file_size,
                sha256=sha256,
                parsed=parsed,
                tenant_id=DEFAULT_TENANT_ID,
                progress_callback=progress.on_orchestrator_event,
            )

            provider = ThreatIntelProvider()
            for indicator in inv.indicators[: settings.MAX_INDICATORS]:
                if indicator.type == "IP":
                    res = provider.lookup_ip(indicator.normalized_value)
                elif indicator.type == "DOMAIN":
                    res = provider.lookup_domain(indicator.normalized_value)
                elif indicator.type == "URL":
                    res = provider.lookup_url(indicator.normalized_value)
                else:
                    continue
                indicator.threat_verdict = res.verdict
                indicator.reputation_score = res.confidence / 100.0

            if run_ai:
                run_investigation_ai(db, inv)

            db.commit()
            db.refresh(inv)
            # Touch lazy relationships inside active session before close
            _ = (inv.findings, inv.indicators, inv.auth_results, inv.hops, inv.ai_audits, inv.artifacts)
            for art in inv.artifacts:
                _ = art.attachments
            db.expunge_all()
        finally:
            db.close()

    elapsed = time.perf_counter() - t0
    _ = verbose
    render_investigation_report(
        inv,
        console,
        theme=theme,
        full=full,
        defang=defang,
        output_mode=output_mode,
        no_pager=no_pager,
        animate=animate,
        filename=path.name,
        size_bytes=file_size,
        elapsed_seconds=elapsed,
    )
    if export_path:
        export_safe_html(inv, export_path, defang=defang)
        if output_mode == "table" and not quiet:
            err_console.print(f"[{theme.get('ok')}]Exported HTML report to {export_path}[/]")
    return verdict_exit_code(getattr(inv, "verdict", "")) if exit_code_mode else 0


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
    from app.db.session import SessionLocal
    from app.models.investigation import Investigation
    from sentinel_cli.db import ensure_cli_db

    ensure_cli_db()
    db = SessionLocal()
    try:
        inv = (
            db.query(Investigation)
            .filter((Investigation.id == inv_id) | (Investigation.external_id == inv_id.upper()))
            .first()
        )
        if inv is None:
            err_console.print(
                f"[{theme.get('error')}]! Investigation not found: '{inv_id}'. "
                "Run 'sentinel list' to see recorded investigation IDs.[/]"
            )
            return 1
        _ = (inv.findings, inv.indicators, inv.auth_results, inv.hops, inv.ai_audits, inv.artifacts)
        for art in inv.artifacts:
            _ = art.attachments
        db.expunge_all()
    finally:
        db.close()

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
