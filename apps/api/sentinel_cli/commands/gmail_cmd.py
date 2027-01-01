"""CLI command handlers for `sentinel gmail connect | status | scan | disconnect`."""

from __future__ import annotations

import json
import sys
from typing import Iterable, Optional

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from app.integrations.gmail.client import (
    GmailClientError,
    GmailRateLimitError,
)
from app.integrations.gmail.config import (
    GMAIL_READONLY_SCOPE,
    GmailConfigError,
    mask_secret,
)
from app.integrations.gmail.oauth import (
    GmailOAuthError,
    GmailTokenRevokedError,
    fetch_gmail_profile,
    get_valid_access_token,
    resolve_gmail_endpoints,
    revoke_token,
    run_oauth_connect,
)
from app.integrations.gmail.scan import (
    GmailScanConfigError,
    GmailScanError,
    GmailScanOptions,
    GmailScanReport,
    cleanup_gmail_account_db,
    get_gmail_account_stats,
    run_gmail_scan as execute_gmail_scan,
    upsert_gmail_account,
)
from app.integrations.gmail.token_store import GmailTokenStore, GmailTokenStoreError
from sentinel_cli.commands.report import verdict_exit_code
from sentinel_cli.ui.components.verdict_card import verdict_symbol_and_style
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.layout import truncate_text
from sentinel_cli.ui.safe import safe_markup, safe_str
from sentinel_cli.ui.theme import ThemePalette


def _format_untrusted_markup(
    value: Optional[str],
    *,
    max_len: Optional[int] = None,
    defang: bool = True,
) -> str:
    """Strip control sequences and defang BEFORE truncating, then Rich-escape last."""
    cleaned = safe_str(value or "", defang=defang)
    if max_len is not None:
        cleaned = truncate_text(cleaned, max_len)
    return rich_escape(cleaned)


def _rank_scan_item(item) -> tuple[int, float]:
    """Order findings highest-severity first (malicious -> suspicious -> benign)."""
    v = (item.verdict or "unknown").strip().lower()
    if v in ("malicious", "phishing"):
        tier = 0
    elif v == "suspicious":
        tier = 1
    elif v == "benign":
        tier = 2
    else:
        tier = 3
    return (tier, -float(item.risk_score or 0.0))


def _print_consent_notice(err_console: Console, *, theme: ThemePalette) -> None:
    body = Text()
    body.append("SENTINEL will request STRICTLY READ-ONLY Gmail access:\n", style=f"bold {theme.get('text.primary')}")
    body.append(f"  - Scope: {GMAIL_READONLY_SCOPE}\n", style=theme.get("accent"))
    body.append(
        "  - Messages are analyzed locally; SENTINEL never modifies, deletes, labels, or sends mail.\n",
        style=theme.get("text.secondary"),
    )
    body.append(
        "  - No mail content leaves your machine unless you opt in to external AI/TI providers.\n",
        style=theme.get("text.secondary"),
    )
    body.append(
        "  - Authorize only your own mailbox or one you are authorized to investigate.\n",
        style=theme.get("warn"),
    )
    body.append("  - Revoke anytime with: sentinel gmail disconnect", style=theme.get("text.muted"))
    err_console.print(Panel(body, border_style=theme.get("border.subtle"), title="Gmail OAuth Consent"))


def _sync_account_on_connect(email: str, granted_scope: str) -> None:
    from app.db.session import SessionLocal
    from app.db.tenant import ensure_default_organization
    from sentinel_cli.db import ensure_cli_db

    ensure_cli_db()
    db = SessionLocal()
    try:
        ensure_default_organization(db)
        upsert_gmail_account(db, email=email, granted_scope=granted_scope)
        db.commit()
    finally:
        db.close()


def run_gmail_connect(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    no_browser: bool = False,
    timeout_seconds: float = 120.0,
    output_mode: str = "table",
) -> int:
    g = get_glyphs()
    if output_mode == "table":
        _print_consent_notice(err_console, theme=theme)

    def _show_url(auth_url: str) -> None:
        if no_browser:
            if output_mode == "json":
                sys.stderr.write(f"Open authorization URL: {auth_url}\n")
                sys.stderr.flush()
            else:
                err_console.print(f"\n [{theme.get('accent')}]Open this URL in your browser to authorize:[/]")
                sys.stderr.write(f"{auth_url}\n\n")
                sys.stderr.flush()
        elif output_mode == "table":
            err_console.print(f" [{theme.get('text.muted')}]Opening browser for Google OAuth consent...[/]")

    def _browser_fallback(auth_url: str) -> None:
        if output_mode == "json":
            sys.stderr.write(f"Open authorization URL: {auth_url}\n")
        else:
            err_console.print(
                f" [{theme.get('warn')}]{g.bang} Could not open browser automatically. Open this URL:[/]"
            )
            sys.stderr.write(f"{auth_url}\n\n")
        sys.stderr.flush()

    store = GmailTokenStore()
    try:
        creds, backend_used, show_fallback_notice = run_oauth_connect(
            store=store,
            no_browser=no_browser,
            timeout_seconds=timeout_seconds,
            on_authorize_url=_show_url,
            on_browser_failed=_browser_fallback,
        )
        _sync_account_on_connect(creds.email, creds.granted_scope)
    except GmailConfigError as exc:
        err_console.print(f"[{theme.get('error')}]{g.cross} {safe_markup(exc, defang=False)}[/]")
        err_console.print(
            f"[{theme.get('text.muted')}]Setup guide: docs/integrations/gmail.md (Google Cloud Desktop OAuth setup).[/]"
        )
        return 1
    except (GmailOAuthError, GmailTokenStoreError) as exc:
        err_console.print(
            f"[{theme.get('error')}]{g.cross} Gmail connection failed: {safe_markup(exc, defang=False)}[/]"
        )
        return 1

    notice_text: Optional[str] = None
    if show_fallback_notice:
        notice_text = f"OS keyring unavailable; refresh token saved in 0600 file: {store.tokens_path}"
        if output_mode != "json":
            err_console.print(f"[{theme.get('warn')}]{g.bang} {safe_markup(notice_text, defang=False)}[/]")

    payload = {
        "connected": True,
        "email": creds.email,
        "scope": creds.granted_scope,
        "backend": backend_used,
        "token_suffix": mask_secret(creds.refresh_token),
        "notice": notice_text,
    }
    if output_mode == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0
    if output_mode == "plain":
        sys.stdout.write(f"connected\t{creds.email}\t{backend_used}\t{payload['token_suffix']}\n")
        return 0

    console.print(
        f" [{theme.get('ok')}]{g.check}[/] Connected Gmail account "
        f"[bold {theme.get('text.primary')}]{safe_markup(creds.email, defang=False)}[/] "
        f"([{theme.get('text.muted')}]store={backend_used}, token={payload['token_suffix']}[/])"
    )
    return 0


def run_gmail_status(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    check_live: bool = False,
    output_mode: str = "table",
) -> int:
    g = get_glyphs()
    store = GmailTokenStore()
    try:
        summary = store.status()
    except GmailTokenStoreError as exc:
        err_console.print(f"[{theme.get('error')}]{g.cross} {safe_markup(exc, defang=False)}[/]")
        return 1

    from app.db.session import SessionLocal
    from sentinel_cli.db import ensure_cli_db

    ensure_cli_db()
    db = SessionLocal()
    try:
        db_stats = get_gmail_account_stats(db, email=summary.email)
    finally:
        db.close()

    token_valid: Optional[bool] = None
    live_error: Optional[str] = None
    if summary.connected and check_live:
        try:
            endpoints = resolve_gmail_endpoints()
            creds = get_valid_access_token(store, endpoints=endpoints)
            fetch_gmail_profile(access_token=creds.access_token or "", endpoints=endpoints)
            token_valid = True
        except Exception as exc:
            token_valid = False
            live_error = safe_str(exc, defang=False)

    last_scan_iso = db_stats.last_scan_at.isoformat() if db_stats.last_scan_at else None
    payload = {
        "connected": summary.connected,
        "email": summary.email,
        "scope": summary.granted_scope,
        "backend": summary.backend,
        "token_suffix": summary.token_suffix,
        "token_expires_at": summary.token_expires_at,
        "file_mode": summary.file_mode_octal,
        "history_id": db_stats.history_id,
        "last_scan_at": last_scan_iso,
        "scanned_count": db_stats.scanned_count,
        "token_valid": token_valid,
        "error": live_error,
    }
    if output_mode == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0 if (not check_live or token_valid is not False) else 1
    if output_mode == "plain":
        state = "connected" if summary.connected else "disconnected"
        sys.stdout.write(
            f"{state}\t{summary.email or '-'}\t{summary.backend}\t"
            f"{summary.token_suffix}\tscanned={db_stats.scanned_count}\n"
        )
        return 0 if (not check_live or token_valid is not False) else 1

    if not summary.connected:
        console.print(
            f" [{theme.get('warn')}]{g.bang} No Gmail account connected.[/] Run: sentinel gmail connect"
        )
        return 0

    tbl = Table(box=None, show_header=False, padding=(0, 2))
    tbl.add_column("Field", style=theme.get("text.muted"), width=18, no_wrap=True)
    tbl.add_column("Value", style=theme.get("text.primary"))
    tbl.add_row("Account", safe_markup(summary.email, defang=False))
    tbl.add_row("Scope", safe_markup(summary.granted_scope, defang=False))
    tbl.add_row("Store Backend", f"{summary.backend} ({summary.file_mode_octal or 'keyring'})")
    tbl.add_row("Refresh Token", summary.token_suffix)
    if summary.token_expires_at:
        tbl.add_row("Access Expires", summary.token_expires_at)
    tbl.add_row("History Cursor", safe_markup(db_stats.history_id or "(none)", defang=False))
    tbl.add_row("Last Scan", last_scan_iso or "(never)")
    tbl.add_row("Scanned Emails", str(db_stats.scanned_count))
    if token_valid is True:
        tbl.add_row("Live Validity", f"[{theme.get('ok')}]{g.check} valid[/]")
    elif token_valid is False:
        tbl.add_row("Live Validity", f"[{theme.get('error')}]{g.cross} {safe_markup(live_error, defang=False)}[/]")
    console.print(tbl)
    return 1 if token_valid is False else 0


def _compute_scan_verdict_counts(report: GmailScanReport) -> dict[str, int]:
    counts = {"malicious": 0, "suspicious": 0, "benign": 0, "unknown": 0}
    for item in report.items:
        if item.status not in ("analyzed", "skipped_duplicate"):
            continue
        v = (item.verdict or "unknown").strip().lower()
        if v in ("malicious", "phishing"):
            counts["malicious"] += 1
        elif v == "suspicious":
            counts["suspicious"] += 1
        elif v == "benign":
            counts["benign"] += 1
        else:
            counts["unknown"] += 1
    return counts


def _highest_scan_exit_code(report: GmailScanReport) -> int:
    highest = 0
    for item in report.items:
        if item.status not in ("analyzed", "skipped_duplicate"):
            continue
        code = verdict_exit_code(item.verdict or "")
        if code > highest:
            highest = code
    return highest


def run_gmail_scan(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    query: Optional[str] = None,
    labels: Optional[Iterable[str]] = None,
    spam: bool = False,
    limit: int = 50,
    since: Optional[str] = None,
    incremental: bool = True,
    dry_run: bool = False,
    only_threats: bool = False,
    force: bool = False,
    run_ai: bool = False,
    exit_code_mode: bool = False,
    defang: bool = True,
    quiet: bool = False,
    output_mode: str = "table",
) -> int:
    from app.db.session import SessionLocal
    from app.db.tenant import ensure_default_organization
    from sentinel_cli.db import ensure_cli_db

    g = get_glyphs()
    options = GmailScanOptions(
        query=query,
        labels=tuple(labels or ()),
        include_spam=spam,
        limit=limit,
        since=since,
        incremental=incremental,
        dry_run=dry_run,
        only_threats=only_threats,
        force=force,
        run_ai=run_ai,
    )

    ensure_cli_db()
    db = SessionLocal()
    try:
        ensure_default_organization(db)
        _stage_names = {
            "metadata": "Checking message metadata",
            "fetch": "Fetching raw RFC 822 messages",
            "analyze": "Analyzing messages locally",
        }
        last_stage: dict[str, str] = {"label": ""}

        def _on_progress(stage: str, current: int, total: int) -> None:
            if output_mode == "table" and not quiet and (current == total or current == 1 or current % 5 == 0):
                label = _stage_names.get(stage, stage)
                msg = f"{label}: {current}/{total}"
                if msg != last_stage["label"]:
                    last_stage["label"] = msg
                    err_console.print(f" [{theme.get('text.muted')}]{safe_markup(msg, defang=False)}[/]")

        report = execute_gmail_scan(
            db,
            options=options,
            progress_cb=_on_progress,
        )
    except (
        GmailScanConfigError,
        GmailScanError,
        GmailTokenStoreError,
        GmailTokenRevokedError,
        GmailRateLimitError,
        GmailClientError,
        GmailOAuthError,
        GmailConfigError,
    ) as exc:
        err_console.print(f"[{theme.get('error')}]{g.cross} Gmail scan failed: {safe_markup(exc, defang=False)}[/]")
        return 1
    finally:
        db.close()

    verdict_counts = _compute_scan_verdict_counts(report)
    displayed_items = [
        item
        for item in report.items
        if not only_threats or (item.verdict or "").strip().lower() in ("malicious", "phishing", "suspicious")
    ]

    if output_mode == "json":
        payload = {
            "account": report.account_email,
            "sync_mode": report.sync_mode,
            "history_fallback_reason": report.history_fallback_reason,
            "cursor_advanced": report.cursor_advanced,
            "resumable_pending": report.resumable_pending,
            "truncated_by_limit": report.truncated_by_limit,
            "query": report.query_used,
            "labels": list(report.label_ids_used),
            "include_spam_trash": report.include_spam_trash,
            "dry_run": report.dry_run,
            "elapsed_seconds": round(report.elapsed_seconds, 3),
            "counts": {
                "candidates": report.candidate_count,
                "analyzed": report.analyzed_count,
                "skipped_duplicate": report.skipped_duplicate_count,
                "failed": report.failed_count,
                "transient_failed": report.transient_failed_count,
            },
            "verdict_counts": verdict_counts,
            "bytes_fetched": report.bytes_fetched,
            "history_id_before": report.history_id_before,
            "history_id_after": report.history_id_after,
            "third_party_ai_sent": report.third_party_ai_sent,
            "third_party_ti_provider": report.third_party_ti_provider,
            "items": [
                {
                    "message_id": item.message_id,
                    "thread_id": item.thread_id,
                    "status": item.status,
                    "retryable": item.retryable,
                    "investigation_id": item.investigation_id,
                    "external_id": item.external_id,
                    "subject": safe_str(item.subject, defang=defang) if item.subject else None,
                    "sender": safe_str(item.sender, defang=defang) if item.sender else None,
                    "verdict": item.verdict,
                    "risk_score": item.risk_score,
                    "confidence_level": item.confidence_level,
                    "top_findings": [safe_str(t, defang=defang) for t in item.top_findings],
                    "size_bytes": item.size_bytes,
                    "label_ids": list(item.label_ids),
                    "internal_date": item.internal_date,
                    "snippet": safe_str(item.snippet, defang=defang) if item.snippet else "",
                    "error": safe_str(item.error, defang=False) if item.error else None,
                }
                for item in displayed_items
            ],
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return _highest_scan_exit_code(report) if exit_code_mode else 0

    if output_mode == "plain":
        for item in displayed_items:
            subj = safe_str(item.subject or item.snippet or "-", defang=defang)
            sndr = safe_str(item.sender or "-", defang=defang)
            score_txt = f"{item.risk_score:.0f}" if item.risk_score is not None else "-"
            sys.stdout.write(
                f"{item.external_id or item.message_id}\t{item.status}\t"
                f"{item.verdict or '-'}\t{score_txt}\t{sndr}\t{subj}\n"
            )
        return _highest_scan_exit_code(report) if exit_code_mode else 0

    # Rich table output
    mode_tag = "DRY-RUN" if report.dry_run else "SCANNED"
    sync_tag = "incremental" if report.sync_mode == "incremental_history" else report.sync_mode
    console.print(
        f"\n [bold {theme.get('text.primary')}]Gmail {mode_tag}[/] · "
        f"[{theme.get('accent')}]{safe_markup(report.account_email, defang=False)}[/] "
        f"[{theme.get('text.muted')}]({sync_tag})[/] · "
        f"{report.candidate_count} candidate(s), {report.analyzed_count} analyzed, "
        f"{report.skipped_duplicate_count} skipped, {report.failed_count} failed "
        f"({report.elapsed_seconds:.2f}s)"
    )

    if report.history_fallback_reason:
        err_console.print(
            f" [{theme.get('warn')}]{g.bang} {safe_markup(report.history_fallback_reason, defang=False)}[/]"
        )

    if report.resumable_pending:
        err_console.print(
            f" [{theme.get('warn')}]{g.bang} Scan stopped with pending items; "
            "history cursor held so rerunning `sentinel gmail scan` resumes safely.[/]"
        )

    local_ti_modes = {"mock", "not_configured", "offline_blocklist", "none", ""}
    if report.third_party_ai_sent or report.third_party_ti_provider.lower() not in local_ti_modes:
        console.print(
            f" [{theme.get('warn')}]{g.bang} External enrichment active: extracted evidence/indicators sent "
            f"(TI={safe_markup(report.third_party_ti_provider, defang=False)}, "
            f"AI_sent={report.third_party_ai_sent}).[/]"
        )
    elif options.run_ai:
        console.print(
            f" [{theme.get('text.muted')}]AI enrichment ran with mock provider; no message data left this machine.[/]"
        )

    if not report.dry_run:
        console.print(
            f" [{theme.get('verdict.malicious')}]{g.up} MALICIOUS {verdict_counts['malicious']}[/]   "
            f"[{theme.get('verdict.suspicious')}]{g.bullet} SUSPICIOUS {verdict_counts['suspicious']}[/]   "
            f"[{theme.get('verdict.benign')}]{g.check} BENIGN {verdict_counts['benign']}[/]\n"
        )

    if not displayed_items:
        empty_msg = "No threats detected in scanned messages." if only_threats else "No matching messages to display."
        console.print(f" [{theme.get('text.muted')}]{empty_msg}[/]")
    elif report.dry_run:
        tbl = Table(box=None, padding=(0, 2))
        tbl.add_column("Message ID", style=theme.get("text.muted"), no_wrap=True)
        tbl.add_column("Plan", no_wrap=True)
        tbl.add_column("Size", justify="right", no_wrap=True)
        tbl.add_column("Labels", style=theme.get("text.muted"))
        tbl.add_column("Snippet")
        for item in displayed_items:
            tbl.add_row(
                _format_untrusted_markup(item.message_id, defang=False),
                item.status.replace("dry_run_", ""),
                str(item.size_bytes or 0),
                _format_untrusted_markup(",".join(item.label_ids), defang=False),
                _format_untrusted_markup(item.snippet, max_len=60, defang=defang),
            )
        console.print(tbl)
    else:
        finding_items = sorted(
            [item for item in displayed_items if item.status != "failed"],
            key=_rank_scan_item,
        )
        failed_items = [item for item in displayed_items if item.status == "failed"]

        if finding_items:
            heading = "Threat findings" if only_threats else "Findings"
            console.print(f" [bold {theme.get('text.primary')}]{heading}[/]")
            for item in finding_items:
                sym, label, style = verdict_symbol_and_style(item.verdict or "unknown", theme=theme, glyphs=g)
                score_val = f"{item.risk_score or 0.0:3.0f}"
                subj_safe = _format_untrusted_markup(item.subject or "(no subject)", max_len=84, defang=defang)
                sndr_safe = _format_untrusted_markup(item.sender or "(unknown)", max_len=42, defang=defang)
                dup_note = " [dim](cached)[/]" if item.status == "skipped_duplicate" else ""
                ext_safe = safe_markup(item.external_id, defang=False)
                console.print(
                    f"   [{style}]{sym} {score_val} {label:<10}[/]  {subj_safe}   "
                    f"[{theme.get('text.muted')}]{sndr_safe} ({ext_safe})[/]{dup_note}"
                )
                if item.top_findings:
                    reasons = " · ".join(
                        _format_untrusted_markup(t, defang=defang) for t in item.top_findings[:4]
                    )
                    console.print(f"         [{theme.get('text.muted')}]{reasons}[/]")

        if failed_items:
            console.print(f"\n [bold {theme.get('error')}]Failed items ({len(failed_items)})[/]")
            for item in failed_items:
                tag = "retryable" if item.retryable else "skipped"
                err_safe = _format_untrusted_markup(item.error or "Unknown error", max_len=110, defang=False)
                console.print(
                    f"   [{theme.get('error')}]{g.cross} {_format_untrusted_markup(item.message_id, defang=False)} "
                    f"({tag})[/]  {err_safe}"
                )

        if finding_items and finding_items[0].external_id:
            top_ext = safe_markup(finding_items[0].external_id, defang=False)
            console.print(
                f"\n [{theme.get('text.muted')}]{g.pointer} sentinel view {top_ext}    "
                f"{g.pointer} sentinel gmail scan --only-threats --json[/]"
            )

    return _highest_scan_exit_code(report) if exit_code_mode else 0


def run_gmail_disconnect(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    purge: bool = False,
    output_mode: str = "table",
) -> int:
    g = get_glyphs()
    store = GmailTokenStore()
    creds = None
    try:
        creds = store.load()
    except GmailTokenStoreError as exc:
        err_console.print(
            f"[{theme.get('warn')}]{g.bang} {safe_markup(exc, defang=False)}; clearing local credentials.[/]"
        )

    revoked_remote = False
    revoke_warning: Optional[str] = None
    if creds is not None:
        try:
            endpoints = resolve_gmail_endpoints()
            revoked_remote = revoke_token(token=creds.refresh_token, endpoints=endpoints)
        except Exception as exc:
            revoke_warning = safe_str(exc, defang=False)

    removed_email = store.delete(creds.email if creds else None)
    purged_investigations = 0
    if removed_email:
        from app.db.session import SessionLocal
        from sentinel_cli.db import ensure_cli_db

        ensure_cli_db()
        db = SessionLocal()
        try:
            purged_investigations = cleanup_gmail_account_db(
                db,
                email=removed_email,
                purge_investigations=purge,
            )
            db.commit()
        finally:
            db.close()

    payload = {
        "disconnected": True,
        "email": removed_email,
        "remote_revoked": revoked_remote,
        "purge_requested": purge,
        "purged_investigations": purged_investigations,
        "warning": revoke_warning,
    }
    if output_mode == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0
    if output_mode == "plain":
        sys.stdout.write(f"disconnected\t{removed_email or '-'}\trevoked={revoked_remote}\n")
        return 0

    if revoke_warning:
        err_console.print(
            f"[{theme.get('warn')}]{g.bang} Remote revocation skipped/failed: "
            f"{safe_markup(revoke_warning, defang=False)}[/]"
        )
    if removed_email:
        kept_note = (
            f"Purged {purged_investigations} linked investigation(s)."
            if purge
            else "Existing local investigations were kept."
        )
        console.print(
            f" [{theme.get('ok')}]{g.check}[/] Disconnected [bold]{safe_markup(removed_email, defang=False)}[/] "
            f"(remote_revoked={revoked_remote}). {kept_note}"
        )
    else:
        console.print(f" [{theme.get('text.muted')}]No stored Gmail credentials to remove.[/]")
    return 0
