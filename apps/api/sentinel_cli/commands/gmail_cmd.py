"""CLI command handlers for `sentinel gmail connect | status | disconnect`."""

from __future__ import annotations

import json
import sys
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from app.integrations.gmail.config import (
    GMAIL_READONLY_SCOPE,
    GmailConfigError,
    mask_secret,
)
from app.integrations.gmail.oauth import (
    GmailOAuthError,
    fetch_gmail_profile,
    get_valid_access_token,
    resolve_gmail_endpoints,
    revoke_token,
    run_oauth_connect,
)
from app.integrations.gmail.token_store import GmailTokenStore, GmailTokenStoreError
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.safe import safe_str
from sentinel_cli.ui.theme import ThemePalette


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
            err_console.print(f" [{theme.get('warn')}]{g.bang} Could not open browser automatically. Open this URL:[/]")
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
    except GmailConfigError as exc:
        err_console.print(f"[{theme.get('error')}]{g.cross} {safe_str(exc, defang=False)}[/]")
        err_console.print(
            f"[{theme.get('text.muted')}]Setup guide: docs/integrations/gmail.md (Google Cloud Desktop OAuth setup).[/]"
        )
        return 1
    except (GmailOAuthError, GmailTokenStoreError) as exc:
        err_console.print(f"[{theme.get('error')}]{g.cross} Gmail connection failed: {safe_str(exc, defang=False)}[/]")
        return 1

    notice_text: Optional[str] = None
    if show_fallback_notice:
        notice_text = f"OS keyring unavailable; refresh token saved in 0600 file: {store.tokens_path}"
        if output_mode != "json":
            err_console.print(f"[{theme.get('warn')}]{g.bang} {notice_text}[/]")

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
        f"[bold {theme.get('text.primary')}]{safe_str(creds.email, defang=False)}[/] "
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
        err_console.print(f"[{theme.get('error')}]{g.cross} {safe_str(exc, defang=False)}[/]")
        return 1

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

    payload = {
        "connected": summary.connected,
        "email": summary.email,
        "scope": summary.granted_scope,
        "backend": summary.backend,
        "token_suffix": summary.token_suffix,
        "token_expires_at": summary.token_expires_at,
        "file_mode": summary.file_mode_octal,
        "token_valid": token_valid,
        "error": live_error,
    }
    if output_mode == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0 if (not check_live or token_valid is not False) else 1
    if output_mode == "plain":
        state = "connected" if summary.connected else "disconnected"
        sys.stdout.write(f"{state}\t{summary.email or '-'}\t{summary.backend}\t{summary.token_suffix}\n")
        return 0 if (not check_live or token_valid is not False) else 1

    if not summary.connected:
        console.print(
            f" [{theme.get('warn')}]{g.bang} No Gmail account connected.[/] Run: sentinel gmail connect"
        )
        return 0

    tbl = Table(box=None, show_header=False, padding=(0, 2))
    tbl.add_column("Field", style=theme.get("text.muted"), width=18, no_wrap=True)
    tbl.add_column("Value", style=theme.get("text.primary"))
    tbl.add_row("Account", safe_str(summary.email, defang=False))
    tbl.add_row("Scope", safe_str(summary.granted_scope, defang=False))
    tbl.add_row("Store Backend", f"{summary.backend} ({summary.file_mode_octal or 'keyring'})")
    tbl.add_row("Refresh Token", summary.token_suffix)
    if summary.token_expires_at:
        tbl.add_row("Access Expires", summary.token_expires_at)
    if token_valid is True:
        tbl.add_row("Live Validity", f"[{theme.get('ok')}]{g.check} valid[/]")
    elif token_valid is False:
        tbl.add_row("Live Validity", f"[{theme.get('error')}]{g.cross} {live_error}[/]")
    console.print(tbl)
    return 1 if token_valid is False else 0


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
            f"[{theme.get('warn')}]{g.bang} {safe_str(exc, defang=False)}; clearing local credentials.[/]"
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
    payload = {
        "disconnected": True,
        "email": removed_email,
        "remote_revoked": revoked_remote,
        "purge_requested": purge,
        "warning": revoke_warning,
    }
    if output_mode == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0
    if output_mode == "plain":
        sys.stdout.write(f"disconnected\t{removed_email or '-'}\trevoked={revoked_remote}\n")
        return 0

    if revoke_warning:
        err_console.print(f"[{theme.get('warn')}]{g.bang} Remote revocation skipped/failed: {revoke_warning}[/]")
    if removed_email:
        console.print(
            f" [{theme.get('ok')}]{g.check}[/] Disconnected [bold]{safe_str(removed_email, defang=False)}[/] "
            f"(remote_revoked={revoked_remote}). Existing local investigations were kept."
        )
    else:
        console.print(f" [{theme.get('text.muted')}]No stored Gmail credentials to remove.[/]")
    return 0
