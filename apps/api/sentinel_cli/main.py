"""Lazy CLI entrypoint for SENTINEL."""

from __future__ import annotations

import argparse
import difflib
import os
import sys
import traceback
from typing import List, NoReturn, Optional

from sentinel_cli import TAGLINE, __version__
from sentinel_cli.config import load_config
from sentinel_cli.ui.console import create_consoles, terminal_session
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.theme import get_theme

KNOWN_COMMANDS = (
    "analyze",
    "list",
    "status",
    "dashboard",
    "view",
    "themes",
    "config",
    "interactive",
    "serve",
    "inbox",
    "brain",
    "explain",
    "watch",
    "doctor",
    "completion",
    "tui",
    "gmail",
)

KNOWN_FLAGS = (
    "--help",
    "--version",
    "--theme",
    "--border",
    "--no-banner",
    "--color",
    "--no-animation",
    "--reduced-motion",
    "--no-pager",
    "--raw",
    "--no-defang",
    "--defang",
    "--quiet",
    "--verbose",
    "--debug",
    "--json",
    "--output",
    "--full",
    "--export",
    "--exit-code",
    "--ai",
    "--no-browser",
    "--timeout",
    "--check",
    "--purge",
    "--query",
    "--label",
    "--spam",
    "--limit",
    "--since",
    "--incremental",
    "--no-incremental",
    "--dry-run",
    "--only-threats",
    "--force",
)


class SentinelArgumentParser(argparse.ArgumentParser):
    """ArgumentParser emitting structured stderr errors with 'did you mean' suggestions."""

    def error(self, message: str) -> NoReturn:
        suggestion = ""
        if "unrecognized arguments:" in message:
            bad = message.split("unrecognized arguments:", 1)[1].strip().split()[0]
            close = difflib.get_close_matches(bad, KNOWN_FLAGS, n=1, cutoff=0.5)
            if close:
                suggestion = f" Did you mean '{close[0]}'?"
        print(
            f"x Error: {message}{suggestion}\n"
            "  Why: One or more arguments were invalid or missing.\n"
            "  Next: Run 'sentinel --help' to inspect valid commands and flags.",
            file=sys.stderr,
        )
        raise SystemExit(2)


def _select_help_formatter():
    from sentinel_cli.ui.console import detect_color_system

    if detect_color_system("auto") is not None:
        try:
            from rich_argparse import RichHelpFormatter

            RichHelpFormatter.styles["argparse.groups"] = "bold cyan"
            RichHelpFormatter.styles["argparse.args"] = "bold"
            return RichHelpFormatter
        except Exception:
            pass
    return argparse.RawDescriptionHelpFormatter


def build_parser() -> SentinelArgumentParser:
    fmt = _select_help_formatter()
    parser = SentinelArgumentParser(
        prog="sentinel",
        description=f"SENTINEL v{__version__} - {TAGLINE}",
        formatter_class=fmt,
        epilog=(
            "Examples:\n"
            "  sentinel analyze email.eml\n"
            "  sentinel analyze email.eml --full --exit-code\n"
            "  sentinel gmail connect && sentinel gmail scan --only-threats\n"
            "  sentinel gmail status && sentinel gmail disconnect\n"
            "  sentinel list -n 10 --output plain\n"
            "  sentinel doctor\n\n"
            "Exit codes (with --exit-code on analyze or gmail scan):\n"
            "  0  completed, benign\n"
            "  1  error\n"
            "  2  completed, suspicious\n"
            "  3  completed, malicious"
        ),
    )
    parser.add_argument("--version", action="version", version=f"sentinel {__version__}")
    parser.add_argument("--theme", help="Theme: default, light, high-contrast, mono, neon")
    parser.add_argument("--border", help="Border style: rounded, heavy, double, minimal, ascii, none")
    parser.add_argument("--no-banner", action="store_true", help="Suppress startup banner")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="Color mode")
    parser.add_argument(
        "--no-animation",
        "--reduced-motion",
        dest="no_animation",
        action="store_true",
        help="Disable animations",
    )
    parser.add_argument("--no-pager", action="store_true", help="Disable pager for long output")
    parser.add_argument(
        "--raw",
        "--no-defang",
        dest="no_defang",
        action="store_true",
        help="Show raw URLs/IPs without defanging",
    )
    parser.add_argument("--defang", dest="no_defang", action="store_false", help="Defang URLs and IPs (default)")
    parser.add_argument("-q", "--quiet", action="store_true", help="Minimal output")
    parser.add_argument("--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--debug", action="store_true", help="Show tracebacks on error")

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_analyze = sub.add_parser("analyze", help="Analyze an .eml file")
    p_analyze.add_argument("file", help="Path to .eml file")
    p_analyze.add_argument("--ai", action="store_true", help="Run AI multi-agent enrichment")
    p_analyze.add_argument("--json", action="store_true", help="Output JSON")
    p_analyze.add_argument("--output", choices=("table", "json", "plain"), default="table")
    p_analyze.add_argument("--full", action="store_true", help="Show full forensic detail")
    p_analyze.add_argument("--export", help="Export safe HTML report")
    p_analyze.add_argument("--exit-code", action="store_true", help="Return verdict-based exit code (0/2/3)")

    p_list = sub.add_parser("list", help="List recent investigations")
    p_list.add_argument("-n", "--limit", type=int, default=20, help="Number of records")
    p_list.add_argument("-v", "--verdict", help="Filter by verdict")
    p_list.add_argument("-s", "--status", help="Filter by status")
    p_list.add_argument("--json", action="store_true")
    p_list.add_argument("--output", choices=("table", "json", "plain"), default="table")

    p_view = sub.add_parser("view", help="View a stored investigation")
    p_view.add_argument("id", help="Investigation ID or external ID")
    p_view.add_argument("--json", action="store_true")
    p_view.add_argument("--output", choices=("table", "json", "plain"), default="table")
    p_view.add_argument("--full", action="store_true", default=True)
    p_view.add_argument("--export", help="Export safe HTML report")

    for st_cmd in ("status", "dashboard"):
        p_st = sub.add_parser(st_cmd, help="Show system status and posture")
        p_st.add_argument("--animate", action="store_true", help="Accepted for backward compatibility")
        p_st.add_argument("--json", action="store_true")
        p_st.add_argument("--output", choices=("table", "json", "plain"), default="table")

    p_th = sub.add_parser("themes", help="List available themes")
    p_th.add_argument("--json", action="store_true")
    p_th.add_argument("--output", choices=("table", "json", "plain"), default="table")

    sub.add_parser("interactive", help="Launch interactive shell")
    sub.add_parser("doctor", help="Check environment, DB, providers, and terminal")
    sub.add_parser("tui", help="Launch full-screen Textual TUI (optional extra)")

    p_comp = sub.add_parser("completion", help="Print shell completion script")
    p_comp.add_argument("shell", choices=("bash", "zsh", "fish"))

    p_cfg = sub.add_parser("config", help="Manage CLI configuration")
    p_cfg.add_argument("action", nargs="?", default="list", choices=("list", "show", "set", "reset"))
    p_cfg.add_argument("key", nargs="?")
    p_cfg.add_argument("value", nargs="?")
    p_cfg.add_argument("--json", action="store_true")
    p_cfg.add_argument("--output", choices=("table", "json", "plain"), default="table")

    p_serve = sub.add_parser("serve", help="Start FastAPI server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--reload", action="store_true")

    p_watch = sub.add_parser("watch", help="Watch a directory for .eml files")
    p_watch.add_argument("folder", help="Directory path to watch")
    p_watch.add_argument("--alert-only", dest="alert_only", default=None)
    p_watch.add_argument("--recursive", "-r", action="store_true")
    p_watch.add_argument("--sound", "-s", action="store_true")

    p_brain = sub.add_parser("brain", help="Manage ML brain")
    p_brain.add_argument("action", nargs="?", default="status", choices=("status", "train", "retrain", "download"))
    p_brain.add_argument("--json", action="store_true")
    p_brain.add_argument("--output", choices=("table", "json", "plain"), default="table")
    p_brain.add_argument("extra", nargs="*")

    p_explain = sub.add_parser("explain", help="Explain an investigation or .eml file")
    p_explain.add_argument("--file", "-f", help="Path to .eml file")
    p_explain.add_argument("--inv", "-i", dest="inv_id", help="Investigation ID")
    p_explain.add_argument("--top", type=int, default=10)
    p_explain.add_argument("--json", action="store_true")
    p_explain.add_argument("--output", choices=("table", "json", "plain"), default="table")

    p_inbox = sub.add_parser("inbox", help="Fetch and analyze IMAP inbox")
    p_inbox.add_argument(
        "--provider",
        default=None,
        help="IMAP preset (outlook, yahoo, apple, zoho, custom; 'gmail' deprecated — use 'sentinel gmail')",
    )
    p_inbox.add_argument("--host", default=None)
    p_inbox.add_argument("--port", type=int, default=993)
    p_inbox.add_argument("--user", default=None)
    p_inbox.add_argument("--folder", default="INBOX")
    p_inbox.add_argument("-n", "--limit", type=int, default=20)
    p_inbox.add_argument("extra", nargs="*")

    p_gmail = sub.add_parser("gmail", help="Connect and inspect read-only Gmail account")
    p_gmail.set_defaults(_gmail_parser=p_gmail)
    gmail_sub = p_gmail.add_subparsers(dest="gmail_action", metavar="ACTION")

    p_gmail_connect = gmail_sub.add_parser("connect", help="Authorize Gmail read-only via PKCE OAuth")
    p_gmail_connect.add_argument("--no-browser", action="store_true", help="Print URL instead of opening a browser")
    p_gmail_connect.add_argument("--timeout", type=float, default=120.0, help="OAuth callback timeout in seconds")
    p_gmail_connect.add_argument("--json", action="store_true")
    p_gmail_connect.add_argument("--output", choices=("table", "json", "plain"), default="table")

    p_gmail_status = gmail_sub.add_parser("status", help="Show Gmail OAuth connection and credential status")
    p_gmail_status.add_argument("--check", action="store_true", help="Verify live token refresh and profile access")
    p_gmail_status.add_argument("--json", action="store_true")
    p_gmail_status.add_argument("--output", choices=("table", "json", "plain"), default="table")

    p_gmail_disconnect = gmail_sub.add_parser("disconnect", help="Revoke and delete stored Gmail credentials")
    p_gmail_disconnect.add_argument("--purge", action="store_true", help="Also remove metadata and cache")
    p_gmail_disconnect.add_argument("--json", action="store_true")
    p_gmail_disconnect.add_argument("--output", choices=("table", "json", "plain"), default="table")

    p_gmail_scan = gmail_sub.add_parser("scan", help="Fetch and analyze Gmail messages read-only")
    p_gmail_scan.add_argument("--query", default=None, help="Gmail search query (default newer_than:7d)")
    p_gmail_scan.add_argument(
        "--label",
        action="append",
        default=[],
        help="Gmail label to filter (repeatable; default INBOX)",
    )
    p_gmail_scan.add_argument("--spam", action="store_true", help="Include Spam folder messages")
    p_gmail_scan.add_argument("-n", "--limit", type=int, default=50, help="Max messages to scan (1..500)")
    p_gmail_scan.add_argument("--since", default=None, help="Scan messages since YYYY-MM-DD or ISO date")
    p_gmail_scan.add_argument(
        "--incremental",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Use history cursor for incremental sync when available",
    )
    p_gmail_scan.add_argument("--dry-run", action="store_true", help="Preview matching IDs without downloading bodies")
    p_gmail_scan.add_argument("--only-threats", action="store_true", help="Display only suspicious/malicious results")
    p_gmail_scan.add_argument("--force", action="store_true", help="Re-analyze already scanned Gmail messages")
    p_gmail_scan.add_argument("--ai", action="store_true", help="Run AI multi-agent enrichment")
    p_gmail_scan.add_argument("--exit-code", action="store_true", help="Return verdict-based exit code (0/2/3)")
    p_gmail_scan.add_argument("--json", action="store_true")
    p_gmail_scan.add_argument("--output", choices=("table", "json", "plain"), default="table")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    if raw_args and not raw_args[0].startswith("-") and raw_args[0] not in KNOWN_COMMANDS:
        close = difflib.get_close_matches(raw_args[0], KNOWN_COMMANDS, n=1, cutoff=0.5)
        hint = f" Did you mean '{close[0]}'?" if close else ""
        print(
            f"x Error: Unknown command '{raw_args[0]}'.{hint}\n"
            "  Why: Command not recognized by SENTINEL.\n"
            "  Next: Run 'sentinel --help' to see available commands.",
            file=sys.stderr,
        )
        return 2

    parser = build_parser()
    args = parser.parse_args(raw_args)

    cfg = load_config()
    theme = get_theme(args.theme or cfg["theme"])
    record = bool(getattr(args, "export", None)) or os.environ.get("SENTINEL_RECORD") == "1"
    console, err_console = create_consoles(color_mode=args.color, record=record)
    g = get_glyphs()

    cmd = args.command or "interactive"
    defang = not args.no_defang
    mode = "json" if getattr(args, "json", False) else getattr(args, "output", "table")

    try:
        with terminal_session(title=f"SENTINEL - {cmd}"):
            if cmd == "completion":
                from sentinel_cli.commands.completion import run_completion
                return run_completion(args.shell)

            if cmd == "doctor":
                from sentinel_cli.commands.doctor import run_doctor
                return run_doctor(console, err_console, theme)

            if cmd == "tui":
                from sentinel_cli.commands.tui_cmd import run_tui
                return run_tui(console, err_console, theme=theme)

            if cmd in ("status", "dashboard"):
                from sentinel_cli.commands.status_cmd import run_status
                return run_status(
                    console,
                    theme=theme,
                    no_banner=args.no_banner,
                    output_mode=mode,
                )

            if cmd == "themes":
                from sentinel_cli.commands.themes_cmd import run_themes
                return run_themes(console, theme=theme, output_mode=mode)

            if cmd == "config":
                from sentinel_cli.commands.config_cmd import run_config
                return run_config(
                    console,
                    err_console,
                    theme=theme,
                    action=args.action,
                    key=args.key,
                    value=args.value,
                    output_mode=mode,
                )

            if cmd == "brain":
                from sentinel_cli.commands.brain_cmd import run_brain
                return run_brain(
                    console,
                    err_console,
                    theme=theme,
                    action=args.action,
                    output_mode=mode,
                )

            if cmd == "gmail":
                action = getattr(args, "gmail_action", None)
                if not action:
                    args._gmail_parser.print_help()
                    return 0
                from sentinel_cli.commands.gmail_cmd import (
                    run_gmail_connect,
                    run_gmail_disconnect,
                    run_gmail_scan,
                    run_gmail_status,
                )
                if action == "connect":
                    return run_gmail_connect(
                        console,
                        err_console,
                        theme=theme,
                        no_browser=args.no_browser,
                        timeout_seconds=args.timeout,
                        output_mode=mode,
                    )
                if action == "status":
                    return run_gmail_status(
                        console,
                        err_console,
                        theme=theme,
                        check_live=args.check,
                        output_mode=mode,
                    )
                if action == "scan":
                    return run_gmail_scan(
                        console,
                        err_console,
                        theme=theme,
                        query=args.query,
                        labels=args.label,
                        spam=args.spam,
                        limit=args.limit,
                        since=args.since,
                        incremental=args.incremental,
                        dry_run=args.dry_run,
                        only_threats=args.only_threats,
                        force=args.force,
                        run_ai=args.ai,
                        exit_code_mode=args.exit_code,
                        defang=defang,
                        quiet=args.quiet,
                        output_mode=mode,
                    )
                if action == "disconnect":
                    return run_gmail_disconnect(
                        console,
                        err_console,
                        theme=theme,
                        purge=args.purge,
                        output_mode=mode,
                    )
                args._gmail_parser.print_help()
                return 2

            if cmd == "explain":
                from sentinel_cli.commands.explain_cmd import run_explain
                return run_explain(
                    console,
                    err_console,
                    theme=theme,
                    file_path=args.file,
                    inv_id=args.inv_id,
                    top=args.top,
                    output_mode=mode,
                    defang=defang,
                )

            if cmd == "analyze":
                from sentinel_cli.commands.analyze_cmd import run_analyze
                return run_analyze(
                    args.file,
                    console,
                    err_console,
                    theme=theme,
                    full=args.full,
                    defang=defang,
                    output_mode=mode,
                    export_path=args.export,
                    exit_code_mode=args.exit_code,
                    no_animation=args.no_animation or not cfg.get("show_animations", True),
                    no_pager=args.no_pager,
                    quiet=args.quiet,
                    run_ai=args.ai,
                    verbose=args.verbose,
                )

            if cmd == "view":
                from sentinel_cli.commands.analyze_cmd import run_view
                return run_view(
                    args.id,
                    console,
                    err_console,
                    theme=theme,
                    full=args.full,
                    defang=defang,
                    output_mode=mode,
                    export_path=args.export,
                    no_pager=args.no_pager,
                )

            if cmd == "list":
                from sentinel_cli.commands.list_cmd import run_list
                return run_list(
                    console,
                    theme=theme,
                    limit=args.limit,
                    verdict=args.verdict,
                    status=args.status,
                    output_mode=mode,
                    defang=defang,
                )

            if cmd == "watch":
                from app.watch import run_watch
                alert_only = (
                    {v.strip().upper() for v in args.alert_only.split(",")}
                    if args.alert_only
                    else None
                )
                run_watch(
                    folder=args.folder,
                    alert_only=alert_only,
                    theme=theme,
                    sound=args.sound,
                    recursive=args.recursive,
                )
                return 0

            if cmd == "interactive":
                from sentinel_cli.commands.interactive import run_interactive
                return run_interactive(
                    console,
                    err_console,
                    theme=theme,
                    dispatch=main,
                    no_banner=args.no_banner,
                    no_animation=args.no_animation or not cfg.get("show_animations", True),
                )

            # Delegate serve / inbox to legacy CLI lazily
            import cli as legacy_cli
            return int(legacy_cli.legacy_main(raw_args) or 0)
    except KeyboardInterrupt:
        err_console.print()
        return 0
    except SystemExit:
        raise
    except Exception as exc:
        err_console.print(
            f"[{theme.get('error')}]{g.cross} Command '{cmd}' failed: {exc}[/]\n"
            f"[{theme.get('text.secondary')}]Why: An unexpected runtime error occurred.[/]\n"
            f"[{theme.get('text.muted')}]Next: Re-run with --debug for a full traceback or run 'sentinel doctor'.[/]"
        )
        if args.debug:
            err_console.print(traceback.format_exc(), style=theme.get("text.muted"))
        return 1
