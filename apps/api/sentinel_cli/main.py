"""Lazy CLI entrypoint for SENTINEL."""

from __future__ import annotations

import argparse
import difflib
import os
import sys
from typing import List, Optional

from sentinel_cli import TAGLINE, __version__
from sentinel_cli.config import load_config
from sentinel_cli.ui.console import create_consoles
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
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description=f"SENTINEL v{__version__} - {TAGLINE}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sentinel analyze email.eml\n"
            "  sentinel analyze email.eml --full --exit-code\n"
            "  sentinel list --limit 10\n"
            "  sentinel doctor\n\n"
            "Exit codes (with --exit-code on analyze):\n"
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
    parser.add_argument("--no-animation", "--reduced-motion", dest="no_animation", action="store_true", help="Disable animations")
    parser.add_argument("--no-pager", action="store_true", help="Disable pager for long output")
    parser.add_argument("--raw", "--no-defang", dest="no_defang", action="store_true", help="Show raw URLs/IPs without defanging")
    parser.add_argument("--defang", dest="no_defang", action="store_false", help="Defang URLs and IPs (default)")
    parser.add_argument("-q", "--quiet", action="store_true", help="Minimal output")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--debug", action="store_true", help="Show tracebacks on error")

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_analyze = sub.add_parser("analyze", help="Analyze an .eml file")
    p_analyze.add_argument("file", help="Path to .eml file")
    p_analyze.add_argument("--json", action="store_true", help="Output JSON")
    p_analyze.add_argument("--output", choices=("table", "json", "plain"), default="table")
    p_analyze.add_argument("--full", action="store_true", help="Show full forensic detail")
    p_analyze.add_argument("--export", help="Export safe HTML report")
    p_analyze.add_argument("--exit-code", action="store_true", help="Return verdict-based exit code (0/2/3)")

    p_list = sub.add_parser("list", help="List recent investigations")
    p_list.add_argument("--limit", type=int, default=20)
    p_list.add_argument("--json", action="store_true")
    p_list.add_argument("--output", choices=("table", "json", "plain"), default="table")

    p_view = sub.add_parser("view", help="View a stored investigation")
    p_view.add_argument("id", help="Investigation ID")
    p_view.add_argument("--json", action="store_true")
    p_view.add_argument("--full", action="store_true", default=True)
    p_view.add_argument("--export", help="Export safe HTML report")

    sub.add_parser("status", help="Show system status and posture")
    sub.add_parser("dashboard", help="Alias for status")
    sub.add_parser("themes", help="List available themes")
    sub.add_parser("interactive", help="Launch interactive shell")
    sub.add_parser("doctor", help="Check environment, DB, providers, and terminal")

    p_comp = sub.add_parser("completion", help="Print shell completion script")
    p_comp.add_argument("shell", choices=("bash", "zsh", "fish"))

    p_cfg = sub.add_parser("config", help="Manage CLI configuration")
    p_cfg.add_argument("action", nargs="?", default="list", choices=("list", "show", "set", "reset"))
    p_cfg.add_argument("key", nargs="?")
    p_cfg.add_argument("value", nargs="?")

    p_serve = sub.add_parser("serve", help="Start FastAPI server")
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--reload", action="store_true")

    p_watch = sub.add_parser("watch", help="Watch a directory for .eml files")
    p_watch.add_argument("directory")
    p_watch.add_argument("--interval", type=float, default=2.0)

    p_brain = sub.add_parser("brain", help="Manage ML brain")
    p_brain.add_argument("action", nargs="?", default="status")
    p_brain.add_argument("extra", nargs="*")

    p_explain = sub.add_parser("explain", help="Explain an investigation")
    p_explain.add_argument("target", nargs="?")
    p_explain.add_argument("--inv", dest="inv_id")

    p_inbox = sub.add_parser("inbox", help="Fetch and analyze IMAP inbox")
    p_inbox.add_argument("extra", nargs="*")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    # Suggest similar command on unknown subcommand before argparse exits
    if raw_args and not raw_args[0].startswith("-") and raw_args[0] not in KNOWN_COMMANDS:
        close = difflib.get_close_matches(raw_args[0], KNOWN_COMMANDS, n=1, cutoff=0.5)
        hint = f" Did you mean '{close[0]}'?" if close else ""
        print(f"! Unknown command '{raw_args[0]}'.{hint} Run 'sentinel --help' for usage.", file=sys.stderr)
        return 2

    parser = build_parser()
    args = parser.parse_args(raw_args)

    cfg = load_config()
    theme = get_theme(args.theme or cfg["theme"])
    record = bool(getattr(args, "export", None)) or os.environ.get("SENTINEL_RECORD") == "1"
    console, err_console = create_consoles(color_mode=args.color, record=record)

    cmd = args.command or "interactive"

    if cmd == "completion":
        from sentinel_cli.commands.completion import run_completion
        return run_completion(args.shell)

    if cmd == "doctor":
        from sentinel_cli.commands.doctor import run_doctor
        return run_doctor(console, err_console, theme)

    if cmd in ("status", "dashboard"):
        from sentinel_cli.ui.components.banner import compute_status_summary, render_banner
        st = compute_status_summary()
        if not args.no_banner and sys.stdout.isatty():
            render_banner(console, theme=theme, status=st, show_hints=True)
        else:
            from sentinel_cli.ui.components.banner import render_status_line
            console.print(render_status_line(st, theme=theme))
        return 0

    if cmd == "themes":
        from sentinel_cli.ui.theme import THEMES
        for key, pal in THEMES.items():
            console.print(f" [{pal.get('accent')}]{key:<14}[/] [{pal.get('text.secondary')}]{pal.description}[/]")
        return 0

    if cmd == "config":
        from sentinel_cli.config import CONFIG_PATH, reset_config, save_config
        if args.action == "reset":
            new_cfg = reset_config()
            console.print(f"Config reset at {CONFIG_PATH}: {new_cfg}")
            return 0
        if args.action == "set" and args.key and args.value is not None:
            cfg[args.key] = args.value
            save_config(cfg)
            console.print(f"Updated {args.key} in {CONFIG_PATH}")
            return 0
        console.print(f"Config path: {CONFIG_PATH}")
        for k, v in cfg.items():
            console.print(f"  {k}: {v}")
        return 0

    if cmd == "analyze":
        from sentinel_cli.commands.analyze_cmd import run_analyze
        mode = "json" if args.json else args.output
        return run_analyze(
            args.file,
            console,
            err_console,
            theme=theme,
            full=args.full,
            defang=not args.no_defang,
            output_mode=mode,
            export_path=args.export,
            exit_code_mode=args.exit_code,
            no_animation=args.no_animation,
            no_pager=args.no_pager,
            quiet=args.quiet,
        )

    if cmd == "view":
        from sentinel_cli.commands.analyze_cmd import run_view
        mode = "json" if args.json else "table"
        return run_view(
            args.id,
            console,
            err_console,
            theme=theme,
            full=args.full,
            defang=not args.no_defang,
            output_mode=mode,
            export_path=args.export,
            no_pager=args.no_pager,
        )

    if cmd == "list":
        from sentinel_cli.commands.list_cmd import run_list
        mode = "json" if args.json else args.output
        return run_list(
            console,
            theme=theme,
            limit=args.limit,
            output_mode=mode,
            defang=not args.no_defang,
        )

    if cmd == "interactive":
        from sentinel_cli.commands.interactive import run_interactive
        return run_interactive(
            console,
            err_console,
            theme=theme,
            dispatch=main,
            no_banner=args.no_banner,
        )

    # Delegate remaining commands to legacy_cli lazily
    import cli as legacy_cli
    return int(legacy_cli.legacy_main(raw_args) or 0)
