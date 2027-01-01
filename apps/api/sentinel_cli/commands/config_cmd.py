"""config command handler with strict validation, migration, and reset."""

from __future__ import annotations

import json
import sys
from typing import Optional

from rich.console import Console
from rich.table import Table

from sentinel_cli.config import (
    CONFIG_PATH,
    VALID_BOX_STYLES,
    load_config,
    reset_config,
    save_config,
)
from sentinel_cli.ui.theme import THEMES, ThemePalette, resolve_theme_name


def run_config(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    action: str = "list",
    key: Optional[str] = None,
    value: Optional[str] = None,
    output_mode: str = "table",
) -> int:
    cfg = load_config()
    act = (action or "list").lower()

    if act == "reset":
        cfg = reset_config()
        console.print(f"[{theme.get('ok')}]Config reset to defaults at {CONFIG_PATH}[/]")
        return 0

    if act == "set":
        if not key or value is None:
            err_console.print(
                f"[{theme.get('error')}]! Missing key or value. "
                "Usage: sentinel config set <theme|box_style|show_animations|compact_mode> <value>[/]"
            )
            return 1
        k = key.strip().lower()
        v = value.strip()
        if k == "theme":
            canonical, aliased = resolve_theme_name(v)
            if v.lower() not in THEMES and not aliased:
                err_console.print(
                    f"[{theme.get('error')}]! Unknown theme '{v}'. "
                    f"Choose from: {', '.join(THEMES.keys())}[/]"
                )
                return 1
            if v.lower() not in THEMES:
                err_console.print(f"[{theme.get('warn')}]! Mapped legacy theme '{v}' to '{canonical}'.[/]")
            cfg["theme"] = canonical
        elif k == "box_style":
            if v.lower() not in VALID_BOX_STYLES:
                err_console.print(
                    f"[{theme.get('error')}]! Invalid box_style '{v}'. "
                    f"Choose from: {', '.join(VALID_BOX_STYLES)}[/]"
                )
                return 1
            cfg["box_style"] = v.lower()
        elif k in ("show_animations", "compact_mode"):
            if v.lower() not in ("true", "false", "1", "0", "yes", "no", "on", "off"):
                err_console.print(f"[{theme.get('error')}]! Expected boolean (true/false) for '{k}', got '{v}'.[/]")
                return 1
            cfg[k] = v.lower() in ("true", "1", "yes", "on")
        else:
            err_console.print(
                f"[{theme.get('error')}]! Unknown setting '{k}'. "
                "Valid keys: theme, box_style, show_animations, compact_mode[/]"
            )
            return 1
        save_config(cfg)
        console.print(f"[{theme.get('ok')}]Updated {k} = {cfg[k]} in {CONFIG_PATH}[/]")
        return 0

    if output_mode == "json":
        sys.stdout.write(json.dumps({"config_path": str(CONFIG_PATH), "settings": cfg}, indent=2) + "\n")
        return 0
    if output_mode == "plain":
        for k, v in cfg.items():
            sys.stdout.write(f"{k}\t{v}\n")
        return 0

    tbl = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 2))
    tbl.add_column("Setting", style=theme.get("accent"), width=18, no_wrap=True)
    tbl.add_column("Value", style=f"bold {theme.get('text.primary')}", width=16, no_wrap=True)
    tbl.add_column("Choices", style=theme.get("text.muted"))

    tbl.add_row("theme", str(cfg["theme"]), ", ".join(THEMES.keys()))
    tbl.add_row("box_style", str(cfg["box_style"]), ", ".join(VALID_BOX_STYLES))
    tbl.add_row("show_animations", str(cfg["show_animations"]), "true, false")
    tbl.add_row("compact_mode", str(cfg["compact_mode"]), "true, false")

    console.print(tbl)
    console.print(f"\n [{theme.get('text.muted')}]Config file: {CONFIG_PATH}[/]")
    return 0
