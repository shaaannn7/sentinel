"""themes command handler showcasing WCAG AA semantic themes."""

from __future__ import annotations

import json
import sys

from rich.console import Console
from rich.table import Table
from rich.text import Text

from sentinel_cli.config import load_config
from sentinel_cli.ui.theme import THEMES, ThemePalette


def run_themes(console: Console, *, theme: ThemePalette, output_mode: str = "table") -> int:
    active_theme = load_config().get("theme", "default")
    if output_mode == "json":
        payload = [
            {
                "key": key,
                "name": pal.name,
                "description": pal.description,
                "active": key == active_theme,
                "tokens": pal.tokens,
            }
            for key, pal in THEMES.items()
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    if output_mode == "plain":
        for key, pal in THEMES.items():
            mark = "*" if key == active_theme else "-"
            sys.stdout.write(f"{mark}\t{key}\t{pal.name}\t{pal.description}\n")
        return 0

    table = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 2))
    table.add_column("Theme", width=16, no_wrap=True)
    table.add_column("Swatches", width=14, no_wrap=True)
    table.add_column("Description", style=theme.get("text.secondary"))

    for key, pal in THEMES.items():
        active_tag = " (active)" if key == active_theme else ""
        swatch = Text()
        for tok in ("accent", "verdict.malicious", "verdict.suspicious", "verdict.benign"):
            swatch.append("██ ", style=pal.get(tok))
        table.add_row(f"[{pal.get('accent')} bold]{key}[/]{active_tag}", swatch, pal.description)

    console.print(table)
    console.print(f"\n [{theme.get('text.muted')}]Switch with: sentinel config set theme <name>[/]")
    return 0
