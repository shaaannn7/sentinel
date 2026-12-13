"""Layout helpers: effective width clamping, truncation, responsive KV, and pager."""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from typing import Any, Iterable, Tuple

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table
from rich.text import Text

from sentinel_cli.ui.safe import safe_str


def effective_width(console: Console, *, min_width: int = 60, max_width: int = 100) -> int:
    """Return terminal width clamped between min_width and max_width."""
    raw = console.width or 80
    return max(min_width, min(raw, max_width))


def truncate_text(value: str, max_len: int, *, ellipsis: str = "...") -> str:
    """Truncate text to at most max_len characters with an ellipsis."""
    if max_len <= 0:
        return ""
    if len(value) <= max_len:
        return value
    if max_len <= len(ellipsis):
        return value[:max_len]
    return value[: max_len - len(ellipsis)] + ellipsis


def safe_truncated_markup(
    value: Any,
    max_len: int,
    *,
    defang: bool = True,
    ellipsis: str = "...",
) -> str:
    """Sanitize, optionally defang, truncate on display chars, then Rich-escape."""
    cleaned = safe_str(value, defang=defang)
    return rich_escape(truncate_text(cleaned, max_len, ellipsis=ellipsis))


def build_kv_table(
    rows: Iterable[Tuple[str, str]],
    *,
    width: int,
    key_style: str = "dim",
    val_style: str = "",
    key_width: int = 18,
) -> Table:
    """Build a borderless key/value table that stacks below 80 columns."""
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0), expand=False)
    if width < 80:
        table.add_column(no_wrap=False, max_width=width)
        for k, v in rows:
            line = Text()
            line.append(f"{safe_str(k, defang=False)}: ", style=key_style)
            line.append(safe_str(v, defang=False), style=val_style)
            table.add_row(line)
        return table

    table.add_column(style=key_style, width=key_width, no_wrap=True)
    table.add_column(style=val_style, max_width=max(20, width - key_width - 2))
    for k, v in rows:
        table.add_row(safe_str(k, defang=False), safe_str(v, defang=False))
    return table


def maybe_page(text: str, console: Console, *, no_pager: bool = False) -> bool:
    """Page long output on a TTY using PAGER (default: less -RFX). Returns True if paged."""
    if no_pager or not sys.stdout.isatty():
        return False
    lines = text.splitlines()
    height = console.size.height or 24
    if len(lines) <= height - 2:
        return False
    pager_cmd = os.environ.get("PAGER", "less -RFX").strip() or "less -RFX"
    try:
        proc = subprocess.Popen(shlex.split(pager_cmd), stdin=subprocess.PIPE)
        proc.communicate(input=text.encode("utf-8", errors="replace"))
        return True
    except OSError:
        return False
