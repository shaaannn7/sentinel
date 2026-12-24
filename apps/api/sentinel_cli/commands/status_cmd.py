"""status / dashboard command handler with honest DB posture and sparkline."""

from __future__ import annotations

import json
import sys

from rich.console import Console
from rich.rule import Rule

from sentinel_cli.ui.components.banner import compute_status_summary, render_banner, render_status_line
from sentinel_cli.ui.components.signal_bars import render_signal_bars
from sentinel_cli.ui.components.sparkline import render_sparkline
from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.layout import effective_width
from sentinel_cli.ui.theme import ThemePalette


def run_status(
    console: Console,
    *,
    theme: ThemePalette,
    no_banner: bool = False,
    output_mode: str = "table",
) -> int:
    st = compute_status_summary(include_posture=True)

    if output_mode == "json":
        payload = {
            "version": st.version,
            "demo_mode": st.demo_mode,
            "db_kind": st.db_kind,
            "db_ok": st.db_ok,
            "db_error": st.db_error or None,
            "ai_provider": st.ai_provider,
            "ai_configured": st.ai_configured,
            "intel_provider": st.intel_provider,
            "investigation_count": st.investigation_count,
            "verdict_counts": st.verdict_counts,
            "recent_scores": st.recent_scores,
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    if output_mode == "plain":
        cnt = st.investigation_count if st.investigation_count is not None else "unknown"
        db_s = "ok" if st.db_ok else "unreachable"
        sys.stdout.write(f"v{st.version}\t{'demo' if st.demo_mode else 'prod'}\t{st.db_kind}:{db_s}\t{cnt}\n")
        return 0

    g = get_glyphs()
    w = effective_width(console, min_width=60, max_width=100)

    if not no_banner and sys.stdout.isatty():
        render_banner(console, theme=theme, glyphs=g, status=st, show_hints=True)
    else:
        console.print(render_status_line(st, theme=theme, glyphs=g))

    console.print(Rule(style=theme.get("border.subtle")))
    if not st.db_ok:
        console.print(f" [{theme.get('warn')}]{g.bang} Database posture unavailable ({st.db_error or 'unreachable'}).[/]")
        return 0

    if not st.investigation_count:
        console.print(
            f" [{theme.get('text.muted')}]No investigations recorded yet. "
            "Run: sentinel analyze apps/api/app/tests/fixtures/phishing-like.eml[/]"
        )
        return 0

    console.print(f" [bold {theme.get('text.primary')}]Posture ({st.investigation_count} total)[/]")
    if st.verdict_counts:
        total_cnt = float(max(1, sum(st.verdict_counts.values())))
        console.print(render_signal_bars(st.verdict_counts, width=w, theme=theme, glyphs=g, unit="", scale_floor=total_cnt))

    if st.recent_scores:
        spark = render_sparkline(st.recent_scores, width=min(30, w - 22), theme=theme, glyphs=g)
        console.print(f" [{theme.get('text.muted')}]Recent risk trend:[/] ", end="")
        console.print(spark)

    return 0
