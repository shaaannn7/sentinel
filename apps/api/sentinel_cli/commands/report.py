"""Verdict-first investigation report renderer and safe HTML exporter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from sentinel_cli.ui.components.chips import render_auth_chip
from sentinel_cli.ui.components.timeline import render_delivery_summary
from sentinel_cli.ui.components.verdict_card import render_verdict_row, verdict_symbol_and_style
from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.layout import effective_width, maybe_page, truncate_text
from sentinel_cli.ui.safe import safe_html, safe_str
from sentinel_cli.ui.theme import ThemePalette


def _format_bytes(size: Optional[int]) -> str:
    if not size or size <= 0:
        return "0 B"
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def verdict_exit_code(verdict: str) -> int:
    v = (verdict or "").strip().upper()
    if v == "MALICIOUS":
        return 3
    if v == "SUSPICIOUS":
        return 2
    return 0


def export_safe_html(inv: Any, export_path: str, *, defang: bool = True) -> None:
    """Write a self-contained, XSS-safe HTML report with zero scripts."""
    inv_id = safe_html(getattr(inv, "id", "unknown"), defang=False)
    verdict = safe_html(getattr(inv, "verdict", "UNKNOWN"), defang=False)
    score = int(round(float(getattr(inv, "score", 0) or 0)))
    subject = safe_html(getattr(inv, "subject", ""), defang=defang)
    sender = safe_html(getattr(inv, "sender", ""), defang=defang)
    summary = safe_html(getattr(inv, "summary", ""), defang=defang)

    findings_html = "".join(
        f"<li><strong>[{safe_html(getattr(f, 'severity', 'info'), defang=False)}]</strong> "
        f"{safe_html(getattr(f, 'title', ''), defang=defang)} — "
        f"{safe_html(getattr(f, 'description', ''), defang=defang)}</li>"
        for f in (getattr(inv, "findings", None) or [])
    )
    indicators_html = "".join(
        f"<li><code>{safe_html(getattr(i, 'indicator_type', ''), defang=False)}</code>: "
        f"{safe_html(getattr(i, 'normalized_value', ''), defang=defang)}</li>"
        for i in (getattr(inv, "indicators", None) or [])
    )

    doc = (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        f"<title>SENTINEL Report {inv_id}</title>\n"
        "<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;"
        "background:#0d1117;color:#e6edf3;}code{background:#161b22;padding:0.15rem 0.35rem;border-radius:4px;}</style>\n"
        "</head>\n<body>\n"
        f"<h1>{verdict} ({score}/100) — {inv_id}</h1>\n"
        f"<p><strong>Subject:</strong> {subject}<br><strong>Sender:</strong> {sender}</p>\n"
        f"<p>{summary}</p>\n"
        f"<h2>Findings</h2><ul>{findings_html or '<li>None</li>'}</ul>\n"
        f"<h2>Indicators</h2><ul>{indicators_html or '<li>None</li>'}</ul>\n"
        "</body>\n</html>\n"
    )
    Path(export_path).write_text(doc, encoding="utf-8")


def render_investigation_report(
    inv: Any,
    console: Console,
    *,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
    full: bool = False,
    defang: bool = True,
    output_mode: str = "table",
    no_pager: bool = False,
    filename: Optional[str] = None,
    size_bytes: Optional[int] = None,
    elapsed_seconds: Optional[float] = None,
) -> None:
    """Render an investigation in table (verdict-first), plain, or json mode."""
    if output_mode == "json":
        payload = {
            "id": getattr(inv, "id", None),
            "verdict": getattr(inv, "verdict", None),
            "score": getattr(inv, "score", None),
            "subject": getattr(inv, "subject", None),
            "sender": getattr(inv, "sender", None),
            "summary": getattr(inv, "summary", None),
            "findings": [
                {
                    "title": getattr(f, "title", None),
                    "severity": getattr(f, "severity", None),
                    "description": getattr(f, "description", None),
                }
                for f in (getattr(inv, "findings", None) or [])
            ],
            "indicators": [
                {
                    "type": getattr(i, "indicator_type", None),
                    "value": getattr(i, "normalized_value", None),
                }
                for i in (getattr(inv, "indicators", None) or [])
            ],
        }
        print(json.dumps(payload, indent=2, default=str))
        return

    if output_mode == "plain":
        inv_id = safe_str(getattr(inv, "id", ""), defang=False)
        verdict = safe_str(getattr(inv, "verdict", "UNKNOWN"), defang=False)
        score = int(round(float(getattr(inv, "score", 0) or 0)))
        subj = safe_str(getattr(inv, "subject", ""), defang=defang)
        print(f"{inv_id}\t{verdict}\t{score}\t{subj}")
        return

    g = glyphs or get_glyphs()
    w = effective_width(console, min_width=60, max_width=100)
    inv_id = safe_str(getattr(inv, "id", "unknown"), defang=False)
    verdict = safe_str(getattr(inv, "verdict", "UNKNOWN"), defang=False)
    score = getattr(inv, "score", 0) or 0
    confidence = getattr(inv, "confidence", None)

    # Header line
    hdr = Text()
    hdr.append(f" {inv_id}", style=f"bold {theme.get('text.primary')}")
    if filename:
        hdr.append(f" {g.bullet} {safe_str(filename, defang=False)}", style=theme.get("text.secondary"))
    if size_bytes is not None:
        hdr.append(f" {g.bullet} {_format_bytes(size_bytes)}", style=theme.get("text.muted"))
    if elapsed_seconds is not None:
        hdr.append(f"   analyzed in {elapsed_seconds:.2f} s", style=theme.get("text.muted"))
    console.print(hdr)
    console.print()

    # Verdict row
    console.print(
        render_verdict_row(
            verdict,
            score,
            confidence=confidence,
            width=w,
            theme=theme,
            glyphs=g,
        )
    )
    console.print()

    # Why section (top 3 findings)
    findings = list(getattr(inv, "findings", None) or [])
    console.print(f" [bold {theme.get('text.primary')}]Why[/]")
    if not findings:
        console.print(f"   [{theme.get('text.muted')}]{g.check} No threat indicators triggered[/]")
    else:
        shown = findings if full else findings[:3]
        for f in shown:
            sev = (getattr(f, "severity", "info") or "info").lower()
            sym = g.cross if sev in ("critical", "high") else (g.bang if sev == "medium" else g.bullet)
            f_style = theme.get("error") if sev in ("critical", "high") else (theme.get("warn") if sev == "medium" else theme.get("text.secondary"))
            title = truncate_text(safe_str(getattr(f, "title", ""), defang=defang), max(24, w - 12))
            console.print(f"   [{f_style}]{sym}[/] {title}")
        if not full and len(findings) > 3:
            console.print(f"   [{theme.get('text.muted')}]+{len(findings) - 3} more, see --full[/]")

    console.print(Rule(style=theme.get("border.subtle")))

    # Compact rows: Authentication, Delivery, Attachments, Indicators
    auth_map = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}
    for auth in (getattr(inv, "authentication_results", None) or []):
        mech = (getattr(auth, "mechanism", "") or "").lower()
        if mech in auth_map:
            auth_map[mech] = getattr(auth, "status", "unknown") or "unknown"

    auth_line = Text(" Authentication   ", style=theme.get("text.muted"))
    for idx, mech in enumerate(("spf", "dkim", "dmarc")):
        if idx:
            auth_line.append("   ")
        auth_line.append_text(render_auth_chip(mech.upper(), auth_map[mech], theme=theme, glyphs=g))
    console.print(auth_line)

    deliv_line = Text(" Delivery         ", style=theme.get("text.muted"))
    deliv_line.append_text(render_delivery_summary(getattr(inv, "hops", None) or [], theme=theme, glyphs=g))
    console.print(deliv_line)

    atts = list(getattr(inv, "attachments", None) or [])
    if atts:
        first_att = safe_str(getattr(atts[0], "filename", "attachment"), defang=False)
        att_extra = f" (+{len(atts) - 1} more)" if len(atts) > 1 else ""
        console.print(f" [{theme.get('text.muted')}]Attachments      [/]{first_att}{att_extra}")

    inds = list(getattr(inv, "indicators", None) or [])
    if inds:
        first_ind = truncate_text(safe_str(getattr(inds[0], "normalized_value", ""), defang=defang), max(20, w - 26))
        more_ind = f"  {g.bullet}  +{len(inds) - 1} more" if len(inds) > 1 else ""
        console.print(f" [{theme.get('text.muted')}]Indicators ({len(inds)})   [/]{first_ind}{more_ind}")

    if full and inds:
        console.print()
        ind_table = Table(box=None, show_header=True, padding=(0, 2, 0, 1), expand=False)
        ind_table.add_column("Type", style=theme.get("accent"), width=10, no_wrap=True)
        ind_table.add_column("Value", style=theme.get("text.primary"), max_width=max(24, w - 16))
        for ind in inds:
            ind_table.add_row(
                safe_str(getattr(ind, "indicator_type", ""), defang=False),
                safe_str(getattr(ind, "normalized_value", ""), defang=defang),
            )
        console.print(ind_table)

    if not full:
        console.print()
        console.print(
            f" [{theme.get('text.muted')}]{g.pointer} sentinel view {inv_id} --full"
            f"    {g.pointer} sentinel explain --inv {inv_id}[/]"
        )

    if console.record and not no_pager:
        maybe_page(console.export_text(clear=False), console, no_pager=no_pager)
