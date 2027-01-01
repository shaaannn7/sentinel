"""Verdict-first investigation report renderer, JSON/plain formatters, and safe HTML export."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, List, Optional

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from sentinel_cli.ui.components.chips import render_auth_chip
from sentinel_cli.ui.components.motion import play_verdict_reveal
from sentinel_cli.ui.components.signal_bars import render_signal_bars
from sentinel_cli.ui.components.timeline import render_delivery_summary, render_delivery_timeline
from sentinel_cli.ui.components.verdict_card import render_verdict_row
from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.layout import effective_width, maybe_page, safe_truncated_markup, truncate_text
from sentinel_cli.ui.safe import safe_html, safe_markup, safe_str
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
    if v in ("MALICIOUS", "PHISHING"):
        return 3
    if v == "SUSPICIOUS":
        return 2
    return 0


def _inv_display_id(inv: Any) -> str:
    return str(getattr(inv, "external_id", None) or getattr(inv, "id", "unknown"))


def _inv_score(inv: Any) -> float:
    raw = getattr(inv, "risk_score", None)
    if raw is None:
        raw = getattr(inv, "score", 0)
    return float(raw or 0.0)


def _inv_confidence_text(inv: Any) -> Optional[str]:
    conf = getattr(inv, "confidence", None)
    level = getattr(inv, "confidence_level", None)
    if isinstance(conf, str):
        return conf
    if isinstance(conf, (int, float)) and conf > 0:
        pct = conf * 100.0 if conf <= 1.0 else float(conf)
        lvl = str(level).lower() if level else ""
        return f"{lvl} ({pct:.0f}%)" if lvl else f"{pct:.0f}%"
    if level:
        return str(level).lower()
    return None


def _inv_auth_results(inv: Any) -> List[Any]:
    return list(getattr(inv, "auth_results", None) or getattr(inv, "authentication_results", None) or [])


def _inv_attachments(inv: Any) -> List[Any]:
    direct = list(getattr(inv, "attachments", None) or [])
    if direct:
        return direct
    out: List[Any] = []
    for art in (getattr(inv, "artifacts", None) or []):
        out.extend(getattr(art, "attachments", None) or [])
    return out


def _ind_type(ind: Any) -> str:
    return str(getattr(ind, "type", None) or getattr(ind, "indicator_type", None) or "")


def _investigation_json_dict(inv: Any) -> dict[str, Any]:
    created_at = getattr(inv, "created_at", None)
    return {
        "id": getattr(inv, "id", None),
        "external_id": getattr(inv, "external_id", None),
        "status": getattr(inv, "status", None),
        "subject": getattr(inv, "subject", None),
        "sender": getattr(inv, "sender", None),
        "verdict": getattr(inv, "verdict", None),
        "risk_score": _inv_score(inv),
        "confidence": getattr(inv, "confidence", None),
        "confidence_level": getattr(inv, "confidence_level", None),
        "summary": getattr(inv, "summary", None),
        "score_breakdown": getattr(inv, "score_breakdown", None) or {},
        "score_version": getattr(inv, "score_version", None),
        "created_at": created_at.isoformat() if created_at else None,
        "findings": [
            {
                "severity": getattr(f, "severity", None),
                "category": getattr(f, "category", None),
                "title": getattr(f, "title", None),
                "description": getattr(f, "description", None),
                "points": getattr(f, "points", 0),
            }
            for f in (getattr(inv, "findings", None) or [])
        ],
        "indicators": [
            {
                "type": _ind_type(i),
                "value": getattr(i, "normalized_value", None),
                "threat_verdict": getattr(i, "threat_verdict", None),
                "reputation_score": getattr(i, "reputation_score", None),
            }
            for i in (getattr(inv, "indicators", None) or [])
        ],
        "auth_results": [
            {
                "protocol": getattr(a, "protocol", None) or getattr(a, "mechanism", None),
                "result": getattr(a, "result", None) or getattr(a, "status", None),
                "details": getattr(a, "details", None),
            }
            for a in _inv_auth_results(inv)
        ],
        "hops": [
            {
                "hop": getattr(h, "hop_number", None),
                "from": getattr(h, "from_host", None),
                "by": getattr(h, "by_host", None),
                "ip": getattr(h, "ip_address", None),
                "timestamp": getattr(h, "timestamp", None),
            }
            for h in (getattr(inv, "hops", None) or [])
        ],
        "ai_audits": [
            {
                "agent": getattr(a, "agent", None),
                "model": getattr(a, "model", None),
                "validation_status": getattr(a, "validation_status", None),
                "output": getattr(a, "output", None),
            }
            for a in (getattr(inv, "ai_audits", None) or [])
        ],
    }


def export_safe_html(inv: Any, export_path: str, *, defang: bool = True) -> None:
    """Write a self-contained, XSS-safe HTML report with zero scripts."""
    disp_id = safe_html(_inv_display_id(inv), defang=False)
    verdict = safe_html(getattr(inv, "verdict", "UNKNOWN"), defang=False).upper()
    score = int(round(_inv_score(inv)))
    subject = safe_html(getattr(inv, "subject", "(no subject)"), defang=defang)
    sender = safe_html(getattr(inv, "sender", "(unknown)"), defang=defang)
    summary = safe_html(getattr(inv, "summary", ""), defang=defang)

    findings = sorted(
        list(getattr(inv, "findings", None) or []),
        key=lambda f: -int(getattr(f, "points", 0) or 0),
    )
    findings_html = "".join(
        f"<li><strong>[{safe_html(getattr(f, 'severity', 'info'), defang=False).upper()}]</strong> "
        f"{safe_html(getattr(f, 'title', ''), defang=defang)} "
        f"(+{int(getattr(f, 'points', 0) or 0)} pts) — "
        f"{safe_html(getattr(f, 'description', ''), defang=defang)}</li>"
        for f in findings
    )
    indicators_html = "".join(
        f"<tr><td><code>{safe_html(_ind_type(i), defang=False)}</code></td>"
        f"<td>{safe_html(getattr(i, 'threat_verdict', 'unknown'), defang=False)}</td>"
        f"<td><code>{safe_html(getattr(i, 'normalized_value', ''), defang=defang)}</code></td></tr>"
        for i in (getattr(inv, "indicators", None) or [])
    )
    auth_html = "".join(
        f"<li><strong>{safe_html(getattr(a, 'protocol', None) or getattr(a, 'mechanism', ''), defang=False).upper()}</strong>: "
        f"{safe_html(getattr(a, 'result', None) or getattr(a, 'status', ''), defang=False)}</li>"
        for a in _inv_auth_results(inv)
    )

    doc = (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        f"<title>SENTINEL Report {disp_id}</title>\n"
        "<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;"
        "background:#0d1117;color:#e6edf3;line-height:1.5;}table{border-collapse:collapse;width:100%;}"
        "th,td{text-align:left;padding:0.4rem 0.6rem;border-bottom:1px solid #30363d;}"
        "code{background:#161b22;padding:0.15rem 0.35rem;border-radius:4px;}</style>\n"
        "</head>\n<body>\n"
        f"<h1>{verdict} ({score}/100) — {disp_id}</h1>\n"
        f"<p><strong>Subject:</strong> {subject}<br><strong>Sender:</strong> {sender}</p>\n"
        f"<p>{summary}</p>\n"
        f"<h2>Authentication</h2><ul>{auth_html or '<li>No Authentication-Results</li>'}</ul>\n"
        f"<h2>Findings ({len(findings)})</h2><ul>{findings_html or '<li>None</li>'}</ul>\n"
        "<h2>Indicators</h2><table><thead><tr><th>Type</th><th>Verdict</th><th>Value</th></tr></thead>"
        f"<tbody>{indicators_html or '<tr><td colspan=\"3\">None</td></tr>'}</tbody></table>\n"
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
    animate: bool = False,
    filename: Optional[str] = None,
    size_bytes: Optional[int] = None,
    elapsed_seconds: Optional[float] = None,
) -> None:
    """Render an investigation in verdict-first table, plain TSV, or clean JSON mode."""
    if output_mode == "json":
        sys.stdout.write(json.dumps(_investigation_json_dict(inv), indent=2, default=str) + "\n")
        return

    disp_id = safe_str(_inv_display_id(inv), defang=False)
    verdict = safe_str(getattr(inv, "verdict", "UNKNOWN"), defang=False).upper()
    score = _inv_score(inv)

    if output_mode == "plain":
        subj = safe_str(getattr(inv, "subject", ""), defang=defang)
        sender = safe_str(getattr(inv, "sender", ""), defang=defang)
        sys.stdout.write(f"{disp_id}\t{verdict}\t{int(round(score))}\t{sender}\t{subj}\n")
        return

    g = glyphs or get_glyphs()
    w = effective_width(console, min_width=60, max_width=100)
    confidence_str = _inv_confidence_text(inv)

    # Header line
    hdr = Text()
    hdr.append(f" {disp_id}", style=f"bold {theme.get('text.primary')}")
    art_name = filename
    art_size = size_bytes
    if art_name is None:
        arts = getattr(inv, "artifacts", None) or []
        if arts:
            art_name = getattr(arts[0], "filename", None)
            art_size = getattr(arts[0], "file_size", None)
    if art_name:
        hdr.append(f" {g.bullet} {safe_str(art_name, defang=False)}", style=theme.get("text.secondary"))
    if art_size is not None:
        hdr.append(f" {g.bullet} {_format_bytes(art_size)}", style=theme.get("text.muted"))
    if elapsed_seconds is not None:
        hdr.append(f"   analyzed in {elapsed_seconds:.2f} s", style=theme.get("text.muted"))
    console.print(hdr)

    raw_subj = getattr(inv, "subject", None) or "(no subject)"
    raw_sender = getattr(inv, "sender", None) or "(unknown)"
    if w < 80:
        console.print(f" [{theme.get('text.muted')}]From:[/] {safe_truncated_markup(raw_sender, w - 8, defang=defang)}")
        console.print(f" [{theme.get('text.muted')}]Subj:[/] {safe_truncated_markup(raw_subj, w - 8, defang=defang)}")
    else:
        snd_safe = safe_truncated_markup(raw_sender, 36, defang=defang)
        subj_safe = safe_truncated_markup(raw_subj, max(20, w - 42), defang=defang)
        console.print(f" [{theme.get('text.muted')}]{snd_safe} {g.chevron} {subj_safe}[/]")
    console.print()

    # Headline verdict + animated/static gauge
    play_verdict_reveal(
        console,
        verdict,
        score,
        confidence=confidence_str,
        width=w,
        theme=theme,
        glyphs=g,
        animate=animate,
    )
    console.print()

    # Why section (top 3 findings sorted by point contribution)
    findings = sorted(
        list(getattr(inv, "findings", None) or []),
        key=lambda f: -int(getattr(f, "points", 0) or 0),
    )
    console.print(f" [bold {theme.get('text.primary')}]Why[/]")
    if not findings:
        console.print(f"   [{theme.get('text.muted')}]{g.check} No threat indicators triggered[/]")
    else:
        shown = findings if full else findings[:3]
        for f in shown:
            sev = (getattr(f, "severity", "info") or "info").lower()
            sym = g.cross if sev in ("critical", "high") else (g.bang if sev == "medium" else g.bullet)
            f_style = (
                theme.get("error")
                if sev in ("critical", "high")
                else (theme.get("warn") if sev == "medium" else theme.get("text.secondary"))
            )
            pts = int(getattr(f, "points", 0) or 0)
            pts_str = f"  +{pts}" if pts > 0 else ""
            col_w = max(24, min(52, w - 16))
            title_plain = truncate_text(safe_str(getattr(f, "title", ""), defang=defang), max(24, w - 16))
            why_line = Text("   ")
            why_line.append(sym, style=f_style)
            why_line.append(f" {title_plain:<{col_w}} ")
            why_line.append(pts_str, style=theme.get("text.muted"))
            console.print(why_line)
        if not full and len(findings) > 3:
            console.print(f"   [{theme.get('text.muted')}]+{len(findings) - 3} more, see --full[/]")

    console.print(Rule(style=theme.get("border.subtle")))

    # Compact authentication chips
    auth_map = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}
    auth_rows = _inv_auth_results(inv)
    for auth in auth_rows:
        mech = (getattr(auth, "protocol", None) or getattr(auth, "mechanism", "") or "").lower()
        res = getattr(auth, "result", None) or getattr(auth, "status", "unknown") or "unknown"
        if mech in auth_map:
            auth_map[mech] = res

    auth_line = Text(" Authentication   ", style=theme.get("text.muted"))
    for idx, mech in enumerate(("spf", "dkim", "dmarc")):
        if idx:
            auth_line.append("   ")
        auth_line.append_text(render_auth_chip(mech.upper(), auth_map[mech], theme=theme, glyphs=g))
    console.print(auth_line)

    # Compact delivery line
    hops = list(getattr(inv, "hops", None) or [])
    deliv_line = Text(" Delivery         ", style=theme.get("text.muted"))
    deliv_line.append_text(render_delivery_summary(hops, theme=theme, glyphs=g, defang=defang))
    console.print(deliv_line)

    # Compact attachments line
    atts = _inv_attachments(inv)
    if atts:
        att0 = atts[0]
        att_name = safe_markup(getattr(att0, "filename", "attachment"), defang=False)
        att_flag = "suspicious" if getattr(att0, "is_suspicious", False) else "safe"
        att_extra = f" (+{len(atts) - 1} more)" if len(atts) > 1 else ""
        att_style = theme.get("error") if getattr(att0, "is_suspicious", False) else theme.get("text.secondary")
        console.print(f" [{theme.get('text.muted')}]Attachments      [/][{att_style}]{att_name} ({att_flag})[/]{att_extra}")

    # Compact indicators line
    inds = list(getattr(inv, "indicators", None) or [])
    if inds:
        first_ind = safe_truncated_markup(getattr(inds[0], "normalized_value", ""), max(20, w - 30), defang=defang)
        more_ind = f"  {g.bullet}  +{len(inds) - 1} more" if len(inds) > 1 else ""
        console.print(f" [{theme.get('text.muted')}]Indicators ({len(inds)})   [/]{first_ind}{more_ind}")

    # Detailed sections (--full or view)
    if full:
        breakdown = getattr(inv, "score_breakdown", None) or {}
        if breakdown and any(float(v) > 0 for v in breakdown.values()):
            console.print()
            console.print(f" [bold {theme.get('text.primary')}]Score Breakdown[/]")
            console.print(render_signal_bars(breakdown, width=w, theme=theme, glyphs=g))

        if findings:
            console.print()
            console.print(f" [bold {theme.get('text.primary')}]All Findings ({len(findings)})[/]")
            f_tbl = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 1))
            f_tbl.add_column("Sev", width=9, no_wrap=True)
            f_tbl.add_column("Pts", width=5, justify="right", no_wrap=True)
            f_tbl.add_column("Finding", max_width=max(28, w - 20))
            for f in findings:
                sev_raw = safe_str(getattr(f, "severity", "info"), defang=False).upper()
                sev = rich_escape(sev_raw)
                pts = int(getattr(f, "points", 0) or 0)
                desc = safe_markup(getattr(f, "description", ""), defang=defang)
                title = safe_markup(getattr(f, "title", ""), defang=defang)
                sev_style = (
                    theme.get("error")
                    if sev_raw in ("CRITICAL", "HIGH")
                    else (theme.get("warn") if sev_raw == "MEDIUM" else theme.get("text.secondary"))
                )
                f_tbl.add_row(f"[{sev_style}]{sev}[/]", f"+{pts}", f"{title}: {desc}")
            console.print(f_tbl)

        if inds:
            console.print()
            console.print(f" [bold {theme.get('text.primary')}]Indicators ({len(inds)})[/]")
            ind_table = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 1))
            ind_table.add_column("Type", style=theme.get("accent"), width=8, no_wrap=True)
            ind_table.add_column("Verdict", width=11, no_wrap=True)
            ind_table.add_column("Rep", width=5, justify="right", no_wrap=True)
            ind_table.add_column("Value", style=theme.get("text.primary"), max_width=max(24, w - 30))
            for ind in inds[:30]:
                tv_raw = safe_str(getattr(ind, "threat_verdict", "unknown"), defang=False).lower()
                tv = rich_escape(tv_raw)
                rep = getattr(ind, "reputation_score", 0.0) or 0.0
                rep_str = f"{rep * 100:.0f}%" if rep else "-"
                tv_style = (
                    theme.get("error")
                    if tv_raw in ("malicious", "phishing")
                    else (theme.get("warn") if tv_raw == "suspicious" else theme.get("ok") if tv_raw == "benign" else theme.get("text.muted"))
                )
                ind_table.add_row(
                    safe_markup(_ind_type(ind), defang=False),
                    f"[{tv_style}]{tv}[/]",
                    rep_str,
                    safe_markup(getattr(ind, "normalized_value", ""), defang=defang),
                )
            console.print(ind_table)

        if hops:
            console.print()
            console.print(f" [bold {theme.get('text.primary')}]Delivery Timeline[/]")
            console.print(render_delivery_timeline(hops, width=w, theme=theme, glyphs=g, defang=defang))

        if atts:
            console.print()
            console.print(f" [bold {theme.get('text.primary')}]Attachments ({len(atts)})[/]")
            att_tbl = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 1))
            att_tbl.add_column("Filename", max_width=max(16, w // 3))
            att_tbl.add_column("Size", width=9, justify="right", no_wrap=True)
            att_tbl.add_column("Status", width=11, no_wrap=True)
            att_tbl.add_column("SHA-256", style=theme.get("text.muted"), width=18, no_wrap=True)
            for att in atts:
                susp = bool(getattr(att, "is_suspicious", False))
                sha_raw = safe_str(getattr(att, "sha256", ""), defang=False)
                sha = rich_escape((sha_raw[:16] + "..") if len(sha_raw) > 16 else sha_raw)
                att_tbl.add_row(
                    safe_markup(getattr(att, "filename", "attachment"), defang=False),
                    _format_bytes(getattr(att, "size", 0)),
                    f"[{theme.get('error')}]SUSPICIOUS[/]" if susp else f"[{theme.get('ok')}]SAFE[/]",
                    sha,
                )
            console.print(att_tbl)

        audits = list(getattr(inv, "ai_audits", None) or [])
        if audits:
            console.print()
            console.print(f" [bold {theme.get('text.primary')}]AI Advisory Enrichment ({len(audits)})[/]")
            for audit in audits:
                agent = safe_markup(getattr(audit, "agent", "agent"), defang=False)
                model_raw = safe_str(getattr(audit, "model", "unknown"), defang=False)
                model = rich_escape(model_raw)
                val_st = safe_markup(getattr(audit, "validation_status", "unknown"), defang=False)
                mock_tag = " [mock]" if "mock" in model_raw.lower() else ""
                console.print(
                    f"   {g.bullet} [{theme.get('accent')}]{agent}[/] "
                    f"[{theme.get('text.muted')}]({model}{mock_tag} {g.bullet} {val_st})[/]"
                )
    else:
        disp_id_markup = rich_escape(disp_id)
        console.print()
        console.print(
            f" [{theme.get('text.muted')}]{g.pointer} sentinel view {disp_id_markup} --full"
            f"    {g.pointer} sentinel explain --inv {disp_id_markup}[/]"
        )

    if console.record and not no_pager:
        maybe_page(console.export_text(clear=False), console, no_pager=no_pager)
