"""Tests for sentinel_cli design system, sanitization, contrast, and responsive rendering."""

from __future__ import annotations

import json
from types import SimpleNamespace

from rich.console import Console

from sentinel_cli.commands.report import export_safe_html, render_investigation_report
from sentinel_cli.ui.components.banner import SystemStatus, render_banner
from sentinel_cli.ui.glyphs import ASCII_GLYPHS, UNICODE_GLYPHS
from sentinel_cli.ui.safe import defang_text, safe_html, safe_markup, safe_str
from sentinel_cli.ui.theme import check_theme_contrast, get_theme, resolve_theme_name


def test_all_themes_meet_wcag_aa_contrast() -> None:
    assert check_theme_contrast(4.5) == {}


def test_legacy_theme_aliases_resolve_cleanly() -> None:
    assert resolve_theme_name("cyberpunk") == ("neon", True)
    assert resolve_theme_name("matrix") == ("default", True)
    assert resolve_theme_name("nord") == ("default", True)
    assert resolve_theme_name("default") == ("default", False)


def test_hostile_control_sequences_and_markup_stripped() -> None:
    payloads = [
        "\x1b[2J\x1b[Hclear",
        "\x1b]0;pwned-title\x07",
        "\x1b]8;;https://evil.test\x07click\x1b]8;;\x07",
        "\x1b]52;c;ZGF0YQ==\x07",
        "bell\x07back\x08cr\r",
        "[bold red]fake[/] [/",
        "bidi\u202eevil\u202c\u200b",
    ]
    for p in payloads:
        cleaned = safe_str(p, defang=True)
        assert "\x1b" not in cleaned
        assert "\x07" not in cleaned
        assert "\x08" not in cleaned
        assert "\r" not in cleaned
        assert "\u202e" not in cleaned
        assert "\u200b" not in cleaned
        escaped = safe_markup(p, defang=True)
        c = Console(record=True, width=80, color_system=None)
        c.print(escaped)


def test_defang_by_default_and_raw_mode() -> None:
    url = "Visit https://paypa1-example.test/login from 203.0.113.9"
    assert defang_text(url) == "Visit hxxps://paypa1-example[.]test/login from 203[.]0[.]113[.]9"
    assert safe_str(url, defang=False) == url


def test_html_export_escapes_xss(tmp_path) -> None:
    inv = SimpleNamespace(
        id="INV-XSS1",
        verdict="MALICIOUS",
        score=95,
        subject='<script>alert("xss")</script>',
        sender="attacker@evil.test",
        summary="<img src=x onerror=alert(1)>",
        findings=[],
        indicators=[],
    )
    out = tmp_path / "report.html"
    export_safe_html(inv, str(out))
    html_text = out.read_text(encoding="utf-8")
    assert "<script>" not in html_text
    assert "&lt;script&gt;" in html_text


def test_banner_and_report_render_across_widths_and_mono() -> None:
    inv = SimpleNamespace(
        id="INV-TEST1",
        verdict="MALICIOUS",
        score=87,
        confidence="high",
        subject="Urgent [bold red]Verify[/] https://evil.test/login",
        sender="spoof@evil.test",
        summary="Phishing attempt",
        findings=[
            SimpleNamespace(title="SPF/DKIM/DMARC failed", severity="high", description="All failed"),
            SimpleNamespace(title="Suspicious link", severity="medium", description="Mismatch"),
        ],
        authentication_results=[
            SimpleNamespace(mechanism="spf", status="fail"),
            SimpleNamespace(mechanism="dkim", status="fail"),
            SimpleNamespace(mechanism="dmarc", status="fail"),
        ],
        hops=[SimpleNamespace(by_host="mx1.example.test", delay_seconds=1.2)],
        attachments=[SimpleNamespace(filename="invoice.pdf.exe")],
        indicators=[SimpleNamespace(indicator_type="url", normalized_value="https://evil.test/login")],
    )
    st = SystemStatus(
        version="0.4.0",
        demo_mode=True,
        db_kind="SQLite",
        db_ok=True,
        db_error="",
        ai_provider="mock",
        ai_configured=True,
        intel_provider="mock",
        investigation_count=1,
    )
    for width in (60, 80, 120):
        for theme_name in ("default", "light", "high-contrast", "mono"):
            c = Console(record=True, width=width, color_system=None if theme_name == "mono" else "truecolor")
            glyphs = ASCII_GLYPHS if width == 60 else UNICODE_GLYPHS
            pal = get_theme(theme_name)
            render_banner(c, theme=pal, glyphs=glyphs, status=st, show_hints=True)
            render_investigation_report(inv, c, theme=pal, glyphs=glyphs, full=True)
            rendered = c.export_text()
            assert "MALICIOUS" in rendered
            assert "hxxps://evil[.]test/login" in rendered
            assert "\x1b" not in rendered


def test_json_output_is_clean(capsys) -> None:
    inv = SimpleNamespace(
        id="INV-JSON1",
        verdict="BENIGN",
        score=5,
        subject="Hello",
        sender="a@b.com",
        summary="Clean",
        findings=[],
        indicators=[],
    )
    c = Console(record=True, width=80)
    render_investigation_report(inv, c, theme=get_theme("default"), output_mode="json")
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["id"] == "INV-JSON1"
    assert parsed["verdict"] == "BENIGN"
    assert "\x1b" not in out
