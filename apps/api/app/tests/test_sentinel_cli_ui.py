"""Comprehensive tests for SENTINEL CLI/TUI (Section 14):
contrast, snapshots, hostile inputs, JSON/NO_COLOR/piped behavior, exit codes, and PTY teardown.
"""

from __future__ import annotations

import json
import os
import pty
import signal
import subprocess
import sys
import termios
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from rich.console import Console

from sentinel_cli.commands.completion import run_completion
from sentinel_cli.commands.list_cmd import run_list
from sentinel_cli.commands.report import export_safe_html, render_investigation_report, verdict_exit_code
from sentinel_cli.config import load_config
from sentinel_cli.main import main as cli_main
from sentinel_cli.ui.components.banner import SystemStatus, render_banner
from sentinel_cli.ui.components.chips import render_auth_chip
from sentinel_cli.ui.components.gauge import render_gauge
from sentinel_cli.ui.components.motion import verdict_reveal_frames
from sentinel_cli.ui.components.signal_bars import render_signal_bars
from sentinel_cli.ui.components.sparkline import render_sparkline
from sentinel_cli.ui.components.timeline import render_delivery_summary, render_delivery_timeline
from sentinel_cli.ui.components.verdict_card import render_verdict_row
from sentinel_cli.ui.console import detect_color_system, should_animate
from sentinel_cli.ui.glyphs import ASCII_GLYPHS, UNICODE_GLYPHS, get_glyphs
from sentinel_cli.ui.safe import defang_text, safe_markup, safe_str
from sentinel_cli.ui.theme import check_theme_contrast, get_theme, resolve_theme_name

REPO_ROOT = Path(__file__).resolve().parents[4]
SNAPSHOT_DIR = Path(__file__).resolve().parent / "snapshots"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _sample_investigation(
    *,
    inv_id: str = "INV-SNAP0001",
    verdict: str = "MALICIOUS",
    risk_score: float = 87.0,
    n_findings: int = 5,
    subject: str = "Urgent verification https://evil.test/login",
    sender: str = "notice@paypa1-example.test",
) -> SimpleNamespace:
    findings = [
        SimpleNamespace(
            title=f"Finding #{idx + 1}: SPF/DKIM/DMARC anomaly",
            severity="high" if idx == 0 else ("medium" if idx < 3 else "low"),
            category="AUTHENTICATION" if idx == 0 else "DOMAIN",
            description="Deterministic rule evidence mismatch for verification.",
            points=max(5, 30 - idx * 5),
        )
        for idx in range(n_findings)
    ]
    return SimpleNamespace(
        id="00000000-0000-0000-0000-000000000001",
        external_id=inv_id,
        status="completed",
        subject=subject,
        sender=sender,
        verdict=verdict,
        risk_score=risk_score,
        confidence=0.88,
        confidence_level="HIGH",
        summary="Deterministic assessment summary.",
        score_breakdown={"AUTHENTICATION": 30, "DOMAIN": 25, "CONTENT": 12} if n_findings else {},
        score_version="2026.10",
        created_at=datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc),
        findings=findings,
        auth_results=[
            SimpleNamespace(protocol="SPF", result="fail", details={}),
            SimpleNamespace(protocol="DKIM", result="fail", details={}),
            SimpleNamespace(protocol="DMARC", result="fail", details={}),
        ],
        hops=[
            SimpleNamespace(
                hop_number=1,
                from_host="mail-evil.example",
                by_host="mx1.corp.example",
                ip_address="203.0.113.9",
                timestamp="Tue, 01 Dec 2026 12:00:00 +0000",
            ),
            SimpleNamespace(
                hop_number=2,
                from_host="mx1.corp.example",
                by_host="inbox.corp.example",
                ip_address="10.0.0.5",
                timestamp="Tue, 01 Dec 2026 12:00:04 +0000",
            ),
        ],
        artifacts=[
            SimpleNamespace(
                filename="phishing-like.eml",
                file_size=2148,
                attachments=[
                    SimpleNamespace(
                        filename="invoice.pdf.exe",
                        size=4096,
                        mime_type="application/octet-stream",
                        is_suspicious=True,
                        sha256="abcdef0123456789abcdef0123456789",
                    )
                ],
            )
        ],
        indicators=[
            SimpleNamespace(
                type="URL",
                normalized_value="https://203.0.113.9/login",
                threat_verdict="malicious",
                reputation_score=0.95,
            )
        ],
        ai_audits=[
            SimpleNamespace(agent="triage", model="mock-v1", validation_status="validated", output={})
        ],
    )


def _sample_status() -> SystemStatus:
    return SystemStatus(
        version="0.4.0",
        demo_mode=False,
        db_kind="SQLite",
        db_ok=True,
        db_error="",
        ai_provider="mock",
        ai_configured=True,
        intel_provider="mock",
        investigation_count=5,
    )


def _render_snapshot_text(kind: str, width: int, color_system: str | None, theme_name: str, unicode_mode: bool) -> str:
    c = Console(
        record=True,
        width=width,
        height=60,
        color_system=color_system,
        no_color=color_system is None,
        _environ={"TERM": "xterm-256color"},
    )
    pal = get_theme(theme_name)
    g = UNICODE_GLYPHS if unicode_mode else ASCII_GLYPHS
    if kind == "banner":
        render_banner(c, theme=pal, glyphs=g, status=_sample_status(), show_hints=True)
    elif kind == "report_compact":
        render_investigation_report(
            _sample_investigation(),
            c,
            theme=pal,
            glyphs=g,
            full=False,
            no_pager=True,
            elapsed_seconds=0.42,
        )
    elif kind == "report_full":
        render_investigation_report(
            _sample_investigation(),
            c,
            theme=pal,
            glyphs=g,
            full=True,
            no_pager=True,
            elapsed_seconds=0.42,
        )
    elif kind == "report_edge":
        render_investigation_report(
            _sample_investigation(
                inv_id="INV-EDGE0002",
                verdict="BENIGN",
                risk_score=0.0,
                n_findings=0,
                subject="Unicode & long " + ("X" * 120) + " 日本語 🔒",
            ),
            c,
            theme=pal,
            glyphs=g,
            full=False,
            no_pager=True,
        )
    return c.export_text()


def test_all_themes_meet_wcag_aa_contrast() -> None:
    assert check_theme_contrast(4.5) == {}


def test_legacy_theme_aliases_resolve_cleanly() -> None:
    assert resolve_theme_name("cyberpunk") == ("neon", True)
    assert resolve_theme_name("matrix") == ("default", True)
    assert resolve_theme_name("nord") == ("default", True)
    assert resolve_theme_name("crimson") == ("high-contrast", True)
    assert resolve_theme_name("default") == ("default", False)


def test_corrupt_config_recovers_without_crashing(tmp_path: Path, capsys) -> None:
    bad_cfg = tmp_path / "cfg.json"
    bad_cfg.write_text("{not valid json!!!", encoding="utf-8")
    loaded = load_config(bad_cfg)
    assert loaded["theme"] == "default"
    err = capsys.readouterr().err
    assert "corrupt config" in err


def test_hostile_control_sequences_and_markup_stripped() -> None:
    payloads = [
        "\x1b[2J\x1b[H\x1b[5Aclear",
        "\x1bc",
        "\x1b]0;pwned-title\x07",
        "\x1b]8;;https://evil.test\x07click\x1b]8;;\x07",
        "\x1b]52;c;ZGF0YQ==\x07",
        "bell\x07back\x08cr\r",
        "[bold red]fake[/] [link=https://evil]x[/link] [/",
        "bidi\u202eevil\u202c\u2066override\u200b\ufeff",
        "A" * 500,
    ]
    for p in payloads:
        cleaned = safe_str(p, defang=True)
        assert "\x1b" not in cleaned
        assert "\x07" not in cleaned
        assert "\x08" not in cleaned
        assert "\r" not in cleaned
        assert "\u202e" not in cleaned
        assert "\u2066" not in cleaned
        assert "\u200b" not in cleaned
        c = Console(record=True, width=80, color_system=None)
        c.print(safe_markup(p, defang=True))

    inv = _sample_investigation(subject="".join(payloads[:5]), sender="evil@bad.test\x1b[2J")
    c = Console(record=True, width=80, color_system=None)
    render_investigation_report(inv, c, theme=get_theme("default"), glyphs=ASCII_GLYPHS, full=True, no_pager=True)
    rendered = c.export_text()
    assert "\x1b" not in rendered
    assert "\x07" not in rendered
    assert "\x08" not in rendered


def test_defang_by_default_and_raw_mode() -> None:
    url = "Visit https://paypa1-example.test/login from 203.0.113.9"
    assert defang_text(url) == "Visit hxxps://paypa1-example[.]test/login from 203[.]0[.]113[.]9"
    assert safe_str(url, defang=False) == url


def test_html_export_escapes_xss(tmp_path: Path) -> None:
    inv = _sample_investigation(
        subject='<script>alert("xss")</script>',
        sender="attacker@evil.test",
    )
    inv.summary = "<img src=x onerror=alert(1)>"
    out = tmp_path / "report.html"
    export_safe_html(inv, str(out))
    html_text = out.read_text(encoding="utf-8")
    assert "<script>" not in html_text
    assert "&lt;script&gt;" in html_text
    assert "<img " not in html_text
    assert "&lt;img " in html_text


@pytest.mark.parametrize(
    ("kind", "width", "color_system", "theme_name", "unicode_mode", "snap_name"),
    [
        ("banner", 60, "standard", "default", False, "banner_60_ascii"),
        ("banner", 80, "truecolor", "default", True, "banner_80_default"),
        ("banner", 120, "256", "light", True, "banner_120_light"),
        ("banner", 80, None, "mono", False, "banner_80_mono"),
        ("report_compact", 60, "standard", "high-contrast", False, "report_compact_60"),
        ("report_compact", 80, "truecolor", "default", True, "report_compact_80"),
        ("report_full", 120, "truecolor", "default", True, "report_full_120"),
        ("report_compact", 80, None, "mono", True, "report_compact_mono"),
        ("report_edge", 80, "truecolor", "default", True, "report_edge_80"),
    ],
)
def test_golden_snapshots(
    kind: str,
    width: int,
    color_system: str | None,
    theme_name: str,
    unicode_mode: bool,
    snap_name: str,
) -> None:
    rendered = _render_snapshot_text(kind, width, color_system, theme_name, unicode_mode)
    snap_path = SNAPSHOT_DIR / f"{snap_name}.txt"
    assert snap_path.exists(), f"Missing snapshot {snap_path}"
    assert rendered == snap_path.read_text(encoding="utf-8")


def test_data_viz_components_and_motion_final_frame() -> None:
    pal = get_theme("default")
    g_uni = UNICODE_GLYPHS
    g_asc = ASCII_GLYPHS

    # Gauge Unicode & ASCII with threshold ticks
    assert "█" in render_gauge(75, width=20, theme=pal, glyphs=g_uni, show_thresholds=True).plain
    assert "[" in render_gauge(75, width=20, theme=pal, glyphs=g_asc, show_thresholds=True).plain

    # Signal bars & Sparkline & Auth chip & Delivery timeline
    sb = render_signal_bars({"AUTHENTICATION": 25, "DOMAIN": 16}, width=72, theme=pal, glyphs=g_uni)
    assert len(sb.rows) == 2
    assert len(render_sparkline([10, 40, 80, 0], width=10, theme=pal, glyphs=g_uni).plain) == 4
    assert "SPF" in render_auth_chip("SPF", "pass", theme=pal, glyphs=g_uni).plain
    tl = render_delivery_timeline(_sample_investigation().hops, width=80, theme=pal, glyphs=g_uni)
    assert len(tl.renderables) >= 2
    assert "2 hops" in render_delivery_summary(_sample_investigation().hops, theme=pal, glyphs=g_uni).plain

    # Motion reveal final frame equals static render identically
    frames = verdict_reveal_frames("MALICIOUS", 87.0, confidence="high", width=80, theme=pal, glyphs=g_uni)
    static_row = render_verdict_row("MALICIOUS", 87.0, confidence="high", width=80, theme=pal, glyphs=g_uni)
    assert frames[-1].plain == static_row.plain


def test_json_and_plain_outputs_clean_without_ansi(capsys) -> None:
    inv = _sample_investigation(verdict="BENIGN", risk_score=5.0, n_findings=0)
    c = Console(record=True, width=80)
    render_investigation_report(inv, c, theme=get_theme("default"), output_mode="json")
    out_json = capsys.readouterr().out
    parsed = json.loads(out_json)
    assert parsed["id"] == inv.id
    assert parsed["external_id"] == inv.external_id
    assert parsed["risk_score"] == 5.0
    assert "\x1b" not in out_json

    render_investigation_report(inv, c, theme=get_theme("default"), output_mode="plain")
    out_plain = capsys.readouterr().out
    assert out_plain.startswith("INV-SNAP0001\tBENIGN\t5\t")
    assert "\x1b" not in out_plain


def test_exit_codes_and_did_you_mean(tmp_path: Path, capsys) -> None:
    assert verdict_exit_code("benign") == 0
    assert verdict_exit_code("suspicious") == 2
    assert verdict_exit_code("malicious") == 3
    assert verdict_exit_code("phishing") == 3

    rc = cli_main(["analze"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Did you mean 'analyze'?" in err

    with pytest.raises(SystemExit) as exc:
        cli_main(["--thmee"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "Did you mean '--theme'?" in err


def test_cross_terminal_env_matrix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    assert detect_color_system("auto") is None
    assert should_animate() is False

    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("TERM", "dumb")
    assert detect_color_system("auto") is None
    assert get_glyphs().unicode_mode is False
    assert should_animate() is False

    monkeypatch.setenv("TERM", "linux")
    assert get_glyphs().unicode_mode is False

    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("COLORTERM", "truecolor")
    assert detect_color_system("auto") == "truecolor"


def test_completion_outputs(capsys) -> None:
    for shell in ("bash", "zsh", "fish"):
        assert run_completion(shell) == 0
        out = capsys.readouterr().out
        assert "sentinel" in out


def test_cli_subprocess_fixtures_nocolor_json_and_pty_teardown(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_test.db"
    up_dir = tmp_path / "uploads"
    up_dir.mkdir()
    env = dict(
        os.environ,
        DATABASE_URL=f"sqlite:///{db_file}",
        UPLOAD_DIR=str(up_dir),
        NO_COLOR="1",
        TRUSTED_AUTHSERV_IDS="mx.example",
        PYTHONPATH=str(REPO_ROOT / "apps" / "api"),
    )
    phish = FIXTURES_DIR / "phishing-like.eml"
    attach = FIXTURES_DIR / "attachment-risk.eml"

    # 1. --json clean on stdout (even when NO_COLOR/TERM set)
    p = subprocess.run(
        [sys.executable, str(REPO_ROOT / "apps" / "api" / "cli.py"), "--no-banner", "analyze", str(phish), "--json", "--exit-code"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert p.returncode == 3
    assert "\x1b" not in p.stdout
    data = json.loads(p.stdout)
    assert data["verdict"].lower() == "phishing"
    assert "auth_results" in data and "score_breakdown" in data

    # 2. attachment-risk.eml renders cleanly without crashing (score 30 -> SUSPICIOUS, exit 2)
    p_att = subprocess.run(
        [sys.executable, str(REPO_ROOT / "apps" / "api" / "cli.py"), "analyze", str(attach), "--full", "--exit-code"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert p_att.returncode == 2
    assert "invoice.pdf.exe" in p_att.stdout
    assert "\x1b" not in p_att.stdout

    # 3. Real PTY interactive teardown on SIGINT, SIGTERM, and Ctrl-D preserves termios ECHO
    for mode in ("ctrl_d", "sigint", "sigterm"):
        master_fd, slave_fd = pty.openpty()
        try:
            attrs_before = termios.tcgetattr(slave_fd)
            proc = subprocess.Popen(
                [sys.executable, str(REPO_ROOT / "apps" / "api" / "cli.py"), "--no-banner", "--no-animation", "interactive"],
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=dict(env, TERM="xterm-256color"),
                close_fds=True,
                start_new_session=True,
            )
            os.close(slave_fd)
            import select
            buf = b""
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and b"sentinel" not in buf:
                rlist, _, _ = select.select([master_fd], [], [], 0.1)
                if rlist:
                    try:
                        chunk = os.read(master_fd, 4096)
                        if not chunk:
                            break
                        buf += chunk
                    except OSError:
                        break
            assert b"sentinel" in buf
            if mode == "ctrl_d":
                os.write(master_fd, b"\x04")
                rc = proc.wait(timeout=5)
                assert rc == 0
            elif mode == "sigint":
                proc.send_signal(signal.SIGINT)
                rc = proc.wait(timeout=5)
                assert rc == 0
            else:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
            attrs_after = termios.tcgetattr(master_fd)
            assert bool(attrs_after[3] & termios.ECHO) == bool(attrs_before[3] & termios.ECHO)
        finally:
            os.close(master_fd)


def test_report_preserves_literal_rich_tags_without_markup_injection() -> None:
    inv = _sample_investigation(
        inv_id="INV-[red]1[/]",
        subject="Verify [bold red]FAKE[/] [link=https://evil.example]click[/link] [/",
        sender="spoof[/][black on white]@bad.example",
        n_findings=2,
    )
    inv.findings = [
        SimpleNamespace(
            title="[bold red]Spoofed[/] [/",
            severity="high[/]",
            category="AUTHENTICATION",
            description="Payload [/][red]https://evil.example/a[/red] [/",
            points=30,
        ),
    ]
    inv.indicators = [
        SimpleNamespace(
            type="URL[/]",
            normalized_value="https://evil.example/[red]p[/red]",
            threat_verdict="malicious[/]",
            reputation_score=0.95,
        ),
    ]
    inv.artifacts[0].attachments[0].filename = "doc[red].pdf[/].exe"
    inv.ai_audits = [
        SimpleNamespace(
            agent="triage[/]",
            model="[yellow]mock[/]",
            validation_status="ok[/]",
            output={},
        ),
    ]

    for width, full in ((70, False), (100, False), (100, True)):
        c = Console(record=True, width=width, color_system="truecolor")
        render_investigation_report(
            inv,
            c,
            theme=get_theme("default"),
            glyphs=ASCII_GLYPHS,
            full=full,
            no_pager=True,
        )
        out = c.export_text()
        assert "[bold red]" in out
        assert "[black on white]" in out
        assert "doc[red].pdf[/].exe" in out
        if full:
            assert "[red]p[/red]" in out
            assert "[yellow]mock[/]" in out


def test_explain_escapes_rich_tags_in_errors_narrative_and_features(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sentinel_cli.commands.explain_cmd import run_explain

    eml = tmp_path / "sample.eml"
    eml.write_bytes(b"From: a@example.com\nTo: b@example.com\nSubject: Hi\n\nBody\n")

    fake_report = SimpleNamespace(
        verdict="MALICIOUS",
        risk_score=91.0,
        confidence=0.92,
        ml_label="phishing[/][red]",
        ml_confidence=0.94,
        narrative="Trigger [bold red]fake[/] https://evil.example [/",
        top_features=[
            SimpleNamespace(
                name="hdr_[red]x[/]",
                value=1.0,
                importance=0.42,
                direction="increases_risk",
                description="Matched [/][on white]rule[/] https://evil.example",
            )
        ],
        raw_proba={},
    )
    monkeypatch.setattr("app.brain.explainer.explain", lambda *a, **kw: fake_report)

    c = Console(record=True, width=100, color_system="truecolor")
    err_c = Console(record=True, width=100, stderr=True, color_system="truecolor")
    rc = run_explain(c, err_c, theme=get_theme("default"), file_path=str(eml))
    assert rc == 0
    out = c.export_text()
    assert "[bold red]fake[/]" in out
    assert "phishing[/][red]" in out
    assert "hdr_[red]x[/]" in out
    assert "[/][on white]rule[/]" in out

    missing_rc = run_explain(
        c,
        err_c,
        theme=get_theme("default"),
        file_path=str(tmp_path / "missing[red].eml"),
    )
    assert missing_rc == 1
    assert "missing[red].eml" in err_c.export_text()
