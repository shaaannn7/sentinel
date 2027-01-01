"""Stage 4 tests: findings output hierarchy, filters, exit codes, and hostile rendering safety."""

from __future__ import annotations

from email.message import EmailMessage
import json
from pathlib import Path
import threading
import time

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.db import session as session_mod
from app.integrations.gmail.oauth import run_oauth_connect
from app.integrations.gmail.token_store import GmailTokenStore
from app.tests.fakes.gmail_fake import FakeGmailMessage, FakeGmailServer, FakeGmailState
from sentinel_cli.main import main as cli_main


def _benign_eml(subject: str = "Weekly Engineering Summary") -> bytes:
    msg = EmailMessage()
    msg["From"] = "Digest <digest@example.com>"
    msg["To"] = "user@example.com"
    msg["Subject"] = subject
    msg["Date"] = "Sun, 13 Dec 2026 11:00:00 +0000"
    msg["Authentication-Results"] = "mx.example.com; spf=pass dkim=pass dmarc=pass"
    msg.set_content("Read summary at https://docs.example.com/weekly")
    return msg.as_bytes()


def _suspicious_eml(subject: str = "Please confirm billing update") -> bytes:
    msg = EmailMessage()
    msg["From"] = "Accounting <accounting@example.com>"
    msg["Reply-To"] = "external-desk@other-vendor.example.net"
    msg["To"] = "user@example.com"
    msg["Subject"] = subject
    msg["Date"] = "Sun, 13 Dec 2026 11:05:00 +0000"
    msg["Authentication-Results"] = "mx.example.com; spf=pass dkim=pass dmarc=fail"
    msg.set_content("Updated schedule document on https://docs.example.com/schedule.")
    return msg.as_bytes()


def _malicious_eml(
    subject: str = "Urgent account suspension",
    sender: str = '"Security (example.com)" <alert@paypa1-auth.example.net>',
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["Reply-To"] = "drop@evil.example.net"
    msg["To"] = "user@example.com"
    msg["Subject"] = subject
    msg["Date"] = "Sun, 13 Dec 2026 11:10:00 +0000"
    msg["Authentication-Results"] = "mx.example.com; spf=fail dkim=fail dmarc=fail"
    msg.set_content("Verify password immediately at http://198.51.100.88/verify?user=alice")
    return msg.as_bytes()


def _direct_get(url: str) -> httpx.Response:
    with httpx.Client(timeout=5.0, follow_redirects=True, trust_env=False) as client:
        return client.get(url)


def _setup_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    server: FakeGmailServer,
) -> GmailTokenStore:
    db_file = tmp_path / "sentinel.db"
    cfg_dir = tmp_path / "cfg"
    test_engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    test_session = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    monkeypatch.setattr(session_mod, "engine", test_engine)
    monkeypatch.setattr(session_mod, "SessionLocal", test_session)
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.example.com")
    monkeypatch.setenv("SENTINEL_CONFIG_DIR", str(cfg_dir))
    monkeypatch.setenv("SENTINEL_GMAIL_DISABLE_KEYRING", "1")
    for k, v in server.env_vars().items():
        if v:
            monkeypatch.setenv(k, v)
        else:
            monkeypatch.delenv(k, raising=False)

    store = GmailTokenStore(config_dir=cfg_dir)

    def _approve(auth_url: str) -> None:
        threading.Thread(target=lambda: _direct_get(auth_url), daemon=True).start()

    run_oauth_connect(store=store, no_browser=True, timeout_seconds=5.0, on_authorize_url=_approve)
    return store


def test_findings_hierarchy_only_threats_plain_and_json(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now_ms = int(time.time() * 1000)
    state = FakeGmailState(
        user_email="triage@example.com",
        messages={
            # Intentionally order benign newest, malicious middle, suspicious oldest
            "m-ben": FakeGmailMessage(
                id="m-ben",
                thread_id="t1",
                internal_date_ms=now_ms - 100,
                raw_bytes=_benign_eml("Clean Digest"),
            ),
            "m-mal": FakeGmailMessage(
                id="m-mal",
                thread_id="t2",
                internal_date_ms=now_ms - 200,
                raw_bytes=_malicious_eml("High Risk Phish"),
            ),
            "m-sus": FakeGmailMessage(
                id="m-sus",
                thread_id="t3",
                internal_date_ms=now_ms - 300,
                raw_bytes=_suspicious_eml("Suspicious Vendor Notice"),
            ),
            "m-bad": FakeGmailMessage(
                id="m-bad",
                thread_id="t4",
                internal_date_ms=now_ms - 400,
                raw_bytes=b"bad",
                override_raw_b64="!!!corrupted!!!",
            ),
        },
    )

    with FakeGmailServer(state=state) as fake:
        _setup_env(monkeypatch, tmp_path, fake)

        # 1. Full table render sorts highest severity first and shows Failed items + next hints
        rc_tbl = cli_main(["gmail", "scan"])
        assert rc_tbl == 0
        captured_tbl = capsys.readouterr()
        out_tbl = captured_tbl.out
        assert "Findings" in out_tbl
        assert "Failed items (1)" in out_tbl
        assert "m-bad (skipped)" in out_tbl
        assert "sentinel view INV-" in out_tbl
        # Verify severity ranking: MALICIOUS appears before BENIGN even though benign arrived later
        assert out_tbl.index("MALICIOUS") < out_tbl.index("Clean Digest")

        # 2. Live stage progress reported real counts on stderr
        assert "Fetching raw RFC 822 messages" in captured_tbl.err
        assert "Analyzing messages locally" in captured_tbl.err

        # 3. --only-threats hides benign & failed rows in table, plain, and JSON while keeping summary counts
        assert cli_main(["gmail", "scan", "--no-incremental", "--only-threats"]) == 0
        threats_tbl = capsys.readouterr().out
        assert "Clean Digest" not in threats_tbl
        assert "High Risk Phish" in threats_tbl
        assert "Threat findings" in threats_tbl

        assert cli_main(["gmail", "scan", "--no-incremental", "--only-threats", "--output", "plain"]) == 0
        plain_out = capsys.readouterr().out
        lines = [ln for ln in plain_out.splitlines() if ln.strip()]
        assert lines
        assert all("Clean Digest" not in ln for ln in lines)

        assert cli_main(["gmail", "scan", "--no-incremental", "--only-threats", "--json"]) == 0
        jdata = json.loads(capsys.readouterr().out)
        assert jdata["verdict_counts"]["benign"] == 1
        assert jdata["verdict_counts"]["malicious"] >= 1
        assert all(i["verdict"] != "benign" for i in jdata["items"])


def test_opt_in_exit_code_matrix_and_no_exit_code_default(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now_ms = int(time.time() * 1000)

    # Case A: Benign mailbox -> exit 0 with --exit-code
    state_benign = FakeGmailState(
        user_email="benign@example.com",
        messages={
            "m1": FakeGmailMessage(
                id="m1", thread_id="t1", internal_date_ms=now_ms - 100, raw_bytes=_benign_eml()
            ),
        },
    )
    with FakeGmailServer(state=state_benign) as fake:
        _setup_env(monkeypatch, tmp_path / "b", fake)
        assert cli_main(["gmail", "scan", "--exit-code", "--json"]) == 0
        capsys.readouterr()

    # Case B: Suspicious mailbox -> exit 2 with --exit-code, exit 0 without --exit-code
    state_sus = FakeGmailState(
        user_email="sus@example.com",
        messages={
            "m1": FakeGmailMessage(
                id="m1", thread_id="t1", internal_date_ms=now_ms - 100, raw_bytes=_suspicious_eml()
            ),
        },
    )
    with FakeGmailServer(state=state_sus) as fake:
        _setup_env(monkeypatch, tmp_path / "s", fake)
        assert cli_main(["gmail", "scan", "--no-incremental", "--json"]) == 0
        out_s = json.loads(capsys.readouterr().out)
        assert out_s["items"][0]["verdict"] == "suspicious"
        assert cli_main(["gmail", "scan", "--no-incremental", "--exit-code", "--json"]) == 2
        capsys.readouterr()

    # Case C: Malicious mailbox -> exit 3 with --exit-code, exit 0 without --exit-code
    state_mal = FakeGmailState(
        user_email="mal@example.com",
        messages={
            "m1": FakeGmailMessage(
                id="m1", thread_id="t1", internal_date_ms=now_ms - 100, raw_bytes=_malicious_eml()
            ),
        },
    )
    with FakeGmailServer(state=state_mal) as fake:
        _setup_env(monkeypatch, tmp_path / "m", fake)
        assert cli_main(["gmail", "scan", "--no-incremental", "--json"]) == 0
        capsys.readouterr()
        assert cli_main(["gmail", "scan", "--no-incremental", "--exit-code", "--json"]) == 3
        capsys.readouterr()

    # Case D: Error (--limit 999 or unauthenticated) -> exit 1
    assert cli_main(["gmail", "scan", "--limit", "999"]) == 1
    capsys.readouterr()


def test_hostile_terminal_sequences_bidi_rich_xss_and_ai_disclosure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now_ms = int(time.time() * 1000)
    hostile_subject = (
        "\x1b[31m\u202eALERT\u200b [bold red]X[/bold red] <script>x</script> http://198.51.100.77"
    )
    hostile_sender = '"\x1b[31mAdmin\x1b[0m [red]X[/red]" <spoof@paypa1-host.example.net>'
    state = FakeGmailState(
        user_email="xss@example.com",
        messages={
            "m-xss": FakeGmailMessage(
                id="m-xss",
                thread_id="t1",
                internal_date_ms=now_ms - 100,
                raw_bytes=_malicious_eml(subject=hostile_subject, sender=hostile_sender),
                label_ids=["INBOX"],
                snippet="\x1b[33m<img src=x onerror=alert(1)>\x1b[0m https://evil.example/z",
            ),
        },
    )

    with FakeGmailServer(state=state) as fake:
        _setup_env(monkeypatch, tmp_path, fake)

        # 1. Mock AI disclosure clearly states nothing leaves machine
        assert cli_main(["gmail", "scan", "--ai"]) == 0
        out_tbl = capsys.readouterr().out
        assert "no message data left this machine" in out_tbl

        # Verify ANSI/OSC/bidi/zero-width stripped, Rich escaped, and URL defanged in table & dry-run
        assert "\x1b" not in out_tbl
        assert "\x07" not in out_tbl
        assert "\u202e" not in out_tbl
        assert "\u200b" not in out_tbl
        assert "[bold red]X[/bold red]" in out_tbl
        assert "hxxp://198[.]51[.]100[.]77" in out_tbl

        # Also check JSON item retrieval + safe HTML export of the scanned Gmail investigation
        assert cli_main(["gmail", "scan", "--no-incremental", "--dry-run"]) == 0
        dry_tbl = capsys.readouterr().out
        assert "\x1b" not in dry_tbl
        assert "hxxps://evil[.]example/z" in dry_tbl

        assert cli_main(["gmail", "scan", "--no-incremental", "--json"]) == 0
        jdata = json.loads(capsys.readouterr().out)
        ext_id = jdata["items"][0]["external_id"]
        assert "hxxp://198[.]51[.]100[.]77" in jdata["items"][0]["subject"]
        html_file = tmp_path / "gmail_export.html"
        assert cli_main(["view", ext_id, "--export", str(html_file)]) == 0
        capsys.readouterr()
        exported_html = html_file.read_text(encoding="utf-8")
        assert "<script>x</script>" not in exported_html
        assert "&lt;script&gt;x&lt;/script&gt;" in exported_html

        # 2. Non-mock TI provider triggers explicit external enrichment disclosure notice
        monkeypatch.setattr(settings, "THREAT_INTEL_PROVIDER", "virustotal")
        assert cli_main(["gmail", "scan", "--no-incremental"]) == 0
        out_ext = capsys.readouterr().out
        assert "External enrichment active" in out_ext
        assert "virustotal" in out_ext
