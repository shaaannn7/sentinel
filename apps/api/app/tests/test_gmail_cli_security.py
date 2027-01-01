"""Stage 5 security tests: host isolation, SSRF/redirect defense, AST invariants, and inbox deprecation."""

from __future__ import annotations

import ast
from email.message import EmailMessage
import json
import logging
from pathlib import Path
import threading
import time

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.db import session as session_mod
from app.integrations.gmail.config import GmailConfigError, resolve_gmail_endpoints
from app.integrations.gmail.client import GmailClientError, GmailReadOnlyClient
from app.integrations.gmail.oauth import run_oauth_connect
from app.integrations.gmail.token_store import GmailTokenStore
from app.tests.fakes.gmail_fake import FakeGmailMessage, FakeGmailServer, FakeGmailState
from sentinel_cli.main import main as cli_main


def _direct_get(url: str) -> httpx.Response:
    with httpx.Client(timeout=5.0, follow_redirects=False, trust_env=False) as client:
        resp = client.get(url)
        if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
            return client.get(resp.headers["location"])
        return resp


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


def test_gmail_scan_contacts_only_fake_loopback_host_no_body_url_fetches(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    msg = EmailMessage()
    msg["From"] = "Attacker <phish@evil-tracker.example.net>"
    msg["To"] = "user@example.com"
    msg["Subject"] = "Trackable beacon test"
    msg["Authentication-Results"] = "mx.example.com; spf=fail dkim=fail dmarc=fail"
    msg.set_content(
        "Click tracking pixel https://evil-beacon.example.com/pixel?id=12345 or "
        "http://169.254.169.254/latest/meta-data/."
    )

    state = FakeGmailState(
        user_email="netguard@example.com",
        messages={
            "m-net": FakeGmailMessage(
                id="m-net",
                thread_id="t1",
                internal_date_ms=int(time.time() * 1000) - 100,
                raw_bytes=msg.as_bytes(),
                label_ids=["INBOX"],
            ),
        },
    )

    seen_hosts: set[str] = set()
    orig_send = httpx.Client.send

    def _spy_send(self, request: httpx.Request, *args, **kwargs):
        seen_hosts.add((request.url.host or "").lower())
        return orig_send(self, request, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "send", _spy_send)

    with FakeGmailServer(state=state) as fake:
        _setup_env(monkeypatch, tmp_path, fake)
        assert cli_main(["gmail", "scan", "--ai", "--json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["counts"]["analyzed"] == 1
        assert cli_main(["gmail", "disconnect", "--json"]) == 0
        capsys.readouterr()

    assert seen_hosts == {"127.0.0.1"}


@pytest.mark.parametrize(
    ("env_name", "bad_url"),
    [
        ("GMAIL_API_BASE", "http://169.254.169.254/latest/meta-data"),
        ("GMAIL_API_BASE", "http://metadata.google.internal"),
        ("GOOGLE_OAUTH_BASE", "https://accounts.google.com@evil.example.net"),
        ("GOOGLE_AUTH_BASE", "http://[::1]:8080@evil.example.net"),
        ("GMAIL_API_BASE", "https://gmail.googleapis.com:8443/custom"),
        ("GOOGLE_AUTH_BASE", "https://accounts.google.com/custom"),
    ],
)
def test_ssrf_endpoint_override_bypasses_blocked(
    monkeypatch: pytest.MonkeyPatch, env_name: str, bad_url: str
) -> None:
    monkeypatch.setenv(env_name, bad_url)
    with pytest.raises(GmailConfigError):
        resolve_gmail_endpoints()


def test_gmail_api_client_never_follows_302_redirects(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with FakeGmailServer() as fake:
        store = _setup_env(monkeypatch, tmp_path, fake)
        fake.state.queued_api_errors.append(
            (302, {"redirect": "blocked"}, {"Location": "http://169.254.169.254/latest"})
        )
        with GmailReadOnlyClient(store, max_retries=0) as client:
            with pytest.raises(GmailClientError, match="HTTP 302"):
                client.get_profile()


def test_gmail_package_static_ast_invariants() -> None:
    """Prove statically that Gmail modules contain zero write HTTP verbs or unsafe TLS settings."""
    gmail_pkg = Path(__file__).resolve().parents[2] / "app" / "integrations" / "gmail"
    cfg_src = (gmail_pkg / "config.py").read_text(encoding="utf-8")
    assert 'GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"' in cfg_src

    for py_path in sorted(gmail_pkg.glob("*.py")):
        src = py_path.read_text(encoding="utf-8")
        tree = ast.parse(src, str(py_path))
        assert "verify=False" not in src
        assert "follow_redirects=True" not in src
        if py_path.name == "client.py":
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in {"post", "put", "patch", "delete"}
        if py_path.name == "oauth.py":
            assert "GMAIL_READONLY_SCOPE" in src
            for node in tree.body:
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id != "_WRITE_OR_BROAD_MAIL_SCOPES":
                            seg = ast.get_source_segment(src, node) or ""
                            assert "mail.google.com" not in seg
                            assert "gmail.modify" not in seg


def test_body_canary_never_leaks_to_logs_or_html_export(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    canary_body = "BODY_CANARY_CONFIDENTIAL_PAYLOAD_99331"
    msg = EmailMessage()
    msg["From"] = "Sender <alerts@paypa1-test.example.net>"
    msg["To"] = "analyst@example.com"
    msg["Subject"] = "Canary body leak test"
    msg["Authentication-Results"] = "mx.example.com; spf=fail dkim=fail dmarc=fail"
    msg.set_content(f"Sensitive content: {canary_body} https://example.net/reset")

    state = FakeGmailState(
        user_email="bodycanary@example.com",
        messages={
            "m-canary": FakeGmailMessage(
                id="m-canary",
                thread_id="t1",
                internal_date_ms=int(time.time() * 1000) - 100,
                raw_bytes=msg.as_bytes(),
                snippet="Sensitive content...",
            ),
        },
    )

    log_lines: list[str] = []

    class _MemHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            log_lines.append(self.format(record))

    h = _MemHandler(level=logging.DEBUG)
    root = logging.getLogger()
    root.addHandler(h)
    try:
        with FakeGmailServer(state=state) as fake:
            _setup_env(monkeypatch, tmp_path, fake)
            assert cli_main(["gmail", "scan", "--json"]) == 0
            scan_out = capsys.readouterr().out
            ext_id = json.loads(scan_out)["items"][0]["external_id"]

            html_path = tmp_path / "report.html"
            assert cli_main(["view", ext_id, "--export", str(html_path)]) == 0
            view_out = capsys.readouterr().out
            exported_html = html_path.read_text(encoding="utf-8")

            combined = "\n".join([scan_out, view_out, exported_html, *log_lines])
            assert canary_body not in combined
    finally:
        root.removeHandler(h)


def test_inbox_command_works_and_deprecates_gmail_preset(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_file = tmp_path / "inbox_test.db"
    test_engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    test_session = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    monkeypatch.setattr(session_mod, "engine", test_engine)
    monkeypatch.setattr(session_mod, "SessionLocal", test_session)
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("SENTINEL_CONFIG_DIR", str(tmp_path / "cfg"))

    with pytest.raises(SystemExit) as exc:
        cli_main(["inbox", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "deprecated" in help_text.lower()
    assert "sentinel gmail" in help_text

    import cli as legacy_cli

    assert "DEPRECATED" in legacy_cli.IMAP_PRESETS["gmail"]["label"]

    class _FakeIMAP:
        def select(self, _folder: str):
            return ("OK", [b"0"])

        def logout(self):
            return ("BYE", [])

    monkeypatch.setattr("getpass.getpass", lambda _prompt: "dummy-app-pw")
    monkeypatch.setattr(legacy_cli, "_imap_connect", lambda *args, **kwargs: _FakeIMAP())
    monkeypatch.setattr(legacy_cli, "_show_inbox_and_prompt", lambda *args, **kwargs: None)

    rc = cli_main(["inbox", "--provider", "gmail", "--user", "test@example.com"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "deprecated" in (captured.err + captured.out).lower()
    assert "sentinel gmail connect" in (captured.err + captured.out)
