"""Stage 2 tests: read-only Gmail REST client, Alembic migration, scan pipeline, and analyze parity."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from email.message import EmailMessage
import json
import logging
from pathlib import Path
import threading
import time
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.db import session as session_mod
from app.db.tenant import ALL_TENANT_OWNED_TABLES, build_postgres_rls_statements
from app.integrations.gmail.client import (
    GmailHistoryExpiredError,
    GmailMessageMalformedError,
    GmailMessageOversizedError,
    GmailReadOnlyClient,
    GmailReadOnlyViolationError,
    decode_gmail_raw,
    validate_readonly_request,
)
from app.integrations.gmail.oauth import run_oauth_connect
from app.integrations.gmail.scan import (
    GmailScanConfigError,
    GmailScanOptions,
    build_scan_query,
    run_gmail_scan,
)
from app.integrations.gmail.token_store import GmailTokenStore
from app.models.gmail import GmailAccount
from app.models.investigation import Investigation
from app.models.tenant import DEFAULT_TENANT_ID
from app.tests.fakes.gmail_fake import FakeGmailMessage, FakeGmailServer, FakeGmailState
from sentinel_cli.main import main as cli_main


def _make_benign_eml(subject: str = "Weekly Engineering Digest") -> bytes:
    msg = EmailMessage()
    msg["From"] = "Newsletter <news@example.com>"
    msg["To"] = "analyst@example.com"
    msg["Subject"] = subject
    msg["Date"] = "Sun, 13 Dec 2026 09:00:00 +0000"
    msg["Message-ID"] = "<digest-001@example.com>"
    msg["Authentication-Results"] = "mx.example.com; spf=pass dkim=pass dmarc=pass"
    msg.set_content(
        "Hello team,\n\nRead the updated architecture guide at https://docs.example.com/guide.\n"
    )
    return msg.as_bytes()


def _make_phishing_eml(
    subject: str = "Urgent: Verify your account credentials immediately",
    body_token: str = "verification-code-example",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = '"Account Security (example.com)" <alert@paypa1-security.example.net>'
    msg["Reply-To"] = "collector@drop-mail.example.net"
    msg["To"] = "analyst@example.com"
    msg["Subject"] = subject
    msg["Date"] = "Sun, 13 Dec 2026 09:30:00 +0000"
    msg["Message-ID"] = "<phish-002@paypa1-security.example.net>"
    msg["Received"] = "from unknown.example.net ([198.51.100.42]) by mx.example.com"
    msg["Authentication-Results"] = "mx.example.com; spf=fail dkim=fail dmarc=fail"
    msg.set_content(
        f"Your account is suspended. Verify password immediately ({body_token}): "
        "http://198.51.100.42/login/verify\n"
    )
    return msg.as_bytes()


def _make_risky_attachment_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "Billing <billing@vendor-docs.example.net>"
    msg["Reply-To"] = "payments@other-domain.example.com"
    msg["To"] = "analyst@example.com"
    msg["Subject"] = "Overdue Invoice #8841 - action needed"
    msg["Date"] = "Sun, 13 Dec 2026 09:45:00 +0000"
    msg["Message-ID"] = "<inv-8841@vendor-docs.example.net>"
    msg["Authentication-Results"] = "mx.example.com; spf=softfail dkim=none dmarc=fail"
    msg.set_content("Please open the attached invoice document today.")
    msg.add_attachment(
        b"MZfake-pe-header-for-test-only",
        maintype="application",
        subtype="octet-stream",
        filename="Invoice_8841.pdf.exe",
    )
    return msg.as_bytes()


def _direct_get(url: str, *, follow_redirects: bool = True, timeout: float = 5.0) -> httpx.Response:
    with httpx.Client(timeout=timeout, follow_redirects=follow_redirects, trust_env=False) as client:
        return client.get(url)


def _setup_fake_and_db(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    server: FakeGmailServer,
) -> tuple[Path, Path]:
    db_file = tmp_path / "sentinel.db"
    cfg_dir = tmp_path / "cfg"
    uploads_dir = tmp_path / "uploads"

    test_engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    test_session = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    monkeypatch.setattr(session_mod, "engine", test_engine)
    monkeypatch.setattr(session_mod, "SessionLocal", test_session)
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(uploads_dir))
    monkeypatch.setattr(settings, "STORE_RAW_EMAIL", True)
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
    return db_file, cfg_dir


# ---------------------------------------------------------------------------
# 1. Alembic Migration & Schema Integrity
# ---------------------------------------------------------------------------


def test_gmail_migration_empty_and_populated_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from alembic import command
    from alembic.config import Config

    monkeypatch.delenv("DATABASE_URL", raising=False)

    # Case A: Clean upgrade from base to head on empty DB, then downgrade
    empty_db = tmp_path / "empty_gmail.db"
    cfg_empty = Config("alembic.ini")
    cfg_empty.set_main_option("sqlalchemy.url", f"sqlite:///{empty_db}")
    command.upgrade(cfg_empty, "38907ae8a829")
    eng_empty = create_engine(f"sqlite:///{empty_db}")
    with eng_empty.begin() as conn:
        conn.execute(
            text("ALTER TABLE investigations ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'")
        )
    command.stamp(cfg_empty, "20261004_score_version")
    command.upgrade(cfg_empty, "head")

    insp_empty = inspect(eng_empty)
    assert "gmail_accounts" in insp_empty.get_table_names()
    inv_cols_empty = {c["name"] for c in insp_empty.get_columns("investigations")}
    assert {
        "source",
        "gmail_account_id",
        "gmail_message_id",
        "gmail_thread_id",
        "gmail_label_ids",
        "gmail_internal_date",
    }.issubset(inv_cols_empty)
    eng_empty.dispose()

    # Case B: Populated DB at 20261207_phase7 -> upgrade -> verify preserved -> downgrade cleanly
    pop_db = tmp_path / "populated_gmail.db"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{pop_db}")
    command.upgrade(cfg, "38907ae8a829")
    engine = create_engine(f"sqlite:///{pop_db}")
    with engine.begin() as conn:
        conn.execute(
            text("ALTER TABLE investigations ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'")
        )
    command.stamp(cfg, "20261004_score_version")
    command.upgrade(cfg, "20261207_phase7")

    now_iso = datetime.now(timezone.utc).isoformat()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO investigations (id, tenant_id, external_id, status, verdict, risk_score, confidence, "
                "confidence_level, score_breakdown, score_version, analysis_warnings, created_at, updated_at) "
                "VALUES ('inv-keep-1', :tid, 'INV-KEEP1', 'completed', 'benign', 5.0, 90.0, 'HIGH', "
                "'{}', '2026.10', '[]', :ts, :ts)"
            ),
            {"tid": DEFAULT_TENANT_ID, "ts": now_iso},
        )

    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT external_id, source, gmail_account_id FROM investigations WHERE id = 'inv-keep-1'")
        ).one()
        assert row[0] == "INV-KEEP1"
        assert row[1] == "upload"
        assert row[2] is None

    # Verify Postgres RLS helper covers gmail_accounts
    assert "gmail_accounts" in ALL_TENANT_OWNED_TABLES
    rls_sql = "\n".join(build_postgres_rls_statements(ALL_TENANT_OWNED_TABLES))
    assert "gmail_accounts_tenant_isolation" in rls_sql

    command.downgrade(cfg, "20261207_phase7")
    insp_down = inspect(engine)
    assert "gmail_accounts" not in insp_down.get_table_names()
    assert "gmail_message_id" not in {c["name"] for c in insp_down.get_columns("investigations")}
    with engine.connect() as conn:
        assert (
            conn.execute(text("SELECT external_id FROM investigations WHERE id = 'inv-keep-1'")).scalar_one()
            == "INV-KEEP1"
        )
    engine.dispose()


# ---------------------------------------------------------------------------
# 2. Strict Read-Only HTTP Client Guard & Resilience
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
def test_readonly_client_blocks_non_get_methods(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, method: str
) -> None:
    with FakeGmailServer() as fake:
        _, cfg_dir = _setup_fake_and_db(monkeypatch, tmp_path, fake)
        store = GmailTokenStore(config_dir=cfg_dir)
        before_count = len(fake.state.requests_log)
        with GmailReadOnlyClient(store) as client:
            with pytest.raises(GmailReadOnlyViolationError):
                client.request(method, "/gmail/v1/users/me/profile")
        assert len(fake.state.requests_log) == before_count


@pytest.mark.parametrize(
    "bad_path",
    [
        "/gmail/v1/users/me/messages/send",
        "/gmail/v1/users/me/messages/m1/modify",
        "/gmail/v1/users/me/messages/m1/trash",
        "/gmail/v1/users/me/messages/m1/delete",
        "/gmail/v1/users/me/messages/batchModify",
        "/gmail/v1/users/me/messages/batchDelete",
        "/gmail/v1/users/me/labels",
        "/gmail/v1/users/me/drafts",
        "/gmail/v1/users/me/settings/sendAs",
        "/gmail/v1/users/other@example.com/messages",
        "/gmail/v1/users/me/messages/..%2fsend",
        "/gmail/v1/users/me/messages/m1?format=raw",
        "https://evil.example.com/gmail/v1/users/me/profile",
    ],
)
def test_readonly_client_blocks_non_allowlisted_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_path: str
) -> None:
    with pytest.raises(GmailReadOnlyViolationError):
        validate_readonly_request("GET", bad_path)

    with FakeGmailServer() as fake:
        _, cfg_dir = _setup_fake_and_db(monkeypatch, tmp_path, fake)
        store = GmailTokenStore(config_dir=cfg_dir)
        before_count = len(fake.state.requests_log)
        with GmailReadOnlyClient(store) as client:
            with pytest.raises(GmailReadOnlyViolationError):
                client.request("GET", bad_path)
        assert len(fake.state.requests_log) == before_count


def test_base64url_decoding_bounds_and_malformed_rejection() -> None:
    sample = b"From: a@example.com\r\nSubject: Hi\r\n\r\nBody"
    encoded = base64.urlsafe_b64encode(sample).decode("ascii").rstrip("=")
    assert decode_gmail_raw(encoded, max_bytes=4096) == sample

    with pytest.raises(GmailMessageMalformedError):
        decode_gmail_raw("", max_bytes=4096)

    with pytest.raises(GmailMessageMalformedError):
        decode_gmail_raw("!!!not-base64!!!", max_bytes=4096)

    with pytest.raises(GmailMessageOversizedError):
        decode_gmail_raw(encoded, max_bytes=10)


def test_client_handles_401_refresh_429_retry_after_and_404_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sleeps: list[float] = []
    with FakeGmailServer() as fake:
        _, cfg_dir = _setup_fake_and_db(monkeypatch, tmp_path, fake)
        store = GmailTokenStore(config_dir=cfg_dir)

        # Invalidate access token on server while client thinks it is still fresh -> 401 -> refresh -> retry 200
        fake.state.valid_access_tokens.clear()
        fake.state.queued_api_errors.append(
            (
                429,
                {"error": {"code": 429, "message": "Rate limit exceeded"}},
                {"Retry-After": "0.02"},
            )
        )
        fake.state.queued_api_errors.append(
            (
                403,
                {"error": {"code": 403, "errors": [{"reason": "userRateLimitExceeded"}]}},
                {},
            )
        )

        with GmailReadOnlyClient(
            store,
            base_backoff_seconds=0.01,
            max_backoff_seconds=0.05,
            sleep_fn=sleeps.append,
        ) as client:
            prof = client.get_profile()
            assert prof.email_address == fake.state.user_email
            assert fake.state.refresh_count == 1
            assert len(sleeps) >= 2

            fake.state.oldest_valid_history_id = 5000
            with pytest.raises(GmailHistoryExpiredError):
                client.list_history(start_history_id="100")


# ---------------------------------------------------------------------------
# 3. Query Builder Validation
# ---------------------------------------------------------------------------


def test_scan_query_builder_labels_spam_since_and_limit() -> None:
    q, lbls, spam = build_scan_query(GmailScanOptions())
    assert q == "newer_than:7d"
    assert lbls == ("INBOX",)
    assert spam is False

    q2, lbls2, spam2 = build_scan_query(GmailScanOptions(include_spam=True, since="2026-12-01"))
    assert "after:2026/12/01" in q2
    assert "-in:trash" in q2
    assert lbls2 == ()
    assert spam2 is True

    q3, lbls3, spam3 = build_scan_query(
        GmailScanOptions(query="invoice", labels=("INBOX", "IMPORTANT"), since="2026-12-01T12:00:00Z")
    )
    assert "(invoice) after:" in q3
    assert lbls3 == ("INBOX", "IMPORTANT")
    assert spam3 is False

    with pytest.raises(GmailScanConfigError, match="between 1 and 500"):
        build_scan_query(GmailScanOptions(limit=501))

    with pytest.raises(GmailScanConfigError, match="--since"):
        build_scan_query(GmailScanOptions(since="not-a-date"))


# ---------------------------------------------------------------------------
# 4. Parity With `analyze`, Pagination, Dry-Run, Dedup, Partial Failures & Security
# ---------------------------------------------------------------------------


def test_scan_matches_analyze_verdict_and_score_parity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    benign_bytes = _make_benign_eml()
    phish_bytes = _make_phishing_eml()
    attach_bytes = _make_risky_attachment_eml()

    now_ms = int(time.time() * 1000)
    state = FakeGmailState(
        user_email="parity@example.com",
        max_page_size=2,  # Force nextPageToken pagination across 3 messages
        messages={
            "m-benign": FakeGmailMessage(
                id="m-benign",
                thread_id="t-1",
                internal_date_ms=now_ms - 1000,
                raw_bytes=benign_bytes,
                label_ids=["INBOX"],
                snippet="Architecture guide",
            ),
            "m-phish": FakeGmailMessage(
                id="m-phish",
                thread_id="t-2",
                internal_date_ms=now_ms - 500,
                raw_bytes=phish_bytes,
                label_ids=["INBOX"],
                snippet="Verify account immediately",
            ),
            "m-attach": FakeGmailMessage(
                id="m-attach",
                thread_id="t-3",
                internal_date_ms=now_ms - 200,
                raw_bytes=attach_bytes,
                label_ids=["INBOX"],
                snippet="Overdue invoice",
            ),
        },
    )

    # First analyze the same raw bytes directly with `sentinel analyze` in an isolated DB
    analyze_results: dict[str, tuple[str, float, str, int]] = {}
    analyze_db = tmp_path / "analyze_ref.db"
    ref_engine = create_engine(f"sqlite:///{analyze_db}", connect_args={"check_same_thread": False})
    ref_session = sessionmaker(autocommit=False, autoflush=False, bind=ref_engine)
    monkeypatch.setattr(session_mod, "engine", ref_engine)
    monkeypatch.setattr(session_mod, "SessionLocal", ref_session)
    monkeypatch.setattr(settings, "UPLOAD_DIR", str(tmp_path / "ref_uploads"))

    for key, raw in (("m-benign", benign_bytes), ("m-phish", phish_bytes), ("m-attach", attach_bytes)):
        eml_path = tmp_path / f"{key}.eml"
        eml_path.write_bytes(raw)
        rc = cli_main(["analyze", str(eml_path), "--json"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        with ref_session() as db:
            inv = db.query(Investigation).filter(Investigation.external_id == out["external_id"]).one()
            analyze_results[key] = (
                inv.verdict,
                float(inv.risk_score),
                inv.confidence_level,
                len(inv.findings),
            )
    ref_engine.dispose()

    # Now scan those exact messages via Gmail fake server
    with FakeGmailServer(state=state) as fake:
        _setup_fake_and_db(monkeypatch, tmp_path / "scan_env", fake)
        rc_scan = cli_main(["gmail", "scan", "--limit", "50", "--json"])
        assert rc_scan == 0
        scan_data = json.loads(capsys.readouterr().out)

        assert scan_data["counts"] == {
            "candidates": 3,
            "analyzed": 3,
            "skipped_duplicate": 0,
            "failed": 0,
            "transient_failed": 0,
        }
        assert len(fake.state.listed_queries) >= 2  # Verified nextPageToken pagination
        for item in scan_data["items"]:
            mid = item["message_id"]
            with session_mod.SessionLocal() as db:
                inv = db.query(Investigation).filter(Investigation.id == item["investigation_id"]).one()
                assert inv.source == "gmail"
                assert inv.gmail_message_id == mid
                actual = (inv.verdict, float(inv.risk_score), inv.confidence_level, len(inv.findings))
                assert actual == analyze_results[mid], f"Parity mismatch for {mid}: {actual} vs {analyze_results[mid]}"

        # Verify ZERO write methods or non-allowlisted API paths touched FakeGmailServer
        api_reqs = [r for r in fake.state.requests_log if r["path"].startswith("/gmail/v1/")]
        assert api_reqs
        assert all(r["method"] == "GET" for r in api_reqs)


def test_dry_run_dedup_force_spam_limit_and_partial_failures(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now_ms = int(time.time() * 1000)
    canary_body = "CANARY_GMAIL_BODY_DO_NOT_LOG_4411"
    hostile_subject = "\x1b[31mALERT\x1b[0m [red]pwn[/red] http://198.51.100.77/steal"

    state = FakeGmailState(
        user_email="ops@example.com",
        messages={
            "m-ok": FakeGmailMessage(
                id="m-ok",
                thread_id="t-ok",
                internal_date_ms=now_ms - 100,
                raw_bytes=_make_phishing_eml(subject=hostile_subject, body_token=canary_body),
                label_ids=["INBOX"],
                snippet="Alert preview",
            ),
            "m-spam": FakeGmailMessage(
                id="m-spam",
                thread_id="t-sp",
                internal_date_ms=now_ms - 200,
                raw_bytes=_make_phishing_eml(subject="Spam Phish Prize"),
                label_ids=["SPAM"],
                snippet="Claim prize",
            ),
            "m-huge": FakeGmailMessage(
                id="m-huge",
                thread_id="t-hg",
                internal_date_ms=now_ms - 300,
                raw_bytes=b"From: huge@example.com\r\n\r\nhuge",
                label_ids=["INBOX"],
                size_estimate=settings.MAX_UPLOAD_SIZE + 4096,
                snippet="Oversized payload",
            ),
            "m-bad": FakeGmailMessage(
                id="m-bad",
                thread_id="t-bd",
                internal_date_ms=now_ms - 400,
                raw_bytes=b"placeholder",
                label_ids=["INBOX"],
                override_raw_b64="!!!corrupted-base64!!!",
                snippet="Corrupted payload",
            ),
        },
    )

    log_lines: list[str] = []

    class _CapHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            log_lines.append(self.format(record))

    handler = _CapHandler(level=logging.DEBUG)
    root = logging.getLogger()
    root.addHandler(handler)

    try:
        with FakeGmailServer(state=state) as fake:
            _setup_fake_and_db(monkeypatch, tmp_path, fake)

            # 1. Dry-run: must ONLY inspect metadata, zero raw fetches, zero DB investigations
            rc_dry = cli_main(["gmail", "scan", "--dry-run", "--json"])
            assert rc_dry == 0
            dry_out = json.loads(capsys.readouterr().out)
            assert dry_out["dry_run"] is True
            assert fake.state.raw_get_ids == []
            assert {i["message_id"]: i["status"] for i in dry_out["items"]} == {
                "m-ok": "dry_run_new",
                "m-huge": "dry_run_oversized",
                "m-bad": "dry_run_new",
            }
            with session_mod.SessionLocal() as db:
                assert db.query(Investigation).count() == 0

            # 2. First real scan (default INBOX excludes SPAM; huge never downloads raw; bad fails cleanly; ok commits!)
            rc_scan1 = cli_main(["gmail", "scan", "--json"])
            assert rc_scan1 == 0
            out1 = json.loads(capsys.readouterr().out)
            assert out1["counts"]["candidates"] == 3  # SPAM excluded
            assert out1["counts"]["analyzed"] == 1
            assert out1["counts"]["failed"] == 2  # m-huge + m-bad
            assert "m-huge" not in fake.state.raw_get_ids

            # 3. Query-mode rescan without --force deduplicates m-ok without refetching format=raw!
            fake.state.raw_get_ids.clear()
            rc_scan2 = cli_main(["gmail", "scan", "--no-incremental", "--json"])
            assert rc_scan2 == 0
            out2 = json.loads(capsys.readouterr().out)
            assert out2["counts"]["skipped_duplicate"] == 1
            assert out2["counts"]["analyzed"] == 0
            assert "m-ok" not in fake.state.raw_get_ids

            # 4. --spam includes SPAM folder; STORE_RAW_EMAIL=False prevents writing spam body to disk
            monkeypatch.setattr(settings, "STORE_RAW_EMAIL", False)
            rc_spam = cli_main(["gmail", "scan", "--spam", "--only-threats", "--exit-code", "--json"])
            assert rc_spam in (2, 3)  # Opt-in verdict exit code for suspicious/malicious
            out_spam = json.loads(capsys.readouterr().out)
            mids_spam = {i["message_id"] for i in out_spam["items"]}
            assert "m-spam" in mids_spam
            with session_mod.SessionLocal() as db:
                spam_inv = db.query(Investigation).filter(Investigation.gmail_message_id == "m-spam").one()
                assert spam_inv.artifacts[0].file_path == ""

            # 5. --force re-analyzes m-ok cleanly without breaking unique constraint
            rc_force = cli_main(["gmail", "scan", "--force", "--query", "alert", "--limit", "1", "--json"])
            assert rc_force == 0
            out_force = json.loads(capsys.readouterr().out)
            assert out_force["counts"]["analyzed"] == 1
            with session_mod.SessionLocal() as db:
                assert (
                    db.query(Investigation)
                    .filter(Investigation.gmail_message_id == "m-ok")
                    .count()
                    == 1
                )

            # 6. Rich table output escapes hostile ESC/Rich markup & defangs IP URLs cleanly
            rc_table = cli_main(["gmail", "scan", "--no-incremental", "--only-threats"])
            assert rc_table == 0
            table_out = capsys.readouterr().out
            assert "\x1b" not in table_out
            assert "[red]pwn[/red]" in table_out
            assert "hxxp://198[.]51[.]100[.]77" in table_out

            # 7. gmail status reflects scanned count and history cursor
            rc_st = cli_main(["gmail", "status", "--json"])
            assert rc_st == 0
            st_out = json.loads(capsys.readouterr().out)
            assert st_out["scanned_count"] == 2
            assert st_out["history_id"] == fake.state.current_history_id
            assert st_out["last_scan_at"] is not None

            # 8. disconnect without --purge keeps investigations cleanly
            rc_disc_keep = cli_main(["gmail", "disconnect", "--json"])
            assert rc_disc_keep == 0
            disc_keep_out = capsys.readouterr().out
            with session_mod.SessionLocal() as db:
                assert db.query(GmailAccount).count() == 0
                assert db.query(Investigation).count() == 2

            # Verify canary body content NEVER leaked to stdout, stderr, or logs
            all_text = "\n".join([table_out, json.dumps(out1), json.dumps(st_out), disc_keep_out, *log_lines])
            assert canary_body not in all_text
    finally:
        root.removeHandler(handler)


def test_disconnect_purge_removes_only_linked_gmail_investigations(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now_ms = int(time.time() * 1000)
    state = FakeGmailState(
        user_email="purge@example.com",
        messages={
            "m-purge-1": FakeGmailMessage(
                id="m-purge-1",
                thread_id="t-p1",
                internal_date_ms=now_ms - 100,
                raw_bytes=_make_benign_eml("Purge Target"),
                label_ids=["INBOX"],
            ),
        },
    )
    with FakeGmailServer(state=state) as fake:
        _setup_fake_and_db(monkeypatch, tmp_path, fake)

        # Create one manual upload investigation first
        manual_eml = tmp_path / "manual.eml"
        manual_eml.write_bytes(_make_benign_eml("Keep Manual Upload"))
        assert cli_main(["analyze", str(manual_eml), "--json"]) == 0
        capsys.readouterr()

        # Scan Gmail message
        assert cli_main(["gmail", "scan", "--json"]) == 0
        capsys.readouterr()
        with session_mod.SessionLocal() as db:
            assert db.query(Investigation).count() == 2

        # Disconnect --purge removes ONLY Gmail investigation, preserving manual upload!
        assert cli_main(["gmail", "disconnect", "--purge", "--json"]) == 0
        disc_out = json.loads(capsys.readouterr().out)
        assert disc_out["purged_investigations"] == 1
        with session_mod.SessionLocal() as db:
            remaining = db.query(Investigation).all()
            assert len(remaining) == 1
            assert remaining[0].source == "upload"
            assert remaining[0].subject == "Keep Manual Upload"
