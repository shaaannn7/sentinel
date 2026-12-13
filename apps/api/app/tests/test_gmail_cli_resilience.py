"""Stage 3 tests: incremental history sync, 404 fallback, rate-limit backoff, resume, and locking."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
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
from app.integrations.gmail.client import GmailReadOnlyClient
from app.integrations.gmail.oauth import run_oauth_connect
from app.integrations.gmail.scan import (
    GmailScanOptions,
    _analyze_and_store_message as orig_analyze_store,
    run_gmail_scan,
)
from app.integrations.gmail.token_store import GmailTokenStore
from app.models.gmail import GmailAccount
from app.models.investigation import Investigation
from app.tests.fakes.gmail_fake import (
    FakeGmailMessage,
    FakeGmailServer,
    FakeGmailState,
    FakeHistoryEvent,
)
from sentinel_cli.main import main as cli_main


def _make_eml(subject: str, *, phish: bool = False) -> bytes:
    msg = EmailMessage()
    if phish:
        msg["From"] = '"Verify Support (example.com)" <alert@paypa1-auth.example.net>'
        msg["Reply-To"] = "drop@evil.example.net"
        msg["Authentication-Results"] = "mx.example.com; spf=fail dkim=fail dmarc=fail"
        body = "Verify password at http://198.51.100.55/verify"
    else:
        msg["From"] = "Updates <updates@example.com>"
        msg["Authentication-Results"] = "mx.example.com; spf=pass dkim=pass dmarc=pass"
        body = "Regular update at https://docs.example.com/notes"
    msg["To"] = "user@example.com"
    msg["Subject"] = subject
    msg["Date"] = "Sun, 13 Dec 2026 10:00:00 +0000"
    msg["Message-ID"] = f"<{abs(hash(subject))}@example.com>"
    msg.set_content(body)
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


def test_incremental_history_sync_and_filter_cursor_isolation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now_ms = int(time.time() * 1000)
    state = FakeGmailState(
        user_email="inc@example.com",
        current_history_id="1001",
        messages={
            "m1": FakeGmailMessage(
                id="m1",
                thread_id="t1",
                internal_date_ms=now_ms - 1000,
                raw_bytes=_make_eml("Initial Weekly Report"),
                label_ids=["INBOX"],
            ),
        },
    )

    with FakeGmailServer(state=state) as fake:
        _setup_env(monkeypatch, tmp_path, fake)

        # 1. Initial unfiltered scan uses query mode and stores baseline history_id=1001
        assert cli_main(["gmail", "scan", "--json"]) == 0
        out1 = json.loads(capsys.readouterr().out)
        assert out1["sync_mode"] == "query"
        assert out1["history_id_before"] is None
        assert out1["history_id_after"] == "1001"
        assert out1["counts"]["analyzed"] == 1

        # Add new mail at historyId=1002 (one INBOX, one SPAM) and advance fake server cursor
        fake.state.messages["m2"] = FakeGmailMessage(
            id="m2",
            thread_id="t2",
            internal_date_ms=now_ms - 500,
            raw_bytes=_make_eml("New Urgent Security Notice", phish=True),
            label_ids=["INBOX"],
        )
        fake.state.messages["m3-spam"] = FakeGmailMessage(
            id="m3-spam",
            thread_id="t3",
            internal_date_ms=now_ms - 400,
            raw_bytes=_make_eml("Spam Bonus", phish=True),
            label_ids=["SPAM"],
        )
        fake.state.history_events.append(
            FakeHistoryEvent(history_id=1002, added_message_ids=["m2", "m3-spam"])
        )
        fake.state.current_history_id = "1002"
        fake.state.raw_get_ids.clear()
        fake.state.listed_queries.clear()
        fake.state.listed_history_queries.clear()

        # 2. Filtered scan (--query) MUST NOT advance incremental cursor past concurrent mail!
        fake.state.current_history_id = "1003"
        assert cli_main(["gmail", "scan", "--query", "Security Notice", "--json"]) == 0
        out_filtered = json.loads(capsys.readouterr().out)
        assert out_filtered["sync_mode"] == "query"
        assert out_filtered["history_id_after"] == "1001"
        assert out_filtered["cursor_advanced"] is False

        fake.state.raw_get_ids.clear()
        fake.state.listed_queries.clear()
        fake.state.listed_history_queries.clear()

        # 3. Default incremental scan picks up from 1001 -> dedups m2, ignores m1 & SPAM, advances to 1003
        fake.state.messages["m4"] = FakeGmailMessage(
            id="m4",
            thread_id="t4",
            internal_date_ms=now_ms - 100,
            raw_bytes=_make_eml("Fresh Inbox Note"),
            label_ids=["INBOX"],
        )
        fake.state.history_events.append(FakeHistoryEvent(history_id=1003, added_message_ids=["m4"]))

        assert cli_main(["gmail", "scan", "--json"]) == 0
        out2 = json.loads(capsys.readouterr().out)
        assert out2["sync_mode"] == "incremental_history"
        assert fake.state.listed_queries == []
        assert len(fake.state.listed_history_queries) >= 1
        assert fake.state.raw_get_ids == ["m4"]
        assert "m1" not in fake.state.raw_get_ids
        assert "m3-spam" not in fake.state.raw_get_ids
        assert out2["history_id_after"] == "1003"
        assert out2["cursor_advanced"] is True

        # 4. No new history -> zero messages.get calls
        fake.state.raw_get_ids.clear()
        fake.state.minimal_get_ids.clear()
        assert cli_main(["gmail", "scan", "--json"]) == 0
        out3 = json.loads(capsys.readouterr().out)
        assert out3["sync_mode"] == "incremental_history"
        assert out3["counts"]["candidates"] == 0
        assert fake.state.raw_get_ids == []
        assert fake.state.minimal_get_ids == []

        # 5. --no-incremental forces query mode
        assert cli_main(["gmail", "scan", "--no-incremental", "--json"]) == 0
        out4 = json.loads(capsys.readouterr().out)
        assert out4["sync_mode"] == "query"


def test_history_limit_truncation_holds_cursor_and_resumes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now_ms = int(time.time() * 1000)
    state = FakeGmailState(
        user_email="limitresume@example.com",
        current_history_id="1001",
        max_page_size=2,
        messages={
            "m0": FakeGmailMessage(
                id="m0", thread_id="t0", internal_date_ms=now_ms - 5000, raw_bytes=_make_eml("Init")
            ),
        },
    )
    with FakeGmailServer(state=state) as fake:
        _setup_env(monkeypatch, tmp_path, fake)
        assert cli_main(["gmail", "scan", "--json"]) == 0
        capsys.readouterr()

        for idx in (1, 2, 3):
            mid = f"m{idx}"
            fake.state.messages[mid] = FakeGmailMessage(
                id=mid,
                thread_id=f"t{idx}",
                internal_date_ms=now_ms - (500 - idx * 50),
                raw_bytes=_make_eml(f"Incremental #{idx}"),
            )
            fake.state.history_events.append(
                FakeHistoryEvent(history_id=1001 + idx, added_message_ids=[mid])
            )
        fake.state.current_history_id = "1004"

        # Limit 1 truncates history batch -> cursor MUST stay at 1001
        assert cli_main(["gmail", "scan", "--limit", "1", "--json"]) == 0
        trunc_out = json.loads(capsys.readouterr().out)
        assert trunc_out["counts"]["analyzed"] == 1
        assert trunc_out["truncated_by_limit"] is True
        assert trunc_out["resumable_pending"] is True
        assert trunc_out["cursor_advanced"] is False
        assert trunc_out["history_id_after"] == "1001"

        # Rerun with default limit -> deduplicates m1 without raw refetch, analyzes m2 & m3, advances to 1004
        fake.state.raw_get_ids.clear()
        assert cli_main(["gmail", "scan", "--json"]) == 0
        resume_out = json.loads(capsys.readouterr().out)
        assert resume_out["counts"]["candidates"] == 3
        assert resume_out["counts"]["skipped_duplicate"] == 1
        assert resume_out["counts"]["analyzed"] == 2
        assert resume_out["truncated_by_limit"] is False
        assert resume_out["resumable_pending"] is False
        assert resume_out["cursor_advanced"] is True
        assert resume_out["history_id_after"] == "1004"
        assert set(fake.state.raw_get_ids) == {"m2", "m3"}


def test_expired_history_id_404_falls_back_to_query_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    now_ms = int(time.time() * 1000)
    state = FakeGmailState(
        user_email="expiredhid@example.com",
        current_history_id="1001",
        messages={
            "m1": FakeGmailMessage(
                id="m1", thread_id="t1", internal_date_ms=now_ms - 500, raw_bytes=_make_eml("Old")
            ),
        },
    )
    with FakeGmailServer(state=state) as fake:
        _setup_env(monkeypatch, tmp_path, fake)
        assert cli_main(["gmail", "scan", "--json"]) == 0
        capsys.readouterr()

        fake.state.oldest_valid_history_id = 5000
        fake.state.current_history_id = "5005"
        fake.state.messages["m2"] = FakeGmailMessage(
            id="m2", thread_id="t2", internal_date_ms=now_ms - 100, raw_bytes=_make_eml("After gap")
        )
        fake.state.raw_get_ids.clear()

        assert cli_main(["gmail", "scan", "--json"]) == 0
        captured = capsys.readouterr()
        fb_out = json.loads(captured.out)
        assert fb_out["sync_mode"] == "history_expired_fallback"
        assert "404" in (fb_out["history_fallback_reason"] or "")
        assert fb_out["counts"]["skipped_duplicate"] == 1
        assert fb_out["counts"]["analyzed"] == 1
        assert fb_out["history_id_after"] == "5005"
        assert fake.state.raw_get_ids == ["m2"]


def test_rate_limit_backoff_http_date_and_partial_failure_resume(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    now_ms = int(time.time() * 1000)
    sleeps: list[float] = []
    state = FakeGmailState(
        user_email="ratelimit@example.com",
        current_history_id="1001",
        messages={
            "m-ok": FakeGmailMessage(
                id="m-ok", thread_id="t1", internal_date_ms=now_ms - 200, raw_bytes=_make_eml("Healthy")
            ),
            "m-flaky": FakeGmailMessage(
                id="m-flaky", thread_id="t2", internal_date_ms=now_ms - 100, raw_bytes=_make_eml("Flaky")
            ),
        },
    )
    with FakeGmailServer(state=state) as fake:
        store = _setup_env(monkeypatch, tmp_path, fake)

        # Verify HTTP-date Retry-After parsing on client
        future_http_date = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=1), usegmt=True)
        fake.state.queued_api_errors.append(
            (429, {"error": {"code": 429, "message": "Rate limited"}}, {"Retry-After": future_http_date})
        )
        with GmailReadOnlyClient(
            store,
            max_retries=2,
            base_backoff_seconds=0.01,
            max_backoff_seconds=0.05,
            sleep_fn=sleeps.append,
        ) as client:
            prof = client.get_profile()
            assert prof.email_address == "ratelimit@example.com"
            assert len(sleeps) == 1

        # Now exhaust retries ONLY for m-flaky (max_retries=1 -> 2 attempts both 429)
        fake.state.per_message_errors["m-flaky"] = [
            (429, {"error": {"code": 429, "message": "Quota"}}, {"Retry-After": "0.01"}),
            (429, {"error": {"code": 429, "message": "Quota"}}, {"Retry-After": "0.01"}),
        ]

        from sentinel_cli.db import ensure_cli_db

        ensure_cli_db()
        with session_mod.SessionLocal() as db:
            partial = run_gmail_scan(
                db,
                options=GmailScanOptions(),
                store=store,
                client_max_retries=1,
                client_base_backoff=0.01,
                sleep_fn=lambda _s: None,
            )
            assert partial.analyzed_count == 1
            assert partial.failed_count == 1
            assert partial.transient_failed_count == 1
            assert partial.resumable_pending is True
            assert partial.history_id_after is None  # Cursor held back on transient failure!
            failed_item = next(i for i in partial.items if i.message_id == "m-flaky")
            assert failed_item.retryable is True

            # Rerun with transient error cleared -> m-ok skipped (no raw refetch!), m-flaky completes
            fake.state.raw_get_ids.clear()
            resumed = run_gmail_scan(
                db,
                options=GmailScanOptions(),
                store=store,
                client_max_retries=1,
                client_base_backoff=0.01,
                sleep_fn=lambda _s: None,
            )
            assert resumed.skipped_duplicate_count == 1
            assert resumed.analyzed_count == 1
            assert resumed.failed_count == 0
            assert resumed.transient_failed_count == 0
            assert resumed.resumable_pending is False
            assert resumed.history_id_after == "1001"
            assert fake.state.raw_get_ids == ["m-flaky"]


def test_interrupted_scan_resumes_without_refetching_completed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    now_ms = int(time.time() * 1000)
    state = FakeGmailState(
        user_email="resume@example.com",
        current_history_id="2001",
        messages={
            "m1": FakeGmailMessage(
                id="m1", thread_id="t1", internal_date_ms=now_ms - 200, raw_bytes=_make_eml("Msg 1")
            ),
            "m2": FakeGmailMessage(
                id="m2", thread_id="t2", internal_date_ms=now_ms - 300, raw_bytes=_make_eml("Msg 2")
            ),
        },
    )
    with FakeGmailServer(state=state) as fake:
        store = _setup_env(monkeypatch, tmp_path, fake)
        from sentinel_cli.db import ensure_cli_db

        ensure_cli_db()

        calls = {"count": 0}

        def _interrupt_on_second(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 2:
                raise BaseException("Simulated SIGINT mid-scan")
            return orig_analyze_store(*args, **kwargs)

        monkeypatch.setattr("app.integrations.gmail.scan._analyze_and_store_message", _interrupt_on_second)
        with session_mod.SessionLocal() as db:
            with pytest.raises(BaseException, match="Simulated SIGINT"):
                run_gmail_scan(db, options=GmailScanOptions(), store=store)

            # Confirm m1 committed while cursor stays None
            acct = db.query(GmailAccount).filter(GmailAccount.email == "resume@example.com").one()
            assert acct.history_id is None
            assert db.query(Investigation).count() == 1

        # Restore handler and rerun cleanly
        monkeypatch.setattr("app.integrations.gmail.scan._analyze_and_store_message", orig_analyze_store)
        fake.state.raw_get_ids.clear()
        with session_mod.SessionLocal() as db:
            resumed = run_gmail_scan(db, options=GmailScanOptions(), store=store)
            assert resumed.skipped_duplicate_count == 1
            assert resumed.analyzed_count == 1
            assert resumed.history_id_after == "2001"
            assert fake.state.raw_get_ids == ["m2"]


def test_concurrent_account_lock_blocks_second_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with FakeGmailServer(state=FakeGmailState(user_email="lock@example.com")) as fake:
        store = _setup_env(monkeypatch, tmp_path, fake)
        with store.account_lock("lock@example.com"):
            rc = cli_main(["gmail", "scan", "--json"])
            assert rc == 1
        err = capsys.readouterr().err
        assert "already running" in err


def test_invalid_grant_during_scan_stops_with_reconnect_guidance(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    state = FakeGmailState(user_email="revoked@example.com")
    with FakeGmailServer(state=state) as fake:
        _setup_env(monkeypatch, tmp_path, fake)
        fake.state.valid_access_tokens.clear()
        fake.state.refresh_error = "invalid_grant"
        rc = cli_main(["gmail", "scan", "--json"])
        assert rc == 1
        err = capsys.readouterr().err
        assert "invalid_grant" in err
        assert "sentinel gmail connect" in err
