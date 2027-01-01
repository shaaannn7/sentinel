"""Tests for Stage 1 Gmail CLI OAuth 2.0 PKCE, token store, and loopback callback."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import logging
import os
from pathlib import Path
import sqlite3
import stat
import sys
import threading
import time
import types
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from app.integrations.gmail.config import (
    GMAIL_READONLY_SCOPE,
    GmailConfigError,
    load_gmail_client_config,
    mask_secret,
    resolve_gmail_endpoints,
)
from app.integrations.gmail.oauth import (
    GmailOAuthError,
    GmailTokenRevokedError,
    build_authorization_url,
    exchange_code_for_tokens,
    generate_pkce_pair,
    get_valid_access_token,
    refresh_access_token,
    revoke_token,
    run_oauth_connect,
)
from app.integrations.gmail.token_store import (
    GmailCredentials,
    GmailTokenStore,
    GmailTokenStoreError,
)
from app.tests.fakes.gmail_fake import FakeGmailServer, FakeGmailState
from sentinel_cli.main import main as cli_main


def _direct_get(url: str, *, follow_redirects: bool = False, timeout: float = 5.0) -> httpx.Response:
    """Perform direct loopback HTTP GET without proxy env vars."""
    with httpx.Client(timeout=timeout, follow_redirects=follow_redirects, trust_env=False) as client:
        return client.get(url)


def _apply_fake_env(monkeypatch: pytest.MonkeyPatch, server: FakeGmailServer, cfg_dir: Path) -> None:
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.db import session as session_mod

    db_file = cfg_dir / "sentinel.db"
    test_engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    test_session = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    monkeypatch.setattr(session_mod, "engine", test_engine)
    monkeypatch.setattr(session_mod, "SessionLocal", test_session)

    monkeypatch.setenv("SENTINEL_CONFIG_DIR", str(cfg_dir))
    monkeypatch.setenv("SENTINEL_GMAIL_DISABLE_KEYRING", "1")
    monkeypatch.setenv("SENTINEL_DB_PATH", str(db_file))
    for k, v in server.env_vars().items():
        if v:
            monkeypatch.setenv(k, v)
        else:
            monkeypatch.delenv(k, raising=False)


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


# ---------------------------------------------------------------------------
# 1. Config, SSRF Endpoint Validation & Client File Permission Guards
# ---------------------------------------------------------------------------


def test_pkce_generation_meets_rfc7636_and_s256() -> None:
    pair1 = generate_pkce_pair()
    pair2 = generate_pkce_pair()

    assert 43 <= len(pair1.verifier) <= 128
    assert pair1.verifier != pair2.verifier
    assert pair1.method == "S256"
    assert "=" not in pair1.challenge
    assert pair1.challenge != pair1.verifier

    expected = hashlib.sha256(pair1.verifier.encode("ascii")).digest()
    import base64

    assert pair1.challenge == base64.urlsafe_b64encode(expected).decode("ascii").rstrip("=")


def test_authorize_url_uses_strict_readonly_scope_and_pkce(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GOOGLE_AUTH_BASE", raising=False)
    monkeypatch.delenv("GOOGLE_OAUTH_BASE", raising=False)
    monkeypatch.delenv("GMAIL_API_BASE", raising=False)

    endpoints = resolve_gmail_endpoints()
    assert endpoints.auth_base == "https://accounts.google.com"
    assert endpoints.oauth_base == "https://oauth2.googleapis.com"
    assert endpoints.api_base == "https://gmail.googleapis.com"
    assert endpoints.using_custom_override is False

    url = build_authorization_url(
        client_id="cid-123",
        redirect_uri="http://127.0.0.1:43210/callback",
        state="random-state-xyz",
        code_challenge="challenge-abc",
        endpoints=endpoints,
    )
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    assert parsed.scheme == "https"
    assert parsed.netloc == "accounts.google.com"
    assert params["scope"] == [GMAIL_READONLY_SCOPE]
    assert params["response_type"] == ["code"]
    assert params["code_challenge_method"] == ["S256"]
    assert params["access_type"] == ["offline"]
    assert params["prompt"] == ["consent"]
    assert params["state"] == ["random-state-xyz"]


@pytest.mark.parametrize(
    ("env_name", "bad_value"),
    [
        ("GOOGLE_OAUTH_BASE", "http://oauth2.googleapis.com"),
        ("GOOGLE_OAUTH_BASE", "https://evil.example.com"),
        ("GMAIL_API_BASE", "http://169.254.169.254/latest"),
        ("GOOGLE_AUTH_BASE", "https://user:pass@accounts.google.com"),
        ("GOOGLE_OAUTH_BASE", "http://127.0.0.1:8080/oauth?foo=bar"),
        ("GMAIL_API_BASE", "http://127.0.0.1:8080#frag"),
        ("GOOGLE_OAUTH_BASE", "ftp://127.0.0.1:8080"),
    ],
)
def test_endpoint_overrides_reject_unsafe_hosts_and_schemes(
    monkeypatch: pytest.MonkeyPatch, env_name: str, bad_value: str
) -> None:
    monkeypatch.setenv(env_name, bad_value)
    with pytest.raises(GmailConfigError):
        resolve_gmail_endpoints()


def test_client_config_json_enforces_0600_and_rejects_symlink(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("GMAIL_CLIENT_ID", raising=False)
    monkeypatch.delenv("GMAIL_CLIENT_SECRET", raising=False)

    cfg_file = tmp_path / "gmail_client.json"
    cfg_file.write_text(
        json.dumps({"installed": {"client_id": "file-cid", "client_secret": "file-csecret"}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("SENTINEL_GMAIL_CLIENT_CONFIG", str(cfg_file))

    os.chmod(cfg_file, 0o644)
    with pytest.raises(GmailConfigError, match="permissive mode"):
        load_gmail_client_config()

    os.chmod(cfg_file, 0o600)
    loaded = load_gmail_client_config()
    assert loaded.client_id == "file-cid"
    assert loaded.client_secret == "file-csecret"

    link_path = tmp_path / "gmail_client_link.json"
    link_path.symlink_to(cfg_file)
    monkeypatch.setenv("SENTINEL_GMAIL_CLIENT_CONFIG", str(link_path))
    with pytest.raises(GmailConfigError, match="symlink"):
        load_gmail_client_config()


# ---------------------------------------------------------------------------
# 2. Token Store Permissions, Keyring & Fallback Behaviour
# ---------------------------------------------------------------------------


def test_file_token_store_sets_0700_dir_0600_files_and_one_time_notice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SENTINEL_GMAIL_DISABLE_KEYRING", "1")
    cfg_dir = tmp_path / "cfg"
    store = GmailTokenStore(config_dir=cfg_dir)

    creds = GmailCredentials(
        email="alice@example.com",
        granted_scope=GMAIL_READONLY_SCOPE,
        refresh_token="1//very-secret-refresh-token-9876",
        access_token="ya29.very-secret-access-token-1234",
        expires_at=time.time() + 3600,
    )
    backend, first_notice = store.save(creds)
    assert backend == "file"
    assert first_notice is True

    assert (stat.S_IMODE(cfg_dir.stat().st_mode)) == 0o700
    assert (stat.S_IMODE(store.tokens_path.stat().st_mode)) == 0o600
    assert (stat.S_IMODE(store.meta_path.stat().st_mode)) == 0o600

    meta_raw = store.meta_path.read_text(encoding="utf-8")
    assert "very-secret-refresh-token" not in meta_raw
    assert "very-secret-access-token" not in meta_raw
    assert store.status().token_suffix == "****9876"

    # Second save must NOT repeat the one-time fallback notice.
    _, second_notice = store.save(creds)
    assert second_notice is False

    # Widening token file mode to 0644 must refuse loading!
    os.chmod(store.tokens_path, 0o644)
    with pytest.raises(GmailTokenStoreError, match="chmod 600"):
        store.load("alice@example.com")


def test_keyring_backend_used_without_writing_token_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("SENTINEL_GMAIL_DISABLE_KEYRING", raising=False)
    vault: dict[tuple[str, str], str] = {}

    fake_keyring = types.ModuleType("keyring")

    class _WorkingBackend:
        pass

    _WorkingBackend.__module__ = "secretstorage.backend"

    def _get_kr() -> _WorkingBackend:
        return _WorkingBackend()

    def _set_pw(service: str, username: str, password: str) -> None:
        vault[(service, username)] = password

    def _get_pw(service: str, username: str) -> str | None:
        return vault.get((service, username))

    def _del_pw(service: str, username: str) -> None:
        vault.pop((service, username), None)

    fake_keyring.get_keyring = _get_kr  # type: ignore[attr-defined]
    fake_keyring.set_password = _set_pw  # type: ignore[attr-defined]
    fake_keyring.get_password = _get_pw  # type: ignore[attr-defined]
    fake_keyring.delete_password = _del_pw  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)

    store = GmailTokenStore(config_dir=tmp_path / "kr-cfg")
    creds = GmailCredentials(
        email="kr@example.com",
        granted_scope=GMAIL_READONLY_SCOPE,
        refresh_token="1//keyring-secret-refresh-4321",
        access_token="ya29.keyring-access",
        expires_at=time.time() + 1800,
    )
    backend, notice = store.save(creds)
    assert backend == "keyring"
    assert notice is False
    assert not store.tokens_path.exists()
    assert len(vault) == 1

    loaded = store.load("kr@example.com")
    assert loaded is not None
    assert loaded.refresh_token == "1//keyring-secret-refresh-4321"
    assert loaded.backend == "keyring"

    removed = store.delete("kr@example.com")
    assert removed == "kr@example.com"
    assert vault == {}


def test_fail_keyring_backend_falls_back_to_0600_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("SENTINEL_GMAIL_DISABLE_KEYRING", raising=False)
    fake_keyring = types.ModuleType("keyring")

    class _FailBackend:
        pass

    _FailBackend.__module__ = "keyring.backends.fail"
    fake_keyring.get_keyring = lambda: _FailBackend()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)

    store = GmailTokenStore(config_dir=tmp_path / "fail-kr-cfg")
    creds = GmailCredentials(
        email="fallback@example.com",
        granted_scope=GMAIL_READONLY_SCOPE,
        refresh_token="1//fallback-secret-9999",
    )
    backend, notice = store.save(creds)
    assert backend == "file"
    assert notice is True
    assert (stat.S_IMODE(store.tokens_path.stat().st_mode)) == 0o600


# ---------------------------------------------------------------------------
# 3. PKCE OAuth Flow, Loopback Security & Adversarial Attack Scenarios
# ---------------------------------------------------------------------------


def test_oauth_connect_pkce_loopback_end_to_end(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with FakeGmailServer() as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        store = GmailTokenStore(config_dir=tmp_path)

        captured_urls: list[str] = []

        def _drive_browser(auth_url: str) -> bool:
            captured_urls.append(auth_url)

            def _visit() -> None:
                resp = _direct_get(auth_url, follow_redirects=True, timeout=5.0)
                assert resp.status_code == 200
                assert "authorization complete" in resp.text.lower()

            threading.Thread(target=_visit, daemon=True).start()
            return True

        creds, backend, notice = run_oauth_connect(
            store=store,
            no_browser=False,
            timeout_seconds=10.0,
            browser_opener=_drive_browser,
        )

        assert backend == "file"
        assert notice is True
        assert creds.email == fake.state.user_email
        assert creds.granted_scope == GMAIL_READONLY_SCOPE
        assert len(captured_urls) == 1
        assert fake.state.token_exchange_count == 1

        # Verify loopback listener closed cleanly (single-use port cannot still accept requests)
        parsed = urlparse(captured_urls[0])
        redir = urlparse(parse_qs(parsed.query)["redirect_uri"][0])
        assert redir.hostname == "127.0.0.1"
        with pytest.raises(httpx.HTTPError):
            _direct_get(f"http://127.0.0.1:{redir.port}/oauth2/callback", timeout=0.5)


def test_loopback_listener_rejects_wrong_state_and_unrelated_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with FakeGmailServer() as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        store = GmailTokenStore(config_dir=tmp_path)

        worker_errors: list[Exception] = []

        def _attack_then_abort(auth_url: str) -> None:
            def _worker() -> None:
                try:
                    parsed = urlparse(auth_url)
                    redirect_uri = parse_qs(parsed.query)["redirect_uri"][0]
                    callback_base = urlparse(redirect_uri)

                    # 1. Unrelated path (e.g. /favicon.ico or /wrong-path) -> 404
                    bad_path = _direct_get(
                        f"http://127.0.0.1:{callback_base.port}/favicon.ico",
                        timeout=5.0,
                    )
                    assert bad_path.status_code == 404

                    # 2. Missing/wrong state CSRF probe -> 400 + Cache-Control: no-store + CSP
                    csrf_resp = _direct_get(
                        f"{redirect_uri}?code=forged&state=evil-csrf-state",
                        timeout=5.0,
                    )
                    assert csrf_resp.status_code == 400
                    assert "no-store" in csrf_resp.headers.get("Cache-Control", "")
                    assert csrf_resp.headers.get("Content-Security-Policy") == "default-src 'none'"
                except Exception as exc:
                    worker_errors.append(exc)

            threading.Thread(target=_worker, daemon=True).start()

        # Single invalid state probe returns 400 and does NOT poison legitimate user redirect!
        with pytest.raises(GmailOAuthError, match=r"(?i)timed out"):
            run_oauth_connect(
                store=store,
                no_browser=True,
                timeout_seconds=0.8,
                on_authorize_url=_attack_then_abort,
            )
        assert worker_errors == []
        assert fake.state.token_exchange_count == 0
        assert store.load() is None


def test_loopback_listener_aborts_on_repeated_csrf_state_flood(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with FakeGmailServer() as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        store = GmailTokenStore(config_dir=tmp_path)

        def _flood_bad_state(auth_url: str) -> None:
            redirect_uri = parse_qs(urlparse(auth_url).query)["redirect_uri"][0]

            def _worker() -> None:
                for _ in range(5):
                    _direct_get(f"{redirect_uri}?code=forged&state=evil", timeout=5.0)

            threading.Thread(target=_worker, daemon=True).start()

        with pytest.raises(GmailOAuthError, match="state mismatch"):
            run_oauth_connect(
                store=store,
                no_browser=True,
                timeout_seconds=5.0,
                on_authorize_url=_flood_bad_state,
            )
        assert fake.state.token_exchange_count == 0


def test_loopback_listener_handles_user_denied_consent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with FakeGmailServer() as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        store = GmailTokenStore(config_dir=tmp_path)

        worker_errors: list[Exception] = []

        def _deny(auth_url: str) -> None:
            def _worker() -> None:
                try:
                    params = parse_qs(urlparse(auth_url).query)
                    redirect_uri = params["redirect_uri"][0]
                    state = params["state"][0]
                    resp = _direct_get(
                        f"{redirect_uri}?error=access_denied&state={state}",
                        timeout=5.0,
                    )
                    assert resp.status_code == 400
                    assert "Traceback" not in resp.text
                except Exception as exc:
                    worker_errors.append(exc)

            threading.Thread(target=_worker, daemon=True).start()

        with pytest.raises(GmailOAuthError, match="access_denied"):
            run_oauth_connect(
                store=store,
                no_browser=True,
                timeout_seconds=5.0,
                on_authorize_url=_deny,
            )
        assert worker_errors == []
        assert store.load() is None


def test_adversarial_oauth_token_exchange_rejections(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with FakeGmailServer() as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        endpoints = resolve_gmail_endpoints()
        cfg = load_gmail_client_config()
        pkce = generate_pkce_pair()
        redir = "http://127.0.0.1:41111/callback"

        # 1. Wrong verifier fails PKCE S256
        code1 = fake.issue_code(code_verifier=pkce.verifier, redirect_uri=redir)
        with pytest.raises(GmailOAuthError, match="PKCE|invalid_grant"):
            exchange_code_for_tokens(
                code=code1,
                code_verifier="wrong-verifier-" + "a" * 40,
                redirect_uri=redir,
                client_cfg=cfg,
                endpoints=endpoints,
            )

        # 2. Wrong redirect_uri fails binding check
        with pytest.raises(GmailOAuthError, match="Redirect URI|invalid_grant"):
            exchange_code_for_tokens(
                code=code1,
                code_verifier=pkce.verifier,
                redirect_uri="http://127.0.0.1:49999/callback",
                client_cfg=cfg,
                endpoints=endpoints,
            )

        # 3. First valid exchange works; replay of same single-use code fails
        tok = exchange_code_for_tokens(
            code=code1,
            code_verifier=pkce.verifier,
            redirect_uri=redir,
            client_cfg=cfg,
            endpoints=endpoints,
        )
        assert tok.access_token == fake.state.access_token_value
        with pytest.raises(GmailOAuthError, match="Invalid or used code|invalid_grant"):
            exchange_code_for_tokens(
                code=code1,
                code_verifier=pkce.verifier,
                redirect_uri=redir,
                client_cfg=cfg,
                endpoints=endpoints,
            )

        # 4. Plain PKCE downgrade rejected by fake OAuth server authorize & token
        code_plain = fake.issue_code(code_verifier=pkce.verifier, redirect_uri=redir, method="plain")
        with pytest.raises(GmailOAuthError):
            exchange_code_for_tokens(
                code=code_plain,
                code_verifier=pkce.verifier,
                redirect_uri=redir,
                client_cfg=cfg,
                endpoints=endpoints,
            )


def test_downscoped_token_response_is_rejected_without_saving(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = FakeGmailState(granted_scope="https://www.googleapis.com/auth/userinfo.email")
    with FakeGmailServer(state=state) as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        store = GmailTokenStore(config_dir=tmp_path)

        def _approve(auth_url: str) -> None:
            threading.Thread(
                target=lambda: _direct_get(auth_url, follow_redirects=True, timeout=5.0),
                daemon=True,
            ).start()

        with pytest.raises(GmailOAuthError, match="gmail.readonly"):
            run_oauth_connect(
                store=store,
                no_browser=True,
                timeout_seconds=5.0,
                on_authorize_url=_approve,
            )
        assert store.load() is None


def test_refresh_invalid_grant_and_single_flight_locking(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with FakeGmailServer() as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        store = GmailTokenStore(config_dir=tmp_path)
        endpoints = resolve_gmail_endpoints()
        cfg = load_gmail_client_config()

        # Connect first so refresh_token is registered in fake server
        def _approve(auth_url: str) -> None:
            threading.Thread(
                target=lambda: _direct_get(auth_url, follow_redirects=True, timeout=5.0),
                daemon=True,
            ).start()

        creds, _, _ = run_oauth_connect(
            store=store, no_browser=True, timeout_seconds=5.0, on_authorize_url=_approve
        )
        # Force near-expiry so two concurrent callers contend for refresh under lock
        near_expiry = GmailCredentials(
            email=creds.email,
            granted_scope=creds.granted_scope,
            refresh_token=creds.refresh_token,
            access_token=creds.access_token,
            expires_at=time.time() + 5,
            backend=creds.backend,
        )
        store.save(near_expiry)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(get_valid_access_token, store, client_cfg=cfg, endpoints=endpoints)
            f2 = pool.submit(get_valid_access_token, store, client_cfg=cfg, endpoints=endpoints)
            c1 = f1.result(timeout=5.0)
            c2 = f2.result(timeout=5.0)

        assert c1.access_token and c1.access_token == c2.access_token
        assert fake.state.refresh_count == 1

        # Simulate remote revocation (invalid_grant)
        fake.state.refresh_error = "invalid_grant"
        with pytest.raises(GmailTokenRevokedError, match="revoked|expired"):
            refresh_access_token(
                refresh_token=creds.refresh_token,
                client_cfg=cfg,
                endpoints=endpoints,
            )


def test_revoke_posts_form_body_not_query_param(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    with FakeGmailServer() as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        endpoints = resolve_gmail_endpoints()
        fake.state.valid_refresh_tokens.add("1//revoke-me-now")

        ok = revoke_token(token="1//revoke-me-now", endpoints=endpoints)
        assert ok is True
        assert "1//revoke-me-now" in fake.state.revoked_tokens

        revoke_reqs = [r for r in fake.state.requests_log if r["path"] == "/revoke"]
        assert len(revoke_reqs) == 1
        assert revoke_reqs[0]["url_query_keys"] == []
        assert revoke_reqs[0]["form_keys"] == ["token"]


def test_loopback_listener_rejects_post_and_recovers_after_single_csrf_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with FakeGmailServer() as fake:
        _apply_fake_env(monkeypatch, fake, tmp_path)
        store = GmailTokenStore(config_dir=tmp_path)
        worker_errors: list[Exception] = []

        def _probe_then_legitimate(auth_url: str) -> None:
            parsed = urlparse(auth_url)
            redirect_uri = parse_qs(parsed.query)["redirect_uri"][0]

            def _worker() -> None:
                try:
                    with httpx.Client(timeout=5.0, trust_env=False) as client:
                        post_resp = client.post(redirect_uri, data={"code": "x"})
                        assert post_resp.status_code == 405
                        bad_state = client.get(f"{redirect_uri}?code=bad&state=wrong")
                        assert bad_state.status_code == 400
                        assert bad_state.headers.get("X-Content-Type-Options") == "nosniff"
                        assert bad_state.headers.get("X-Frame-Options") == "DENY"
                        ok_resp = client.get(auth_url, follow_redirects=True)
                        assert ok_resp.status_code == 200
                except Exception as exc:
                    worker_errors.append(exc)

            threading.Thread(target=_worker, daemon=True).start()

        creds, backend, _ = run_oauth_connect(
            store=store,
            no_browser=True,
            timeout_seconds=5.0,
            on_authorize_url=_probe_then_legitimate,
        )
        assert worker_errors == []
        assert backend == "file"
        assert creds.email == fake.state.user_email


# ---------------------------------------------------------------------------
# 4. End-to-End CLI Commands + Secret Leak Canary Tests
# ---------------------------------------------------------------------------


def test_cli_connect_status_disconnect_and_canary_leak_prevention(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    canary_access = "ya29.CANARY_ACCESS_TOKEN_SECRET_7741"
    canary_refresh = "1//CANARY_REFRESH_TOKEN_SECRET_8852"
    canary_secret = "GOCSPX-CANARY_CLIENT_SECRET_9963"

    state = FakeGmailState(
        user_email="canary.analyst@example.com",
        access_token_value=canary_access,
        refresh_token_value=canary_refresh,
        expected_client_secret=canary_secret,
    )

    log_handler = _MemoryLogHandler()
    root_logger = logging.getLogger()
    root_logger.addHandler(log_handler)

    try:
        with FakeGmailServer(state=state) as fake:
            _apply_fake_env(monkeypatch, fake, tmp_path)

            # Initialize a temporary SQLite DB at SENTINEL_DB_PATH to prove zero token DB storage
            db_path = tmp_path / "sentinel.db"
            with sqlite3.connect(db_path) as conn:
                conn.execute("CREATE TABLE IF NOT EXISTS audit (note TEXT)")
                conn.commit()

            # Simulate browser visit triggered once connect prints URL to stderr
            captured_err_chunks: list[str] = []

            def _poll_and_visit_auth_url(prompt_reader: list[str]) -> None:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    text = "".join(prompt_reader)
                    if "/o/oauth2/v2/auth?" in text:
                        for token in text.split():
                            if "/o/oauth2/v2/auth?" in token:
                                resp = _direct_get(token.strip(), follow_redirects=True, timeout=5.0)
                                assert resp.status_code == 200
                                return
                    time.sleep(0.02)

            orig_stderr = sys.stderr

            class _TeeStderr:
                def write(self, data: str) -> int:
                    captured_err_chunks.append(data)
                    return orig_stderr.write(data)

                def flush(self) -> None:
                    orig_stderr.flush()

                def isatty(self) -> bool:
                    return False

            monkeypatch.setattr(sys, "stderr", _TeeStderr())
            t = threading.Thread(
                target=_poll_and_visit_auth_url,
                args=(captured_err_chunks,),
                daemon=True,
            )
            t.start()

            rc_connect = cli_main(["gmail", "connect", "--no-browser", "--timeout", "10", "--json"])
            assert rc_connect == 0
            out_connect = capsys.readouterr().out
            data_connect = json.loads(out_connect)
            assert data_connect["connected"] is True
            assert data_connect["email"] == "canary.analyst@example.com"
            assert data_connect["backend"] == "file"
            assert data_connect["token_suffix"] == "****8852"
            assert data_connect["notice"] is not None

            store = GmailTokenStore(config_dir=tmp_path)
            assert (stat.S_IMODE(store.tokens_path.stat().st_mode)) == 0o600
            assert (stat.S_IMODE(tmp_path.stat().st_mode)) == 0o700

            # Force expired access token to test live `--check` refresh + profile verification
            saved = store.load()
            assert saved is not None
            expired = GmailCredentials(
                email=saved.email,
                granted_scope=saved.granted_scope,
                refresh_token=saved.refresh_token,
                access_token=saved.access_token,
                expires_at=time.time() - 60,
                backend=saved.backend,
            )
            store.save(expired)

            rc_status = cli_main(["gmail", "status", "--check", "--json"])
            assert rc_status == 0
            data_status = json.loads(capsys.readouterr().out)
            assert data_status["connected"] is True
            assert data_status["token_valid"] is True
            assert data_status["email"] == "canary.analyst@example.com"
            assert data_status["token_suffix"] == "****8852"
            assert data_status["file_mode"] == "0o600"

            # Disconnect & revoke remotely
            rc_disc = cli_main(["gmail", "disconnect", "--purge", "--json"])
            assert rc_disc == 0
            data_disc = json.loads(capsys.readouterr().out)
            assert data_disc["disconnected"] is True
            assert data_disc["remote_revoked"] is True
            assert canary_refresh in fake.state.revoked_tokens
            assert not store.tokens_path.exists()
            assert not store.meta_path.exists()

            # Ensure completion script & help cover gmail
            rc_comp = cli_main(["completion", "bash"])
            assert rc_comp == 0
            assert "gmail" in capsys.readouterr().out

            # Trigger remote revoke failure gracefully on orphan token
            store.save(expired)
            fake.state.revoke_status = 500
            rc_disc_warn = cli_main(["gmail", "disconnect", "--json"])
            assert rc_disc_warn == 0
            data_disc_warn = json.loads(capsys.readouterr().out)
            assert data_disc_warn["disconnected"] is True
            assert data_disc_warn["remote_revoked"] is False
            assert not store.tokens_path.exists()

            # Assert ZERO canary secrets leaked into stdout, stderr, logs, or SQLite DB
            combined_output = "\n".join(
                [
                    out_connect,
                    json.dumps(data_status),
                    json.dumps(data_disc),
                    json.dumps(data_disc_warn),
                    "".join(captured_err_chunks),
                    "\n".join(log_handler.lines),
                    db_path.read_bytes().decode("utf-8", errors="replace"),
                ]
            )
            for needle in (
                "CANARY_ACCESS_TOKEN",
                "CANARY_REFRESH_TOKEN",
                "CANARY_CLIENT_SECRET",
                canary_access,
                canary_refresh,
                canary_secret,
            ):
                assert needle not in combined_output, f"Canary secret leaked: {needle}"

            assert mask_secret(canary_refresh) == "****8852"
    finally:
        root_logger.removeHandler(log_handler)


def test_cli_gmail_help_and_typo_suggestion(capsys: pytest.CaptureFixture[str]) -> None:
    rc_help = cli_main(["gmail"])
    assert rc_help == 0
    help_out = capsys.readouterr().out
    assert "connect" in help_out
    assert "status" in help_out
    assert "disconnect" in help_out

    with pytest.raises(SystemExit) as exc:
        cli_main(["gmail", "connect", "--no-browsre"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "--no-browser" in err
