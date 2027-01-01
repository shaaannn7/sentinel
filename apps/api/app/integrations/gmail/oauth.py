"""Installed-app OAuth 2.0 PKCE, single-use 127.0.0.1 loopback listener, refresh, and revoke."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import threading
import time
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

from app.integrations.gmail.config import (
    GMAIL_READONLY_SCOPE,
    GmailEndpointConfig,
    GmailOAuthClientConfig,
    load_gmail_client_config,
    resolve_gmail_endpoints,
)
from app.integrations.gmail.token_store import GmailCredentials, GmailTokenStore
from sentinel_cli.ui.safe import safe_str

logger = logging.getLogger(__name__)

_WRITE_OR_BROAD_MAIL_SCOPES = frozenset({
    "https://mail.google.com/",
    "https://mail.google.com",
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/gmail.insert",
    "https://www.googleapis.com/auth/gmail.labels",
    "https://www.googleapis.com/auth/gmail.settings.basic",
    "https://www.googleapis.com/auth/gmail.settings.sharing",
})

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_SUCCESS_HTML = (
    "<!DOCTYPE html><html><head><meta charset='utf-8'><title>SENTINEL Gmail Connected</title></head>"
    "<body><h3>SENTINEL authorization complete.</h3>"
    "<p>Read-only Gmail access was granted. You may close this tab and return to your terminal.</p>"
    "</body></html>"
)
_ERROR_HTML = (
    "<!DOCTYPE html><html><head><meta charset='utf-8'><title>SENTINEL Authorization Failed</title></head>"
    "<body><h3>Authorization failed or was cancelled.</h3>"
    "<p>Return to the terminal for details.</p>"
    "</body></html>"
)


class GmailOAuthError(RuntimeError):
    """Raised on OAuth flow, callback validation, or token exchange errors."""


class GmailTokenRevokedError(GmailOAuthError):
    """Raised when refresh fails because the refresh token was revoked or expired."""


@dataclass(frozen=True)
class PkcePair:
    """RFC 7636 PKCE verifier and S256 challenge."""

    verifier: str
    challenge: str
    method: str = "S256"


@dataclass(frozen=True)
class OAuthTokenResult:
    """Token payload returned by exchange or refresh (never logged)."""

    access_token: str
    refresh_token: Optional[str]
    expires_in: int
    granted_scope: str

    def __repr__(self) -> str:
        return f"OAuthTokenResult(expires_in={self.expires_in}, granted_scope={self.granted_scope!r})"


@dataclass
class _CallbackState:
    expected_state: str
    done_event: threading.Event
    consumed: bool = False
    invalid_attempts: int = 0
    code: Optional[str] = None
    error: Optional[str] = None


_REFRESH_LOCKS_GUARD = threading.Lock()
_REFRESH_LOCKS: dict[str, threading.Lock] = {}


def _get_refresh_lock(email: str) -> threading.Lock:
    key = email.strip().lower()
    with _REFRESH_LOCKS_GUARD:
        lock = _REFRESH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _REFRESH_LOCKS[key] = lock
        return lock


def generate_pkce_pair() -> PkcePair:
    """Generate a high-entropy PKCE verifier and S256 challenge."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return PkcePair(verifier=verifier, challenge=challenge, method="S256")


def build_authorization_url(
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    endpoints: GmailEndpointConfig,
) -> str:
    """Construct the read-only Google OAuth 2.0 PKCE authorization URL."""
    query = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": GMAIL_READONLY_SCOPE,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
            "access_type": "offline",
            "prompt": "consent",
        }
    )
    return f"{endpoints.auth_base}/o/oauth2/v2/auth?{query}"


class _SingleUseCallbackServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, expected_state: str) -> None:
        self.callback_state = _CallbackState(
            expected_state=expected_state,
            done_event=threading.Event(),
        )
        super().__init__(("127.0.0.1", 0), _CallbackHandler)
        self.timeout = 0.2


class _CallbackHandler(BaseHTTPRequestHandler):
    server: _SingleUseCallbackServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_static(self, status_code: int, html_body: str) -> None:
        raw = html_body.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Security-Policy", "default-src 'none'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(raw)

    def _reject_method(self) -> None:
        self._send_static(405, _ERROR_HTML)

    do_POST = _reject_method
    do_PUT = _reject_method
    do_PATCH = _reject_method
    do_DELETE = _reject_method
    do_HEAD = _reject_method
    do_OPTIONS = _reject_method

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path != "/oauth2/callback":
            self._send_static(404, _ERROR_HTML)
            return

        st = self.server.callback_state
        params = parse_qs(parsed.query, keep_blank_values=False)
        returned_states = params.get("state") or []
        if len(returned_states) != 1 or not hmac.compare_digest(
            returned_states[0], st.expected_state
        ):
            st.invalid_attempts += 1
            self._send_static(400, _ERROR_HTML)
            if st.invalid_attempts >= 5 and not st.consumed:
                st.consumed = True
                st.error = "OAuth state mismatch or missing state parameter on callback"
                st.done_event.set()
            return

        if st.consumed:
            self._send_static(410, _ERROR_HTML)
            return
        st.consumed = True

        errors = params.get("error") or []
        if errors:
            clean_err = safe_str(errors[0], defang=True)[:80]
            st.error = f"Google authorization returned error: {clean_err}"
            self._send_static(400, _ERROR_HTML)
            st.done_event.set()
            return

        codes = params.get("code") or []
        if len(codes) != 1 or not codes[0].strip():
            st.error = "OAuth callback did not include a single authorization code"
            self._send_static(400, _ERROR_HTML)
            st.done_event.set()
            return

        st.code = codes[0].strip()
        self._send_static(200, _SUCCESS_HTML)
        st.done_event.set()


def _oauth_http_client(base_url: str) -> httpx.Client:
    host = (urlsplit(base_url).hostname or "").lower()
    return httpx.Client(
        timeout=15.0,
        follow_redirects=False,
        trust_env=host not in _LOOPBACK_HOSTS,
    )


def _validate_granted_scope(raw_scope: str) -> str:
    scopes = [s.strip() for s in (raw_scope or "").split() if s.strip()]
    if not scopes:
        return GMAIL_READONLY_SCOPE
    forbidden = [s for s in scopes if s in _WRITE_OR_BROAD_MAIL_SCOPES]
    if forbidden:
        raise GmailOAuthError(
            f"Refusing token with overly broad mail scope(s): {', '.join(forbidden)}"
        )
    if GMAIL_READONLY_SCOPE not in scopes:
        raise GmailOAuthError(
            f"OAuth token did not grant required read-only scope {GMAIL_READONLY_SCOPE}"
        )
    return " ".join(scopes)


def _extract_oauth_error_code(resp: httpx.Response) -> str:
    try:
        payload = resp.json()
        if isinstance(payload, dict) and payload.get("error"):
            return safe_str(str(payload["error"]), defang=False)[:64]
    except Exception:
        pass
    return f"HTTP {resp.status_code}"


def exchange_code_for_tokens(
    *,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    client_cfg: GmailOAuthClientConfig,
    endpoints: GmailEndpointConfig,
) -> OAuthTokenResult:
    """Exchange a single-use OAuth authorization code + PKCE verifier for tokens."""
    form: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
        "client_id": client_cfg.client_id,
    }
    if client_cfg.client_secret:
        form["client_secret"] = client_cfg.client_secret

    token_url = f"{endpoints.oauth_base}/token"
    with _oauth_http_client(token_url) as client:
        resp = client.post(token_url, data=form)

    if resp.status_code >= 300:
        err_code = _extract_oauth_error_code(resp)
        raise GmailOAuthError(f"Token exchange failed ({err_code})")

    payload = resp.json()
    access_token = str(payload.get("access_token") or "").strip()
    refresh_token = str(payload.get("refresh_token") or "").strip() or None
    if not access_token:
        raise GmailOAuthError("OAuth token response missing access_token")
    if not refresh_token:
        raise GmailOAuthError(
            "OAuth token response did not return a refresh_token. Re-run with consent prompt or revoke prior app grant."
        )
    expires_in = max(60, int(payload.get("expires_in") or 3600))
    granted_scope = _validate_granted_scope(str(payload.get("scope") or ""))
    return OAuthTokenResult(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
        granted_scope=granted_scope,
    )


def refresh_access_token(
    *,
    refresh_token: str,
    client_cfg: GmailOAuthClientConfig,
    endpoints: GmailEndpointConfig,
) -> OAuthTokenResult:
    """Refresh an expired access token using the stored refresh token."""
    form: dict[str, str] = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_cfg.client_id,
    }
    if client_cfg.client_secret:
        form["client_secret"] = client_cfg.client_secret

    token_url = f"{endpoints.oauth_base}/token"
    with _oauth_http_client(token_url) as client:
        resp = client.post(token_url, data=form)

    if resp.status_code >= 300:
        err_code = _extract_oauth_error_code(resp)
        if err_code == "invalid_grant" or resp.status_code == 401:
            raise GmailTokenRevokedError(
                "Gmail refresh token is expired or revoked (invalid_grant). Run `sentinel gmail connect` again."
            )
        raise GmailOAuthError(f"Gmail token refresh failed ({err_code})")

    payload = resp.json()
    access_token = str(payload.get("access_token") or "").strip()
    if not access_token:
        raise GmailOAuthError("Gmail token refresh response missing access_token")
    new_refresh = str(payload.get("refresh_token") or "").strip() or None
    expires_in = max(60, int(payload.get("expires_in") or 3600))
    granted_scope = _validate_granted_scope(str(payload.get("scope") or ""))
    return OAuthTokenResult(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_in=expires_in,
        granted_scope=granted_scope,
    )


def revoke_token(*, token: str, endpoints: GmailEndpointConfig) -> bool:
    """Revoke refresh or access token at Google's OAuth revoke endpoint via POST."""
    if not token:
        return False
    revoke_url = f"{endpoints.oauth_base}/revoke"
    with _oauth_http_client(revoke_url) as client:
        resp = client.post(revoke_url, data={"token": token})
    if resp.status_code == 200:
        return True
    if resp.status_code == 400 and _extract_oauth_error_code(resp) == "invalid_token":
        return False
    raise GmailOAuthError(f"Token revocation returned HTTP {resp.status_code}")


def fetch_gmail_profile(
    *,
    access_token: str,
    endpoints: GmailEndpointConfig,
) -> tuple[str, Optional[str]]:
    """Fetch authenticated user profile via strict GET /gmail/v1/users/me/profile."""
    profile_url = f"{endpoints.api_base}/gmail/v1/users/me/profile"
    with _oauth_http_client(profile_url) as client:
        resp = client.get(
            profile_url,
            headers={"Authorization": f"Bearer {access_token}"},
        )
    if resp.status_code == 401:
        raise GmailOAuthError("Gmail access token unauthorized (HTTP 401)")
    if resp.status_code >= 300:
        raise GmailOAuthError(f"Gmail profile lookup failed with HTTP {resp.status_code}")

    data = resp.json()
    email_addr = str(data.get("emailAddress") or "").strip()
    history_id = str(data.get("historyId") or "").strip() or None
    if not email_addr or "@" not in email_addr:
        raise GmailOAuthError("Gmail profile response missing emailAddress")
    return email_addr, history_id


def get_valid_access_token(
    store: GmailTokenStore,
    *,
    client_cfg: Optional[GmailOAuthClientConfig] = None,
    endpoints: Optional[GmailEndpointConfig] = None,
    force_refresh: bool = False,
) -> GmailCredentials:
    """Return credentials with a non-expired access token, refreshing automatically when needed."""
    creds = store.load()
    if creds is None:
        raise GmailOAuthError("No connected Gmail account. Run `sentinel gmail connect` first.")

    now = time.time()
    if (
        not force_refresh
        and creds.access_token
        and creds.expires_at is not None
        and creds.expires_at > now + 60.0
    ):
        return creds

    cfg = client_cfg or load_gmail_client_config()
    eps = endpoints or resolve_gmail_endpoints()
    lock = _get_refresh_lock(creds.email)
    with lock:
        latest = store.load(creds.email) or creds
        now = time.time()
        if (
            not force_refresh
            and latest.access_token
            and latest.expires_at is not None
            and latest.expires_at > now + 60.0
        ):
            return latest

        refreshed = refresh_access_token(
            refresh_token=latest.refresh_token,
            client_cfg=cfg,
            endpoints=eps,
        )
        updated = GmailCredentials(
            email=latest.email,
            granted_scope=refreshed.granted_scope or latest.granted_scope,
            refresh_token=refreshed.refresh_token or latest.refresh_token,
            access_token=refreshed.access_token,
            expires_at=time.time() + float(refreshed.expires_in),
            backend=latest.backend,
        )
        store.save(updated)
        return updated


def run_oauth_connect(
    *,
    store: Optional[GmailTokenStore] = None,
    no_browser: bool = False,
    timeout_seconds: float = 120.0,
    on_authorize_url: Optional[Callable[[str], None]] = None,
    on_browser_failed: Optional[Callable[[str], None]] = None,
    browser_opener: Callable[[str], bool] = webbrowser.open,
) -> tuple[GmailCredentials, str, bool]:
    """Execute installed-app PKCE loopback OAuth flow and save credentials locally.

    Returns (credentials, backend_used, file_fallback_notice_needed).
    """
    client_cfg = load_gmail_client_config()
    endpoints = resolve_gmail_endpoints()
    token_store = store or GmailTokenStore()

    pkce = generate_pkce_pair()
    state = secrets.token_urlsafe(32)
    bounded_timeout = max(0.2, min(300.0, float(timeout_seconds)))

    server = _SingleUseCallbackServer(expected_state=state)
    stop_flag = threading.Event()

    def _serve_until_done() -> None:
        while not stop_flag.is_set() and not server.callback_state.done_event.is_set():
            server.handle_request()

    worker = threading.Thread(target=_serve_until_done, name="sentinel-gmail-oauth", daemon=True)
    worker.start()
    try:
        port = int(server.server_address[1])
        redirect_uri = f"http://127.0.0.1:{port}/oauth2/callback"
        auth_url = build_authorization_url(
            client_id=client_cfg.client_id,
            redirect_uri=redirect_uri,
            state=state,
            code_challenge=pkce.challenge,
            endpoints=endpoints,
        )

        if on_authorize_url is not None:
            on_authorize_url(auth_url)

        if not no_browser:
            opened = False
            try:
                opened = bool(browser_opener(auth_url))
            except Exception as exc:
                logger.debug("Browser launch skipped (%s)", type(exc).__name__)
            if not opened and on_browser_failed is not None:
                on_browser_failed(auth_url)

        if not server.callback_state.done_event.wait(timeout=bounded_timeout):
            raise GmailOAuthError(
                f"Timed out after {bounded_timeout:.0f}s waiting for OAuth callback on {redirect_uri}"
            )

        if server.callback_state.error:
            raise GmailOAuthError(server.callback_state.error)

        code = server.callback_state.code
        if not code:
            raise GmailOAuthError("OAuth callback completed without an authorization code")
    finally:
        stop_flag.set()
        worker.join(timeout=1.0)
        server.server_close()

    tokens = exchange_code_for_tokens(
        code=code,
        code_verifier=pkce.verifier,
        redirect_uri=redirect_uri,
        client_cfg=client_cfg,
        endpoints=endpoints,
    )
    email_addr, _history_id = fetch_gmail_profile(
        access_token=tokens.access_token,
        endpoints=endpoints,
    )
    creds = GmailCredentials(
        email=email_addr,
        granted_scope=tokens.granted_scope,
        refresh_token=tokens.refresh_token or "",
        access_token=tokens.access_token,
        expires_at=time.time() + float(tokens.expires_in),
    )
    backend_used, show_notice = token_store.save(creds)
    stored = GmailCredentials(
        email=creds.email,
        granted_scope=creds.granted_scope,
        refresh_token=creds.refresh_token,
        access_token=creds.access_token,
        expires_at=creds.expires_at,
        backend=backend_used,
    )
    return stored, backend_used, show_notice
