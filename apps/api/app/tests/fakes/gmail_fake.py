"""Local fake Google OAuth 2.0 + Gmail REST v1 server for offline tests.

Binds strictly to ``127.0.0.1:<ephemeral>`` using stdlib ``ThreadingHTTPServer`` so
CLI and integration tests can exercise full PKCE S256 OAuth, token refresh,
revocation, rate-limit backoff, history sync, and raw MIME fetching without network
access or external dependencies.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse


@dataclass
class FakeAuthCodeRecord:
    """Server-side single-use authorization code binding."""

    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    scope: str
    consumed: bool = False


@dataclass
class FakeGmailMessage:
    """In-memory Gmail message fixture for REST ``messages.list`` / ``messages.get``."""

    id: str
    thread_id: str
    internal_date_ms: int
    raw_bytes: bytes
    label_ids: List[str] = field(default_factory=lambda: ["INBOX"])
    size_estimate: Optional[int] = None
    history_id: str = "1001"
    snippet: str = ""
    override_raw_b64: Optional[str] = None

    def effective_size(self) -> int:
        return self.size_estimate if self.size_estimate is not None else len(self.raw_bytes)


@dataclass
class FakeHistoryEvent:
    """In-memory Gmail history record entry for ``users.history.list``."""

    history_id: int
    added_message_ids: List[str] = field(default_factory=list)


@dataclass
class FakeGmailState:
    """Mutable server state guarded by an RLock for deterministic tests."""

    expected_client_id: str = "test-gmail-client.apps.googleusercontent.com"
    expected_client_secret: Optional[str] = "test-gmail-client-secret"
    user_email: str = "analyst@example.com"
    granted_scope: str = "https://www.googleapis.com/auth/gmail.readonly"
    current_history_id: str = "1001"
    oldest_valid_history_id: int = 1
    messages_total: int = 2
    threads_total: int = 2

    access_token_value: str = "ya29.fake-access-token"
    refresh_token_value: str = "1//fake-refresh-token"
    expires_in: int = 3600

    # Failure & edge-case knobs
    refresh_error: Optional[str] = None
    exchange_error: Optional[str] = None
    profile_error_status: Optional[int] = None
    revoke_status: int = 200
    allow_plain_pkce: bool = False
    omit_refresh_token_on_exchange: bool = False
    auto_approve_auth: bool = True
    max_page_size: int = 100
    queued_api_errors: List[Tuple[int, Dict[str, Any], Dict[str, str]]] = field(default_factory=list)
    per_message_errors: Dict[str, List[Tuple[int, Dict[str, Any], Dict[str, str]]]] = field(
        default_factory=dict
    )

    # Storage & counters
    messages: Dict[str, FakeGmailMessage] = field(default_factory=dict)
    history_events: List[FakeHistoryEvent] = field(default_factory=list)
    auth_codes: Dict[str, FakeAuthCodeRecord] = field(default_factory=dict)
    valid_access_tokens: set[str] = field(default_factory=set)
    valid_refresh_tokens: set[str] = field(default_factory=set)
    revoked_tokens: List[str] = field(default_factory=list)
    requests_log: List[Dict[str, Any]] = field(default_factory=list)
    listed_queries: List[Dict[str, Any]] = field(default_factory=list)
    listed_history_queries: List[Dict[str, Any]] = field(default_factory=list)
    minimal_get_ids: List[str] = field(default_factory=list)
    raw_get_ids: List[str] = field(default_factory=list)
    token_exchange_count: int = 0
    refresh_count: int = 0
    lock: threading.RLock = field(default_factory=threading.RLock)


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _is_loopback_redirect(redirect_uri: str) -> bool:
    parsed = urlparse(redirect_uri)
    return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}


class _FakeGmailHandler(BaseHTTPRequestHandler):
    """HTTP handler implementing Google OAuth + Gmail REST endpoints."""

    server_version = "SentinelFakeGmail/1.0"
    state: FakeGmailState  # Attached dynamically on subclasses per server instance

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr HTTP request logs to keep test & CLI output clean.
        return None

    def _send_json(self, status: int, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, status: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_body_bytes(self) -> bytes:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return b""
        try:
            length = max(0, int(raw_len))
        except ValueError:
            return b""
        return self.rfile.read(length) if length > 0 else b""

    def _record_request(
        self,
        method: str,
        path: str,
        url_query_keys: List[str],
        form_keys: Optional[List[str]] = None,
    ) -> None:
        with self.state.lock:
            self.state.requests_log.append(
                {
                    "method": method,
                    "path": path,
                    "url_query_keys": url_query_keys,
                    "form_keys": form_keys or [],
                    "has_auth": bool(self.headers.get("Authorization")),
                }
            )

    def _check_bearer(self) -> Optional[Tuple[int, Dict[str, Any]]]:
        auth_header = self.headers.get("Authorization") or ""
        if not auth_header.startswith("Bearer "):
            return 401, {"error": {"code": 401, "message": "Missing bearer credential"}}
        token = auth_header[len("Bearer ") :].strip()
        with self.state.lock:
            if token not in self.state.valid_access_tokens:
                return 401, {"error": {"code": 401, "message": "Invalid Credentials"}}
        return None

    def _pop_queued_api_error(self) -> Optional[Tuple[int, Dict[str, Any], Dict[str, str]]]:
        with self.state.lock:
            if self.state.queued_api_errors:
                return self.state.queued_api_errors.pop(0)
        return None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        self._record_request("GET", parsed.path, sorted(query.keys()))

        if parsed.path == "/o/oauth2/v2/auth":
            self._handle_authorize(query)
            return

        if parsed.path == "/gmail/v1/users/me/profile":
            self._handle_profile()
            return

        if parsed.path == "/gmail/v1/users/me/messages":
            self._handle_list_messages(query)
            return

        if parsed.path.startswith("/gmail/v1/users/me/messages/"):
            msg_id = parsed.path[len("/gmail/v1/users/me/messages/") :]
            self._handle_get_message(msg_id, query)
            return

        if parsed.path == "/gmail/v1/users/me/history":
            self._handle_history(query)
            return

        self._send_json(404, {"error": {"code": 404, "message": f"Unknown GET path: {parsed.path}"}})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        url_query = parse_qs(parsed.query, keep_blank_values=True)
        raw_body = self._read_body_bytes()
        form = parse_qs(raw_body.decode("utf-8", errors="replace"), keep_blank_values=True)
        self._record_request("POST", parsed.path, sorted(url_query.keys()), sorted(form.keys()))

        if parsed.path == "/token":
            self._handle_token(form)
            return

        if parsed.path == "/revoke":
            self._handle_revoke(form, parsed.query)
            return

        self._send_json(404, {"error": {"code": 404, "message": f"Unknown POST path: {parsed.path}"}})

    def _handle_forbidden_write(self, method: str) -> None:
        parsed = urlparse(self.path)
        self._record_request(method, parsed.path, [])
        self._send_json(405, {"error": {"code": 405, "message": f"Method {method} forbidden"}})

    def do_PUT(self) -> None:
        self._handle_forbidden_write("PUT")

    def do_PATCH(self) -> None:
        self._handle_forbidden_write("PATCH")

    def do_DELETE(self) -> None:
        self._handle_forbidden_write("DELETE")

    def _handle_authorize(self, query: Dict[str, List[str]]) -> None:
        client_id = (query.get("client_id") or [""])[0]
        redirect_uri = (query.get("redirect_uri") or [""])[0]
        response_type = (query.get("response_type") or [""])[0]
        state = (query.get("state") or [""])[0]
        scope = (query.get("scope") or [""])[0]
        code_challenge = (query.get("code_challenge") or [""])[0]
        method = (query.get("code_challenge_method") or [""])[0]

        with self.state.lock:
            expected_cid = self.state.expected_client_id
            allow_plain = self.state.allow_plain_pkce
            auto_approve = self.state.auto_approve_auth

        if not client_id or client_id != expected_cid:
            self._send_html(400, "invalid_client")
            return
        if response_type != "code":
            self._send_html(400, "unsupported_response_type")
            return
        if not redirect_uri or not _is_loopback_redirect(redirect_uri):
            self._send_html(400, "invalid_redirect_uri")
            return
        if not state or not scope or not code_challenge:
            self._send_html(400, "invalid_request")
            return
        if method != "S256" and not (allow_plain and method == "plain"):
            self._send_html(400, "invalid_code_challenge_method")
            return

        if not auto_approve:
            self._send_html(200, "<h1>Consent required</h1>")
            return

        code = f"fake-auth-code-{secrets.token_urlsafe(12)}"
        with self.state.lock:
            self.state.auth_codes[code] = FakeAuthCodeRecord(
                code=code,
                client_id=client_id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                code_challenge_method=method,
                scope=self.state.granted_scope,
            )

        sep = "&" if "?" in redirect_uri else "?"
        target = f"{redirect_uri}{sep}{urlencode({'code': code, 'state': state})}"
        self.send_response(302)
        self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _handle_token(self, form: Dict[str, List[str]]) -> None:
        grant_type = (form.get("grant_type") or [""])[0]
        client_id = (form.get("client_id") or [""])[0]
        client_secret = (form.get("client_secret") or [None])[0]

        with self.state.lock:
            expected_cid = self.state.expected_client_id
            expected_secret = self.state.expected_client_secret

        if client_id != expected_cid:
            self._send_json(401, {"error": "invalid_client", "error_description": "Invalid client_id"})
            return
        if expected_secret is not None and client_secret != expected_secret:
            self._send_json(401, {"error": "invalid_client", "error_description": "Invalid client_secret"})
            return

        if grant_type == "authorization_code":
            code = (form.get("code") or [""])[0]
            redirect_uri = (form.get("redirect_uri") or [""])[0]
            verifier = (form.get("code_verifier") or [""])[0]

            with self.state.lock:
                if self.state.exchange_error:
                    self._send_json(400, {"error": self.state.exchange_error})
                    return
                rec = self.state.auth_codes.get(code)
                if rec is None or rec.consumed:
                    self._send_json(400, {"error": "invalid_grant", "error_description": "Invalid or used code"})
                    return
                if rec.client_id != client_id or rec.redirect_uri != redirect_uri:
                    self._send_json(400, {"error": "invalid_grant", "error_description": "Redirect URI mismatch"})
                    return
                if rec.code_challenge_method == "S256":
                    ok = secrets.compare_digest(_s256(verifier), rec.code_challenge)
                else:
                    ok = self.state.allow_plain_pkce and secrets.compare_digest(verifier, rec.code_challenge)
                if not verifier or not ok:
                    self._send_json(400, {"error": "invalid_grant", "error_description": "PKCE verification failed"})
                    return

                rec.consumed = True
                self.state.token_exchange_count += 1
                access_tok = self.state.access_token_value
                refresh_tok = self.state.refresh_token_value
                self.state.valid_access_tokens.add(access_tok)
                if not self.state.omit_refresh_token_on_exchange:
                    self.state.valid_refresh_tokens.add(refresh_tok)
                payload: Dict[str, Any] = {
                    "access_token": access_tok,
                    "token_type": "Bearer",
                    "expires_in": self.state.expires_in,
                    "scope": rec.scope,
                }
                if not self.state.omit_refresh_token_on_exchange:
                    payload["refresh_token"] = refresh_tok
            self._send_json(200, payload)
            return

        if grant_type == "refresh_token":
            refresh_tok = (form.get("refresh_token") or [""])[0]
            with self.state.lock:
                if self.state.refresh_error:
                    err = self.state.refresh_error
                    status = 401 if err == "unauthorized_client" else 400
                    self._send_json(status, {"error": err, "error_description": f"Refresh failed: {err}"})
                    return
                if not refresh_tok or refresh_tok not in self.state.valid_refresh_tokens:
                    self._send_json(400, {"error": "invalid_grant", "error_description": "Revoked refresh token"})
                    return
                self.state.refresh_count += 1
                new_access = f"{self.state.access_token_value}-r{self.state.refresh_count}"
                self.state.valid_access_tokens.add(new_access)
                payload = {
                    "access_token": new_access,
                    "token_type": "Bearer",
                    "expires_in": self.state.expires_in,
                    "scope": self.state.granted_scope,
                }
            self._send_json(200, payload)
            return

        self._send_json(400, {"error": "unsupported_grant_type"})

    def _handle_revoke(self, form: Dict[str, List[str]], raw_query: str) -> None:
        query_params = parse_qs(raw_query, keep_blank_values=True)
        token = (form.get("token") or query_params.get("token") or [""])[0]
        with self.state.lock:
            status = self.state.revoke_status
            if not token:
                self._send_json(400, {"error": "invalid_request"})
                return
            if status == 200:
                self.state.revoked_tokens.append(token)
                self.state.valid_access_tokens.discard(token)
                self.state.valid_refresh_tokens.discard(token)
                if token == self.state.refresh_token_value:
                    self.state.valid_access_tokens.clear()
        if status == 200:
            self._send_json(200, {})
        else:
            self._send_json(status, {"error": "invalid_token"})

    def _handle_profile(self) -> None:
        queued = self._pop_queued_api_error()
        if queued:
            status, payload, hdrs = queued
            self._send_json(status, payload, headers=hdrs)
            return
        with self.state.lock:
            forced_status = self.state.profile_error_status
            email = self.state.user_email
            history_id = self.state.current_history_id
            messages_total = self.state.messages_total
            threads_total = self.state.threads_total
        if forced_status:
            self._send_json(forced_status, {"error": {"code": forced_status, "message": "Forced profile error"}})
            return
        auth_err = self._check_bearer()
        if auth_err:
            self._send_json(auth_err[0], auth_err[1])
            return
        self._send_json(
            200,
            {
                "emailAddress": email,
                "messagesTotal": messages_total,
                "threadsTotal": threads_total,
                "historyId": history_id,
            },
        )

    def _handle_list_messages(self, query: Dict[str, List[str]]) -> None:
        queued = self._pop_queued_api_error()
        if queued:
            status, payload, hdrs = queued
            self._send_json(status, payload, headers=hdrs)
            return
        auth_err = self._check_bearer()
        if auth_err:
            self._send_json(auth_err[0], auth_err[1])
            return

        try:
            max_results = max(1, int((query.get("maxResults") or ["50"])[0]))
        except ValueError:
            self._send_json(400, {"error": {"code": 400, "message": "Invalid maxResults"}})
            return
        page_token = (query.get("pageToken") or ["0"])[0]
        try:
            offset = max(0, int(page_token))
        except ValueError:
            self._send_json(400, {"error": {"code": 400, "message": "Invalid pageToken"}})
            return
        label_ids = query.get("labelIds") or []
        q_str = (query.get("q") or [""])[0]
        include_spam_trash = ((query.get("includeSpamTrash") or ["false"])[0]).lower() == "true"

        min_epoch_ms: Optional[int] = None
        m_newer = re.search(r"newer_than:(\d+)d\b", q_str)
        if m_newer:
            days = int(m_newer.group(1))
            min_epoch_ms = int((time.time() - days * 86400) * 1000)
        m_after = re.search(r"after:([^\s)]+)", q_str)
        if m_after:
            raw_after = m_after.group(1)
            if "/" in raw_after:
                dt = datetime.strptime(raw_after, "%Y/%m/%d").replace(tzinfo=timezone.utc)
                min_epoch_ms = max(min_epoch_ms or 0, int(dt.timestamp() * 1000))
            elif raw_after.isdigit():
                min_epoch_ms = max(min_epoch_ms or 0, int(raw_after) * 1000)

        with self.state.lock:
            self.state.listed_queries.append(
                {
                    "q": q_str,
                    "labelIds": list(label_ids),
                    "includeSpamTrash": include_spam_trash,
                    "maxResults": max_results,
                    "pageToken": page_token,
                }
            )
            ordered = sorted(
                self.state.messages.values(),
                key=lambda m: (-m.internal_date_ms, m.id),
            )
            if not include_spam_trash:
                ordered = [
                    m for m in ordered
                    if "SPAM" not in m.label_ids and "TRASH" not in m.label_ids
                ]
            if "-in:trash" in q_str.lower():
                ordered = [m for m in ordered if "TRASH" not in m.label_ids]
            if "in:spam" in q_str.lower() and "-in:spam" not in q_str.lower():
                ordered = [m for m in ordered if "SPAM" in m.label_ids]
            if min_epoch_ms is not None:
                ordered = [m for m in ordered if m.internal_date_ms >= min_epoch_ms]
            if label_ids:
                required = set(label_ids)
                ordered = [m for m in ordered if required.issubset(set(m.label_ids))]
            for token in re.findall(
                r"[A-Za-z0-9_.@-]+",
                re.sub(r"(?:-?in|newer_than|after|label):[^\s)]+", "", q_str),
            ):
                low_tok = token.lower()
                if low_tok in {"or", "and", "not"}:
                    continue
                ordered = [m for m in ordered if low_tok in m.raw_bytes.decode("utf-8", errors="replace").lower()]

            effective_page_size = min(max_results, max(1, int(self.state.max_page_size)))
            page = ordered[offset : offset + effective_page_size]
            next_offset = offset + len(page)
            has_more = next_offset < len(ordered)

        resp: Dict[str, Any] = {
            "messages": [{"id": m.id, "threadId": m.thread_id} for m in page],
            "resultSizeEstimate": len(ordered),
        }
        if has_more:
            resp["nextPageToken"] = str(next_offset)
        self._send_json(200, resp)

    def _handle_get_message(self, msg_id: str, query: Dict[str, List[str]]) -> None:
        queued = self._pop_queued_api_error()
        if queued:
            status, payload, hdrs = queued
            self._send_json(status, payload, headers=hdrs)
            return
        auth_err = self._check_bearer()
        if auth_err:
            self._send_json(auth_err[0], auth_err[1])
            return

        fmt = (query.get("format") or ["full"])[0]
        per_msg_err: Optional[Tuple[int, Dict[str, Any], Dict[str, str]]] = None
        with self.state.lock:
            msg_q = self.state.per_message_errors.get(msg_id)
            if msg_q:
                per_msg_err = msg_q.pop(0)
        if per_msg_err:
            status, payload, hdrs = per_msg_err
            self._send_json(status, payload, headers=hdrs)
            return

        with self.state.lock:
            msg = self.state.messages.get(msg_id)
            if fmt == "minimal":
                self.state.minimal_get_ids.append(msg_id)
            elif fmt == "raw":
                self.state.raw_get_ids.append(msg_id)
        if msg is None:
            self._send_json(404, {"error": {"code": 404, "message": "Requested entity was not found."}})
            return

        base_payload: Dict[str, Any] = {
            "id": msg.id,
            "threadId": msg.thread_id,
            "labelIds": list(msg.label_ids),
            "snippet": msg.snippet,
            "historyId": msg.history_id,
            "internalDate": str(msg.internal_date_ms),
            "sizeEstimate": msg.effective_size(),
        }
        if fmt == "raw":
            if msg.override_raw_b64 is not None:
                base_payload["raw"] = msg.override_raw_b64
            else:
                base_payload["raw"] = base64.urlsafe_b64encode(msg.raw_bytes).decode("ascii").rstrip("=")
        self._send_json(200, base_payload)

    def _handle_history(self, query: Dict[str, List[str]]) -> None:
        queued = self._pop_queued_api_error()
        if queued:
            status, payload, hdrs = queued
            self._send_json(status, payload, headers=hdrs)
            return
        auth_err = self._check_bearer()
        if auth_err:
            self._send_json(auth_err[0], auth_err[1])
            return

        start_raw = (query.get("startHistoryId") or [""])[0]
        try:
            start_hid = int(start_raw)
        except ValueError:
            self._send_json(400, {"error": {"code": 400, "message": "Invalid startHistoryId"}})
            return

        label_filter = (query.get("labelId") or [None])[0]
        try:
            max_results = max(1, int((query.get("maxResults") or ["100"])[0]))
        except ValueError:
            self._send_json(400, {"error": {"code": 400, "message": "Invalid maxResults"}})
            return
        try:
            offset = max(0, int((query.get("pageToken") or ["0"])[0]))
        except ValueError:
            self._send_json(400, {"error": {"code": 400, "message": "Invalid pageToken"}})
            return

        with self.state.lock:
            self.state.listed_history_queries.append(
                {
                    "startHistoryId": start_raw,
                    "labelId": label_filter,
                    "maxResults": max_results,
                    "pageToken": str(offset),
                }
            )
            if start_hid < self.state.oldest_valid_history_id:
                self._send_json(404, {"error": {"code": 404, "message": "History ID is too old"}})
                return
            events = sorted(
                [e for e in self.state.history_events if e.history_id > start_hid],
                key=lambda item: item.history_id,
            )
            current_hid = self.state.current_history_id

            history_records: List[Dict[str, Any]] = []
            for ev in events:
                added_items = []
                for mid in ev.added_message_ids:
                    msg = self.state.messages.get(mid)
                    lbls = list(msg.label_ids) if msg is not None else ["INBOX"]
                    tid = msg.thread_id if msg is not None else None
                    if label_filter and label_filter not in lbls:
                        continue
                    added_items.append({"message": {"id": mid, "threadId": tid, "labelIds": lbls}})
                if added_items:
                    history_records.append({"id": str(ev.history_id), "messagesAdded": added_items})

            effective_page_size = min(max_results, max(1, int(self.state.max_page_size)))
            page = history_records[offset : offset + effective_page_size]
            next_offset = offset + len(page)
            has_more = next_offset < len(history_records)

        resp: Dict[str, Any] = {"history": page, "historyId": current_hid}
        if has_more:
            resp["nextPageToken"] = str(next_offset)
        self._send_json(200, resp)


class FakeGmailServer:
    """Context-managed local HTTP fake Google OAuth + Gmail REST server."""

    def __init__(self, state: Optional[FakeGmailState] = None) -> None:
        self.state = state or FakeGmailState()
        # Dynamically bind handler class per server so concurrent tests stay isolated.
        handler_cls = type(
            "BoundFakeGmailHandler",
            (_FakeGmailHandler,),
            {"state": self.state},
        )
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="sentinel-fake-gmail",
            daemon=True,
        )
        self._started = False

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def env_vars(self) -> Dict[str, str]:
        """Return environment variable overrides routing Sentinel Gmail OAuth/API here."""
        return {
            "GOOGLE_AUTH_BASE": self.base_url,
            "GOOGLE_OAUTH_BASE": self.base_url,
            "GMAIL_API_BASE": self.base_url,
            "GMAIL_CLIENT_ID": self.state.expected_client_id,
            "GMAIL_CLIENT_SECRET": self.state.expected_client_secret or "",
        }

    def issue_code(
        self,
        *,
        code_verifier: str,
        redirect_uri: str,
        client_id: Optional[str] = None,
        method: str = "S256",
        scope: Optional[str] = None,
    ) -> str:
        """Register an authorization code directly for unit/adversarial token tests."""
        code = f"direct-code-{secrets.token_urlsafe(10)}"
        challenge = _s256(code_verifier) if method == "S256" else code_verifier
        with self.state.lock:
            self.state.auth_codes[code] = FakeAuthCodeRecord(
                code=code,
                client_id=client_id or self.state.expected_client_id,
                redirect_uri=redirect_uri,
                code_challenge=challenge,
                code_challenge_method=method,
                scope=scope or self.state.granted_scope,
            )
        return code

    def start(self) -> "FakeGmailServer":
        if not self._started:
            self._thread.start()
            self._started = True
        return self

    def close(self) -> None:
        if self._started:
            self._httpd.shutdown()
            self._thread.join(timeout=2.0)
            self._started = False
        self._httpd.server_close()

    def __enter__(self) -> "FakeGmailServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
