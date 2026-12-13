"""Strict GET-only, allowlisted Gmail REST v1 client."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import logging
import random
import re
import time
from typing import Any, Callable, Iterable, Optional, Sequence
from urllib.parse import urlsplit

import httpx

from app.integrations.gmail.config import (
    GmailEndpointConfig,
    GmailOAuthClientConfig,
    load_gmail_client_config,
    resolve_gmail_endpoints,
)
from app.integrations.gmail.oauth import (
    GmailCredentials,
    get_valid_access_token,
)
from app.integrations.gmail.token_store import GmailTokenStore
from sentinel_cli.ui.safe import safe_str

logger = logging.getLogger(__name__)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MESSAGE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_FORBIDDEN_MESSAGE_SEGMENTS = frozenset(
    {
        "send",
        "import",
        "insert",
        "batchmodify",
        "batchdelete",
        "modify",
        "trash",
        "untrash",
        "delete",
    }
)
_ALLOWED_GET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/gmail/v1/users/me/profile$"),
    re.compile(r"^/gmail/v1/users/me/messages$"),
    re.compile(r"^/gmail/v1/users/me/messages/[A-Za-z0-9_-]{1,128}$"),
    re.compile(r"^/gmail/v1/users/me/history$"),
)
_RATE_LIMIT_REASONS = frozenset({"rateLimitExceeded", "userRateLimitExceeded"})
_RNG = random.SystemRandom()


class GmailClientError(RuntimeError):
    """Base exception for read-only Gmail REST client errors."""


class GmailReadOnlyViolationError(GmailClientError):
    """Raised when a non-GET HTTP method or non-allowlisted Gmail API path is attempted."""


class GmailRateLimitError(GmailClientError):
    """Raised when Gmail rate-limit/transient retries are exhausted."""


class GmailHistoryExpiredError(GmailClientError):
    """Raised when Google returns HTTP 404 for an expired startHistoryId."""


class GmailMessageOversizedError(GmailClientError):
    """Raised when a message sizeEstimate or decoded payload exceeds max_bytes."""


class GmailMessageMalformedError(GmailClientError):
    """Raised when a Gmail API message payload is missing or invalid."""


@dataclass(frozen=True)
class GmailProfile:
    email_address: str
    messages_total: int
    threads_total: int
    history_id: Optional[str]


@dataclass(frozen=True)
class GmailMessageStub:
    id: str
    thread_id: Optional[str]


@dataclass(frozen=True)
class GmailMessageListPage:
    messages: tuple[GmailMessageStub, ...]
    next_page_token: Optional[str]
    result_size_estimate: int


@dataclass(frozen=True)
class GmailMessageMeta:
    id: str
    thread_id: Optional[str]
    label_ids: tuple[str, ...]
    internal_date: Optional[datetime]
    size_estimate: Optional[int]
    history_id: Optional[str]
    snippet: str


@dataclass(frozen=True)
class GmailRawMessage:
    id: str
    thread_id: Optional[str]
    label_ids: tuple[str, ...]
    internal_date: Optional[datetime]
    size_estimate: Optional[int]
    history_id: Optional[str]
    raw_bytes: bytes


@dataclass(frozen=True)
class GmailHistoryMessage:
    id: str
    thread_id: Optional[str]
    label_ids: tuple[str, ...]


@dataclass(frozen=True)
class GmailHistoryPage:
    added_message_ids: tuple[str, ...]
    history_id: Optional[str]
    next_page_token: Optional[str]
    added_messages: tuple[GmailHistoryMessage, ...] = ()


def validate_gmail_message_id(message_id: str) -> str:
    """Ensure a Gmail message ID contains strictly safe identifier characters."""
    cleaned = (message_id or "").strip()
    if not _MESSAGE_ID_RE.fullmatch(cleaned) or cleaned.lower() in _FORBIDDEN_MESSAGE_SEGMENTS:
        raise GmailReadOnlyViolationError(f"Unsafe or invalid Gmail message ID: {cleaned!r}")
    return cleaned


def validate_readonly_request(method: str, path: str) -> str:
    """Enforce HTTP GET and the strict Gmail REST read-only path allowlist."""
    normalized_method = (method or "").strip().upper()
    if normalized_method != "GET":
        raise GmailReadOnlyViolationError(
            f"Refusing non-GET method {normalized_method!r}; Gmail integration is strictly read-only."
        )
    if not isinstance(path, str):
        raise GmailReadOnlyViolationError("Gmail request path must be a string.")
    lowered = path.lower()
    if (
        not path.startswith("/gmail/v1/")
        or "?" in path
        or "#" in path
        or "\\" in path
        or ".." in path
        or "%2f" in lowered
        or "://" in path
    ):
        raise GmailReadOnlyViolationError(f"Refusing malformed or ambiguous Gmail API path: {path!r}")
    if not any(pat.fullmatch(path) for pat in _ALLOWED_GET_PATTERNS):
        raise GmailReadOnlyViolationError(
            f"Refusing non-allowlisted Gmail API path {path!r}; write/modify/send endpoints are forbidden."
        )
    if path.startswith("/gmail/v1/users/me/messages/"):
        segment = path.rsplit("/", 1)[-1].lower()
        if segment in _FORBIDDEN_MESSAGE_SEGMENTS:
            raise GmailReadOnlyViolationError(
                f"Refusing reserved Gmail message action endpoint {path!r}; write/modify/send endpoints are forbidden."
            )
    return path


def decode_gmail_raw(raw_b64: str, *, max_bytes: int) -> bytes:
    """Decode Gmail base64url raw RFC 822 bytes with strict pre-decode size protection."""
    if not isinstance(raw_b64, str) or not raw_b64.strip():
        raise GmailMessageMalformedError("Gmail message payload missing raw RFC 822 data.")
    compact = "".join(raw_b64.split())
    max_encoded_len = ((max_bytes + 2) // 3) * 4 + 16
    if len(compact) > max_encoded_len:
        raise GmailMessageOversizedError(
            f"Encoded Gmail raw payload exceeds maximum limit ({max_bytes} bytes)."
        )
    padded = compact + ("=" * ((-len(compact)) % 4))
    try:
        decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise GmailMessageMalformedError(f"Invalid base64url Gmail raw payload: {exc}") from exc
    if not decoded:
        raise GmailMessageMalformedError("Decoded Gmail raw payload is empty.")
    if len(decoded) > max_bytes:
        raise GmailMessageOversizedError(
            f"Decoded message size {len(decoded)} bytes exceeds limit of {max_bytes} bytes."
        )
    return decoded


def _parse_internal_date(raw_ms: Any) -> Optional[datetime]:
    if raw_ms is None or raw_ms == "":
        return None
    try:
        ms = int(str(raw_ms).strip())
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)


def _parse_size_estimate(raw_val: Any) -> Optional[int]:
    if raw_val is None or raw_val == "":
        return None
    try:
        val = int(raw_val)
    except (TypeError, ValueError):
        return None
    return val if val >= 0 else None


def _is_rate_limit_403(resp: httpx.Response) -> bool:
    if resp.status_code != 403:
        return False
    try:
        data = resp.json()
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    err = data.get("error")
    if not isinstance(err, dict):
        return False
    for item in err.get("errors") or []:
        if isinstance(item, dict) and item.get("reason") in _RATE_LIMIT_REASONS:
            return True
    msg = str(err.get("message") or "").lower()
    return "ratelimit" in msg or "rate limit" in msg or "quota" in msg


def _parse_retry_after(resp: httpx.Response, *, max_sleep: float) -> Optional[float]:
    raw = resp.headers.get("Retry-After")
    if not raw:
        return None
    cleaned = raw.strip()
    try:
        secs = float(cleaned)
    except ValueError:
        try:
            target_dt = parsedate_to_datetime(cleaned)
        except (TypeError, ValueError):
            return None
        if target_dt.tzinfo is None:
            target_dt = target_dt.replace(tzinfo=timezone.utc)
        secs = max(0.0, (target_dt - datetime.now(timezone.utc)).total_seconds())
    if secs < 0:
        return None
    return min(secs, max_sleep)


class GmailReadOnlyClient:
    """Thread-safe GET-only client for the Gmail REST v1 API."""

    def __init__(
        self,
        store: GmailTokenStore,
        *,
        client_cfg: Optional[GmailOAuthClientConfig] = None,
        endpoints: Optional[GmailEndpointConfig] = None,
        timeout_seconds: float = 20.0,
        max_retries: int = 4,
        base_backoff_seconds: float = 0.25,
        max_backoff_seconds: float = 8.0,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.store = store
        self.endpoints = endpoints or resolve_gmail_endpoints()
        self.client_cfg = client_cfg or load_gmail_client_config()
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(0, int(max_retries))
        self.base_backoff_seconds = max(0.0, float(base_backoff_seconds))
        self.max_backoff_seconds = max(0.1, float(max_backoff_seconds))
        self.sleep_fn = sleep_fn
        host = (urlsplit(self.endpoints.api_base).hostname or "").lower()
        self._client = httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            trust_env=host not in _LOOPBACK_HOSTS,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GmailReadOnlyClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _current_access_token(self, *, force_refresh: bool = False) -> GmailCredentials:
        return get_valid_access_token(
            self.store,
            client_cfg=self.client_cfg,
            endpoints=self.endpoints,
            force_refresh=force_refresh,
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Sequence[tuple[str, str]] | dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Execute a validated read-only request; raises on any non-GET or non-allowlisted path."""
        validated_path = validate_readonly_request(method, path)
        return self._get_json(validated_path, params=params)

    def _get_json(
        self,
        path: str,
        *,
        params: Optional[Sequence[tuple[str, str]] | dict[str, Any]] = None,
    ) -> dict[str, Any]:
        validated_path = validate_readonly_request("GET", path)
        target_url = f"{self.endpoints.api_base}{validated_path}"

        refreshed_after_401 = False
        creds = self._current_access_token(force_refresh=False)

        for attempt in range(self.max_retries + 1):
            headers = {"Authorization": f"Bearer {creds.access_token or ''}"}
            try:
                resp = self._client.get(target_url, params=params, headers=headers)
            except httpx.HTTPError as exc:
                if attempt >= self.max_retries:
                    raise GmailClientError(f"Gmail API network error: {type(exc).__name__}") from exc
                self._sleep_backoff(attempt, retry_after=None)
                continue

            if resp.status_code == 401 and not refreshed_after_401:
                refreshed_after_401 = True
                # Another thread may already have rotated the token since `creds` was loaded.
                latest = self.store.load(creds.email)
                if (
                    latest is not None
                    and latest.access_token
                    and latest.access_token != creds.access_token
                ):
                    creds = latest
                else:
                    creds = self._current_access_token(force_refresh=True)
                continue

            if resp.status_code == 429 or _is_rate_limit_403(resp) or 500 <= resp.status_code < 600:
                if attempt >= self.max_retries:
                    raise GmailRateLimitError(
                        f"Gmail API rate limit or temporary error persisted (HTTP {resp.status_code})."
                    )
                retry_after = _parse_retry_after(resp, max_sleep=self.max_backoff_seconds)
                self._sleep_backoff(attempt, retry_after=retry_after)
                continue

            if resp.status_code == 404 and validated_path == "/gmail/v1/users/me/history":
                raise GmailHistoryExpiredError("Gmail historyId expired or unknown (HTTP 404).")

            if resp.status_code >= 300:
                err_msg = self._safe_api_error_summary(resp)
                raise GmailClientError(f"Gmail API error (HTTP {resp.status_code}): {err_msg}")

            try:
                data = resp.json()
            except Exception as exc:
                raise GmailMessageMalformedError("Gmail API returned invalid JSON payload.") from exc
            if not isinstance(data, dict):
                raise GmailMessageMalformedError("Gmail API response JSON must be an object.")
            return data

        raise GmailRateLimitError("Gmail API retries exhausted.")

    def _sleep_backoff(self, attempt: int, *, retry_after: Optional[float]) -> None:
        if retry_after is not None:
            delay = retry_after
        else:
            exp = min(self.max_backoff_seconds, self.base_backoff_seconds * (2**attempt))
            delay = min(self.max_backoff_seconds, exp + _RNG.uniform(0.0, max(0.01, exp * 0.3)))
        if delay > 0:
            self.sleep_fn(delay)

    @staticmethod
    def _safe_api_error_summary(resp: httpx.Response) -> str:
        try:
            payload = resp.json()
            err = payload.get("error") if isinstance(payload, dict) else None
            if isinstance(err, dict) and err.get("message"):
                return safe_str(str(err["message"]), defang=False)[:140]
        except Exception:
            pass
        return f"HTTP {resp.status_code}"

    def get_profile(self) -> GmailProfile:
        """Fetch authenticated mailbox email and current baseline historyId."""
        data = self._get_json("/gmail/v1/users/me/profile")
        email_addr = str(data.get("emailAddress") or "").strip()
        if not email_addr or "@" not in email_addr:
            raise GmailMessageMalformedError("Gmail profile response missing emailAddress.")
        return GmailProfile(
            email_address=email_addr,
            messages_total=int(data.get("messagesTotal") or 0),
            threads_total=int(data.get("threadsTotal") or 0),
            history_id=str(data.get("historyId") or "").strip() or None,
        )

    def list_message_ids(
        self,
        *,
        query: Optional[str] = None,
        label_ids: Optional[Iterable[str]] = None,
        include_spam_trash: bool = False,
        max_results: int = 50,
        page_token: Optional[str] = None,
    ) -> GmailMessageListPage:
        """List a single page of Gmail message stubs matching query/label filters."""
        bounded_max = max(1, min(500, int(max_results)))
        params: list[tuple[str, str]] = [("maxResults", str(bounded_max))]
        if query:
            params.append(("q", query))
        if label_ids:
            for lbl in label_ids:
                cleaned = lbl.strip()
                if cleaned:
                    params.append(("labelIds", cleaned))
        if include_spam_trash:
            params.append(("includeSpamTrash", "true"))
        if page_token:
            params.append(("pageToken", page_token))

        data = self._get_json("/gmail/v1/users/me/messages", params=params)
        raw_msgs = data.get("messages") or []
        if not isinstance(raw_msgs, list):
            raise GmailMessageMalformedError("Gmail messages.list 'messages' field must be a list.")

        stubs: list[GmailMessageStub] = []
        for item in raw_msgs:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            mid = validate_gmail_message_id(str(item["id"]))
            tid = str(item.get("threadId") or "").strip() or None
            stubs.append(GmailMessageStub(id=mid, thread_id=tid))

        return GmailMessageListPage(
            messages=tuple(stubs),
            next_page_token=str(data.get("nextPageToken") or "").strip() or None,
            result_size_estimate=int(data.get("resultSizeEstimate") or len(stubs)),
        )

    def get_message_metadata(self, message_id: str) -> GmailMessageMeta:
        """Fetch lightweight metadata and sizeEstimate without downloading raw body bytes."""
        mid = validate_gmail_message_id(message_id)
        data = self._get_json(
            f"/gmail/v1/users/me/messages/{mid}",
            params=[("format", "minimal")],
        )
        return GmailMessageMeta(
            id=mid,
            thread_id=str(data.get("threadId") or "").strip() or None,
            label_ids=tuple(str(lbl) for lbl in (data.get("labelIds") or []) if lbl),
            internal_date=_parse_internal_date(data.get("internalDate")),
            size_estimate=_parse_size_estimate(data.get("sizeEstimate")),
            history_id=str(data.get("historyId") or "").strip() or None,
            snippet=safe_str(data.get("snippet") or "", defang=False)[:200],
        )

    def get_message_raw(self, message_id: str, *, max_bytes: int) -> GmailRawMessage:
        """Fetch and decode RFC 822 message bytes, refusing payloads exceeding max_bytes."""
        mid = validate_gmail_message_id(message_id)
        data = self._get_json(
            f"/gmail/v1/users/me/messages/{mid}",
            params=[("format", "raw")],
        )
        size_est = _parse_size_estimate(data.get("sizeEstimate"))
        if size_est is not None and size_est > max_bytes:
            raise GmailMessageOversizedError(
                f"Message {mid} reports sizeEstimate={size_est} exceeding limit {max_bytes} bytes."
            )
        raw_bytes = decode_gmail_raw(str(data.get("raw") or ""), max_bytes=max_bytes)
        return GmailRawMessage(
            id=mid,
            thread_id=str(data.get("threadId") or "").strip() or None,
            label_ids=tuple(str(lbl) for lbl in (data.get("labelIds") or []) if lbl),
            internal_date=_parse_internal_date(data.get("internalDate")),
            size_estimate=size_est if size_est is not None else len(raw_bytes),
            history_id=str(data.get("historyId") or "").strip() or None,
            raw_bytes=raw_bytes,
        )

    def list_history(
        self,
        *,
        start_history_id: str,
        label_id: Optional[str] = None,
        page_token: Optional[str] = None,
        max_results: int = 100,
    ) -> GmailHistoryPage:
        """Fetch added-message history records since start_history_id."""
        params: list[tuple[str, str]] = [
            ("startHistoryId", str(start_history_id)),
            ("historyTypes", "messageAdded"),
            ("maxResults", str(max(1, min(500, int(max_results))))),
        ]
        if label_id:
            params.append(("labelId", label_id.strip()))
        if page_token:
            params.append(("pageToken", page_token))

        data = self._get_json("/gmail/v1/users/me/history", params=params)
        added: list[str] = []
        added_objs: list[GmailHistoryMessage] = []
        seen: set[str] = set()
        for record in data.get("history") or []:
            if not isinstance(record, dict):
                continue
            for item in record.get("messagesAdded") or []:
                msg = item.get("message") if isinstance(item, dict) else None
                if isinstance(msg, dict) and msg.get("id"):
                    mid = validate_gmail_message_id(str(msg["id"]))
                    if mid not in seen:
                        seen.add(mid)
                        added.append(mid)
                        lbls = tuple(str(x) for x in (msg.get("labelIds") or []) if x)
                        tid = str(msg.get("threadId") or "").strip() or None
                        added_objs.append(GmailHistoryMessage(id=mid, thread_id=tid, label_ids=lbls))
        return GmailHistoryPage(
            added_message_ids=tuple(added),
            history_id=str(data.get("historyId") or "").strip() or None,
            next_page_token=str(data.get("nextPageToken") or "").strip() or None,
            added_messages=tuple(added_objs),
        )
