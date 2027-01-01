"""5d Generic TLS-required read-only IMAP connector with connection pooling and IDLE-aware UID sync."""

from __future__ import annotations

from contextlib import suppress
from dataclasses import dataclass
import imaplib
import ipaddress
import logging
import select
import socket
import ssl
import threading
import time
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.connector import MailConnector
from app.services.connectors.base import (
    SyncBatchSummary,
    ingest_email_for_connector,
    validate_connector_endpoint,
)
from app.services.connectors.secrets import unseal_connector_credentials

logger = logging.getLogger(__name__)

_IDLE_MAX_WAIT_SECONDS = 5.0
_POOL_MAX_AGE_SECONDS = 120.0


class ImapConnectorError(RuntimeError):
    """Base failure raised during TLS IMAP connector operations."""


class ImapAuthError(ImapConnectorError):
    """Clear, non-secret-leaking error raised when IMAP login/auth fails."""


@dataclass
class _PooledImapEntry:
    client: imaplib.IMAP4_SSL
    last_used_monotonic: float


def _safe_logout(client: imaplib.IMAP4_SSL | None) -> None:
    if client is None:
        return
    with suppress(Exception):
        client.logout()


class _ImapConnectionPool:
    """Thread-safe TLS IMAP connection pool keyed by connector/host/port/user."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, _PooledImapEntry] = {}

    def acquire(
        self,
        key: str,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        ssl_context: ssl.SSLContext,
        timeout_seconds: float,
    ) -> imaplib.IMAP4_SSL:
        now = time.monotonic()
        with self._lock:
            existing = self._entries.pop(key, None)
        if existing is not None:
            if (now - existing.last_used_monotonic) < _POOL_MAX_AGE_SECONDS:
                with suppress(Exception):
                    typ, _ = existing.client.noop()
                    if typ == "OK":
                        return existing.client
            _safe_logout(existing.client)

        try:
            pinned_ip = _resolve_pinned_imap_ip(host)
            client = _PinnedIMAP4_SSL(
                host=host,
                connect_ip=pinned_ip,
                port=port,
                ssl_context=ssl_context,
                timeout=timeout_seconds,
            )
            client.login(username, password)
            return client
        except imaplib.IMAP4.error as exc:
            err_lower = str(exc).lower()
            if "auth" in err_lower or "login" in err_lower or "credentials" in err_lower:
                raise ImapAuthError(
                    "IMAP authentication failed for configured username/mailbox (verify credentials/app password)"
                ) from exc
            raise ImapConnectorError("IMAP TLS server rejected connection or login") from exc
        except (ssl.SSLError, TimeoutError, OSError) as exc:
            raise ImapConnectorError(f"IMAP TLS connection failed ({type(exc).__name__})") from exc

    def release(self, key: str, client: imaplib.IMAP4_SSL) -> None:
        now = time.monotonic()
        with self._lock:
            old = self._entries.get(key)
            self._entries[key] = _PooledImapEntry(client=client, last_used_monotonic=now)
        if old is not None and old.client is not client:
            _safe_logout(old.client)

    def discard(self, client: imaplib.IMAP4_SSL | None) -> None:
        _safe_logout(client)

    def clear(self) -> None:
        with self._lock:
            items = list(self._entries.values())
            self._entries.clear()
        for item in items:
            _safe_logout(item.client)


_IMAP_POOL = _ImapConnectionPool()


def clear_imap_pool() -> None:
    """Close and remove all cached pooled TLS IMAP connections."""
    _IMAP_POOL.clear()


class _PinnedIMAP4_SSL(imaplib.IMAP4_SSL):
    """IMAP4_SSL client connecting to a pre-validated IP while verifying TLS cert/SNI against original hostname."""

    def __init__(
        self,
        *,
        host: str,
        connect_ip: str,
        port: int,
        ssl_context: ssl.SSLContext,
        timeout: float,
    ) -> None:
        self._connect_ip = connect_ip
        super().__init__(host=host, port=port, ssl_context=ssl_context, timeout=timeout)

    def _create_socket(self, timeout: float | None):
        raw_sock = socket.create_connection((self._connect_ip, self.port), timeout=timeout)
        return self.ssl_context.wrap_socket(raw_sock, server_hostname=self.host)


def _resolve_pinned_imap_ip(host: str) -> str:
    host_l = host.lower().strip()
    if settings.CONNECTOR_ALLOW_INSECURE_LOCAL_HTTP and host_l in {"127.0.0.1", "localhost", "::1"}:
        return host
    try:
        ipaddress.ip_address(host_l)
        return host_l
    except ValueError:
        pass
    from app.services.threat_intel import resolve_and_validate_addresses

    addresses = resolve_and_validate_addresses(host_l)
    if not addresses:
        raise ImapConnectorError("IMAP host could not be resolved to a safe public IP address")
    return addresses[0]


def _build_ssl_context(config: dict[str, Any]) -> ssl.SSLContext:
    ca_pem = str(config.get("tls_ca_pem") or "").strip()
    if ca_pem:
        ctx = ssl.create_default_context(cadata=ca_pem)
    else:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _extract_imap_settings(db: Session, connector: MailConnector) -> tuple[str, int, str, str, str, float, ssl.SSLContext]:
    config = connector.config or {}
    if config.get("use_tls", True) is False:
        raise ImapConnectorError("IMAP connector requires implicit TLS (use_tls=true); plaintext IMAP is disabled")

    host = str(config.get("host") or "").strip()
    port = int(config.get("port") or 993)
    if port == 143:
        raise ImapConnectorError("Plaintext IMAP port 143 is disabled; use implicit TLS port 993")
    if port < 1 or port > 65535:
        raise ImapConnectorError("IMAP port must be between 1 and 65535")
    if not host:
        raise ImapConnectorError("IMAP connector requires config.host")

    validate_connector_endpoint(f"https://{host}")
    folder = str(config.get("folder") or "INBOX").strip() or "INBOX"
    idle_wait = min(_IDLE_MAX_WAIT_SECONDS, max(0.0, float(config.get("idle_wait_seconds") or 0.0)))

    creds = unseal_connector_credentials(db, connector)
    username = str(creds.get("username") or config.get("username") or "").strip()
    password = str(creds.get("password") or "")
    if not (username and password):
        raise ImapAuthError("IMAP connector requires sealed username and password credentials")

    return host, port, username, password, folder, idle_wait, _build_ssl_context(config)


def _run_idle_probe(client: imaplib.IMAP4_SSL, wait_seconds: float) -> None:
    """Run a brief RFC 2177 IDLE check when requested, terminating cleanly with DONE."""
    if wait_seconds <= 0:
        return
    try:
        tag = client._new_tag()
        client.send(tag + b" IDLE\r\n")
        resp = client.readline()
        if not resp.startswith(b"+"):
            return
        sock = getattr(client, "sock", None)
        has_pending = bool(sock is not None and hasattr(sock, "pending") and sock.pending() > 0)
        if sock is not None and not has_pending:
            # Wait via select() rather than lowering sock timeout before readline():
            # Python <=3.13 imaplib reads through SocketIO, which fails permanently after a timeout.
            select.select([sock], [], [], wait_seconds)
        client.send(b"DONE\r\n")
        for _ in range(16):
            line = client.readline()
            if not line or line.startswith(tag):
                break
    except Exception as exc:
        logger.debug("imap_idle_probe_skipped err=%s", type(exc).__name__)


def test_imap_connection(db: Session, connector: MailConnector) -> str:
    """Verify TLS handshake, IMAP authentication, and read-only folder EXAMINE."""
    host, port, username, password, folder, _idle, ssl_ctx = _extract_imap_settings(db, connector)
    pool_key = f"{connector.id}:{host}:{port}:{username}"
    client = _IMAP_POOL.acquire(
        pool_key,
        host=host,
        port=port,
        username=username,
        password=password,
        ssl_context=ssl_ctx,
        timeout_seconds=settings.CONNECTOR_HTTP_TIMEOUT_SECONDS,
    )
    try:
        typ, data = client.select(folder, readonly=True)
        if typ != "OK":
            raise ImapConnectorError(f"IMAP folder {folder!r} is unavailable or unreadable")
        exists = int(data[0].decode("ascii", errors="ignore")) if data and data[0] else 0
        _IMAP_POOL.release(pool_key, client)
        return f"Verified TLS IMAP read-only access to {host}:{port} folder '{folder}' ({exists} messages)"
    except ImapConnectorError:
        _IMAP_POOL.discard(client)
        raise
    except imaplib.IMAP4.error as exc:
        _IMAP_POOL.discard(client)
        raise ImapConnectorError(f"IMAP folder selection failed for {folder!r}") from exc


def sync_imap_connector(
    db: Session,
    connector: MailConnector,
    *,
    request_id: str | None = None,
    max_messages: int | None = None,
) -> SyncBatchSummary:
    """Incrementally fetch unseen/new UIDs over TLS IMAP without modifying mailbox flags."""
    host, port, username, password, folder, idle_wait, ssl_ctx = _extract_imap_settings(db, connector)
    budget = max(1, max_messages or settings.CONNECTOR_SYNC_MAX_MESSAGES)
    pool_key = f"{connector.id}:{host}:{port}:{username}"
    cursor_str = str(connector.sync_cursor or "").strip()
    last_uid = int(cursor_str) if cursor_str.isdigit() else 0

    client = _IMAP_POOL.acquire(
        pool_key,
        host=host,
        port=port,
        username=username,
        password=password,
        ssl_context=ssl_ctx,
        timeout_seconds=settings.CONNECTOR_HTTP_TIMEOUT_SECONDS,
    )
    summary = SyncBatchSummary(sync_cursor=connector.sync_cursor)
    max_uid_seen = last_uid
    reusable = False

    try:
        typ, _ = client.select(folder, readonly=True)
        if typ != "OK":
            raise ImapConnectorError(f"Unable to select IMAP folder {folder!r} read-only")

        _run_idle_probe(client, idle_wait)

        search_expr = f"UID {last_uid + 1}:*" if last_uid > 0 else "ALL"
        s_typ, s_data = client.uid("SEARCH", search_expr)
        if s_typ != "OK":
            raise ImapConnectorError("IMAP UID SEARCH command failed")

        raw_uids = s_data[0].decode("ascii", errors="ignore").split() if s_data and s_data[0] else []
        candidate_uids = sorted(
            {int(u) for u in raw_uids if u.isdigit() and int(u) > last_uid}
        )[:budget]

        for uid in candidate_uids:
            summary.fetched += 1
            f_typ, f_data = client.uid("FETCH", str(uid), "(BODY.PEEK[])")
            if f_typ != "OK" or not f_data:
                summary.skipped_errors += 1
                continue
            raw_bytes: bytes | None = None
            for part in f_data:
                if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                    raw_bytes = bytes(part[1])
                    break
            if not raw_bytes:
                summary.skipped_errors += 1
                continue

            try:
                outcome = ingest_email_for_connector(
                    db,
                    tenant_id=connector.tenant_id,
                    connector_id=connector.id,
                    external_message_id=f"{folder}:{uid}",
                    raw_bytes=raw_bytes,
                    source_type="imap_uid",
                    request_id=request_id,
                )
                max_uid_seen = max(max_uid_seen, uid)
                if outcome.duplicate:
                    summary.duplicates += 1
                else:
                    summary.ingested += 1
            except Exception as exc:
                logger.warning("imap_message_ingest_skipped connector=%s uid=%s err=%s", connector.id, uid, type(exc).__name__)
                summary.skipped_errors += 1

        if max_uid_seen > last_uid:
            connector.sync_cursor = str(max_uid_seen)
            summary.sync_cursor = connector.sync_cursor
        reusable = True
        return summary
    finally:
        if reusable:
            _IMAP_POOL.release(pool_key, client)
        else:
            _IMAP_POOL.discard(client)
