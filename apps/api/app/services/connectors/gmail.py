"""5c Google Workspace Gmail API read-only connector (Service Account DWD RS256 + OAuth, historyId, quota handling)."""

from __future__ import annotations

import base64
import binascii
import json
import logging
import threading
import time
from typing import Any
from urllib.parse import quote, urlencode

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.connector import MailConnector
from app.services.connectors.base import (
    SyncBatchSummary,
    connector_http_client,
    ingest_email_for_connector,
    validate_connector_endpoint,
)
from app.services.connectors.secrets import unseal_connector_credentials

logger = logging.getLogger(__name__)

_DEFAULT_GOOGLE_OAUTH_URL = "https://oauth2.googleapis.com/token"  # noqa: S105 - public OAuth endpoint URL, not a secret
_DEFAULT_GMAIL_BASE_URL = "https://gmail.googleapis.com"
_ALLOWED_TOKEN_HOSTS = frozenset({"oauth2.googleapis.com", "accounts.google.com"})
_ALLOWED_GMAIL_HOSTS = frozenset({"gmail.googleapis.com", "www.googleapis.com"})
_GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"

_TOKEN_CACHE_LOCK = threading.Lock()
_GMAIL_TOKEN_CACHE: dict[str, tuple[str, float]] = {}


class GmailConnectorError(RuntimeError):
    """Explicit failure raised during Gmail connector operations."""


class GmailQuotaError(GmailConnectorError):
    """Raised when Gmail API rate/quota limits persist past retries."""


def clear_gmail_token_cache() -> None:
    """Clear in-memory cached Gmail access tokens."""
    with _TOKEN_CACHE_LOCK:
        _GMAIL_TOKEN_CACHE.clear()


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    cleaned = data.strip()
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, binascii.Error) as exc:
        raise GmailConnectorError("Invalid base64url raw email payload returned by Gmail API") from exc


def _resolve_gmail_urls(config: dict[str, Any]) -> tuple[str, str]:
    token_url = validate_connector_endpoint(
        str(config.get("token_url") or _DEFAULT_GOOGLE_OAUTH_URL),
        allowed_hosts=_ALLOWED_TOKEN_HOSTS,
    )
    gmail_base = validate_connector_endpoint(
        str(config.get("gmail_base_url") or _DEFAULT_GMAIL_BASE_URL),
        allowed_hosts=_ALLOWED_GMAIL_HOSTS,
    )
    return token_url, gmail_base


def build_service_account_jwt(
    *,
    client_email: str,
    private_key_pem: str,
    subject_email: str,
    token_url: str,
) -> str:
    """Create and sign an RS256 OAuth2 service-account JWT assertion scoped strictly to gmail.readonly."""
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": client_email,
        "scope": _GMAIL_READONLY_SCOPE,
        "aud": token_url,
        "sub": subject_email,
        "iat": now,
        "exp": now + 3600,
    }
    signing_input = f"{_b64u_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}.{_b64u_encode(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    key_obj = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key_obj, rsa.RSAPrivateKey):
        raise GmailConnectorError("Service account private_key must be an RSA key")
    signature = key_obj.sign(
        signing_input.encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return f"{signing_input}.{_b64u_encode(signature)}"


def _acquire_gmail_token(
    *,
    connector_id: str,
    token_url: str,
    mailbox: str,
    creds: dict[str, Any],
    force_refresh: bool = False,
) -> str:
    sa_obj = creds.get("service_account_json")
    if isinstance(sa_obj, str) and sa_obj.strip().startswith("{"):
        sa_obj = json.loads(sa_obj)
    if isinstance(sa_obj, dict):
        client_email = str(sa_obj.get("client_email") or creds.get("client_email") or "").strip()
        private_key = str(sa_obj.get("private_key") or creds.get("private_key") or "").strip()
    else:
        client_email = str(creds.get("client_email") or "").strip()
        private_key = str(creds.get("private_key") or "").strip()

    refresh_token = str(creds.get("refresh_token") or "").strip()
    client_id = str(creds.get("client_id") or "").strip()
    client_secret = str(creds.get("client_secret") or "").strip()

    if client_email and private_key:
        auth_mode = "service_account"
    elif client_id and client_secret and refresh_token:
        auth_mode = "oauth_refresh"
    else:
        raise GmailConnectorError(
            "Gmail connector requires sealed service_account credentials (client_email/private_key) "
            "or OAuth refresh credentials (client_id/client_secret/refresh_token)"
        )

    cache_key = f"{connector_id}:{auth_mode}:{mailbox}"
    now = time.monotonic()
    if not force_refresh:
        with _TOKEN_CACHE_LOCK:
            cached = _GMAIL_TOKEN_CACHE.get(cache_key)
            if cached and cached[1] > now:
                return cached[0]

    if auth_mode == "service_account":
        assertion = build_service_account_jwt(
            client_email=client_email,
            private_key_pem=private_key,
            subject_email=mailbox,
            token_url=token_url,
        )
        form_data = {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
    else:
        form_data = {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
        }

    with connector_http_client(token_url) as client:
        resp = client.post(token_url, data=form_data)
    if resp.status_code != 200:
        raise GmailConnectorError(f"Gmail OAuth token request failed with HTTP {resp.status_code}")

    payload = resp.json()
    access_token = str(payload.get("access_token") or "")
    if not access_token:
        raise GmailConnectorError("Gmail OAuth response missing access_token")
    expires_in = max(60, int(payload.get("expires_in") or 3600))
    ttl_deadline = now + max(15.0, float(expires_in - 60))
    with _TOKEN_CACHE_LOCK:
        _GMAIL_TOKEN_CACHE[cache_key] = (access_token, ttl_deadline)
    return access_token


def _is_quota_403(resp: httpx.Response) -> bool:
    if resp.status_code != 403:
        return False
    lowered = resp.text.lower()
    return any(
        marker in lowered
        for marker in ("ratelimitexceeded", "userratelimitexceeded", "quotaexceeded")
    )


def _gmail_get(
    *,
    url: str,
    connector: MailConnector,
    token_url: str,
    mailbox: str,
    creds: dict[str, Any],
) -> httpx.Response:
    """Execute read-only Gmail GET with 401 token refresh and 429/403 quota Retry-After backoff."""
    force_refresh = False
    for attempt in range(3):
        token = _acquire_gmail_token(
            connector_id=connector.id,
            token_url=token_url,
            mailbox=mailbox,
            creds=creds,
            force_refresh=force_refresh,
        )
        with connector_http_client(url) as client:
            resp = client.get(url, headers={"Authorization": f"Bearer {token}"})

        if resp.status_code == 401 and not force_refresh:
            force_refresh = True
            continue
        if resp.status_code == 429 or _is_quota_403(resp):
            if attempt < 2:
                retry_hdr = (resp.headers.get("Retry-After") or "").strip()
                try:
                    delay = min(2.0, max(0.05, float(retry_hdr)))
                except ValueError:
                    delay = 0.25
                time.sleep(delay)
                continue
            raise GmailQuotaError(f"Gmail API quota/rate limit reached (HTTP {resp.status_code})")
        return resp
    raise GmailQuotaError("Gmail API request exhausted retries")


def _extract_gmail_config(db: Session, connector: MailConnector) -> tuple[str, list[str], dict[str, Any]]:
    config = connector.config or {}
    mailbox = str(config.get("mailbox") or "me").strip() or "me"
    raw_labels = config.get("label_ids")
    label_ids: list[str] = []
    if isinstance(raw_labels, list):
        label_ids = [str(lbl).strip() for lbl in raw_labels if str(lbl).strip()]
    elif isinstance(raw_labels, str) and raw_labels.strip():
        label_ids = [s.strip() for s in raw_labels.split(",") if s.strip()]
    creds = unseal_connector_credentials(db, connector)
    return mailbox, label_ids, creds


def test_gmail_connection(db: Session, connector: MailConnector) -> str:
    """Verify OAuth/service-account token and read-only Gmail profile access."""
    token_url, gmail_base = _resolve_gmail_urls(connector.config or {})
    mailbox, label_ids, creds = _extract_gmail_config(db, connector)
    profile_url = f"{gmail_base}/gmail/v1/users/{quote(mailbox, safe='@.')}/profile"
    resp = _gmail_get(
        url=profile_url,
        connector=connector,
        token_url=token_url,
        mailbox=mailbox,
        creds=creds,
    )
    if resp.status_code >= 400:
        raise GmailConnectorError(f"Gmail profile check failed with HTTP {resp.status_code}")
    data = resp.json()
    addr = str(data.get("emailAddress") or mailbox)
    hist_id = str(data.get("historyId") or "")
    label_suffix = f" labels={','.join(label_ids)}" if label_ids else ""
    return f"Verified read-only Gmail access for {addr} (historyId={hist_id}{label_suffix})"


def _list_initial_messages(
    *,
    gmail_base: str,
    token_url: str,
    mailbox: str,
    label_ids: list[str],
    connector: MailConnector,
    creds: dict[str, Any],
    budget: int,
) -> tuple[list[str], str | None]:
    """Fetch initial label-scoped message IDs and baseline historyId."""
    profile_resp = _gmail_get(
        url=f"{gmail_base}/gmail/v1/users/{quote(mailbox, safe='@.')}/profile",
        connector=connector,
        token_url=token_url,
        mailbox=mailbox,
        creds=creds,
    )
    if profile_resp.status_code >= 400:
        raise GmailConnectorError(f"Gmail profile request failed with HTTP {profile_resp.status_code}")
    baseline_history = str(profile_resp.json().get("historyId") or "").strip() or None

    query_params: list[tuple[str, str]] = [("maxResults", str(min(100, budget)))]
    for lbl in label_ids:
        query_params.append(("labelIds", lbl))
    list_url = f"{gmail_base}/gmail/v1/users/{quote(mailbox, safe='@.')}/messages?{urlencode(query_params)}"
    list_resp = _gmail_get(
        url=list_url,
        connector=connector,
        token_url=token_url,
        mailbox=mailbox,
        creds=creds,
    )
    if list_resp.status_code >= 400:
        raise GmailConnectorError(f"Gmail message list failed with HTTP {list_resp.status_code}")
    msgs = list_resp.json().get("messages") or []
    ids = [str(m["id"]).strip() for m in msgs if isinstance(m, dict) and m.get("id")]
    return ids[:budget], baseline_history


def sync_gmail_connector(
    db: Session,
    connector: MailConnector,
    *,
    request_id: str | None = None,
    max_messages: int | None = None,
) -> SyncBatchSummary:
    """Incrementally sync new Gmail messages using historyId cursor (read-only)."""
    token_url, gmail_base = _resolve_gmail_urls(connector.config or {})
    mailbox, label_ids, creds = _extract_gmail_config(db, connector)
    budget = max(1, max_messages or settings.CONNECTOR_SYNC_MAX_MESSAGES)

    msg_ids: list[str] = []
    next_history_id: str | None = connector.sync_cursor

    if connector.sync_cursor:
        page_token: str | None = None
        seen_ids: set[str] = set()
        reset_to_initial = False
        while len(msg_ids) < budget:
            params: list[tuple[str, str]] = [
                ("startHistoryId", str(connector.sync_cursor)),
                ("historyTypes", "messageAdded"),
                ("maxResults", str(min(100, budget - len(msg_ids)))),
            ]
            if len(label_ids) == 1:
                params.append(("labelId", label_ids[0]))
            if page_token:
                params.append(("pageToken", page_token))

            hist_url = f"{gmail_base}/gmail/v1/users/{quote(mailbox, safe='@.')}/history?{urlencode(params)}"
            hist_resp = _gmail_get(
                url=hist_url,
                connector=connector,
                token_url=token_url,
                mailbox=mailbox,
                creds=creds,
            )
            if hist_resp.status_code == 404:
                # Expired historyId fallback: re-seed cleanly from current label listing
                reset_to_initial = True
                break
            if hist_resp.status_code >= 400:
                raise GmailConnectorError(f"Gmail history sync failed with HTTP {hist_resp.status_code}")

            hdata = hist_resp.json()
            if hdata.get("historyId"):
                next_history_id = str(hdata["historyId"]).strip()
            for record in hdata.get("history") or []:
                if not isinstance(record, dict):
                    continue
                for added in record.get("messagesAdded") or []:
                    if not isinstance(added, dict):
                        continue
                    msg_obj = added.get("message")
                    if not isinstance(msg_obj, dict):
                        continue
                    mid = str(msg_obj.get("id") or "").strip()
                    msg_labels = set(str(x) for x in (msg_obj.get("labelIds") or []))
                    if label_ids and msg_labels and msg_labels.isdisjoint(label_ids):
                        continue
                    if mid and mid not in seen_ids:
                        seen_ids.add(mid)
                        msg_ids.append(mid)
                        if len(msg_ids) >= budget:
                            break
            page_token_raw = hdata.get("nextPageToken")
            page_token = str(page_token_raw).strip() if page_token_raw else None
            if not page_token:
                break

        if reset_to_initial:
            msg_ids, next_history_id = _list_initial_messages(
                gmail_base=gmail_base,
                token_url=token_url,
                mailbox=mailbox,
                label_ids=label_ids,
                connector=connector,
                creds=creds,
                budget=budget,
            )
    else:
        msg_ids, next_history_id = _list_initial_messages(
            gmail_base=gmail_base,
            token_url=token_url,
            mailbox=mailbox,
            label_ids=label_ids,
            connector=connector,
            creds=creds,
            budget=budget,
        )

    summary = SyncBatchSummary(sync_cursor=connector.sync_cursor)
    for mid in msg_ids[:budget]:
        summary.fetched += 1
        raw_url = f"{gmail_base}/gmail/v1/users/{quote(mailbox, safe='@.')}/messages/{quote(mid, safe='')}?format=raw"
        msg_resp = _gmail_get(
            url=raw_url,
            connector=connector,
            token_url=token_url,
            mailbox=mailbox,
            creds=creds,
        )
        if msg_resp.status_code >= 400:
            logger.warning("gmail_message_fetch_failed connector=%s status=%d", connector.id, msg_resp.status_code)
            summary.skipped_errors += 1
            continue

        msg_json = msg_resp.json()
        raw_b64 = str(msg_json.get("raw") or "")
        if not raw_b64:
            summary.skipped_errors += 1
            continue
        if msg_json.get("historyId") and (
            next_history_id is None
            or (str(msg_json["historyId"]).isdigit() and str(next_history_id).isdigit() and int(msg_json["historyId"]) > int(next_history_id))
        ):
            next_history_id = str(msg_json["historyId"]).strip()

        try:
            eml_bytes = _b64u_decode(raw_b64)
            outcome = ingest_email_for_connector(
                db,
                tenant_id=connector.tenant_id,
                connector_id=connector.id,
                external_message_id=mid,
                raw_bytes=eml_bytes,
                source_type="gmail_history",
                request_id=request_id,
            )
            if outcome.duplicate:
                summary.duplicates += 1
            else:
                summary.ingested += 1
        except Exception as exc:
            logger.warning("gmail_message_ingest_skipped connector=%s err=%s", connector.id, type(exc).__name__)
            summary.skipped_errors += 1

    if next_history_id:
        connector.sync_cursor = next_history_id
        summary.sync_cursor = next_history_id
    return summary
