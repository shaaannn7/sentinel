"""5b Microsoft 365 Graph API read-only delta polling, throttling, token refresh, and webhook subscriptions."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import secrets
import threading
import time
from typing import Any
from urllib.parse import quote, urlsplit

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
from app.services.connectors.secrets import seal_connector_credentials, unseal_connector_credentials

logger = logging.getLogger(__name__)

_DEFAULT_AUTHORITY_BASE = "https://login.microsoftonline.com"
_DEFAULT_GRAPH_BASE = "https://graph.microsoft.com"
_ALLOWED_AUTHORITY_HOSTS = frozenset({"login.microsoftonline.com", "login.microsoftonline.us", "login.chinacloudapi.cn"})
_ALLOWED_GRAPH_HOSTS = frozenset({"graph.microsoft.com", "graph.microsoft.us", "microsoftgraph.chinacloudapi.cn"})

_TOKEN_CACHE_LOCK = threading.Lock()
_TOKEN_CACHE: dict[str, tuple[str, float]] = {}


class M365ConnectorError(RuntimeError):
    """Explicit failure raised during Microsoft Graph connector operations."""


def clear_m365_token_cache() -> None:
    """Clear in-memory cached OAuth access tokens (used in tests and key rotations)."""
    with _TOKEN_CACHE_LOCK:
        _TOKEN_CACHE.clear()


def _resolve_m365_bases(config: dict[str, Any]) -> tuple[str, str]:
    authority_raw = str(config.get("authority_base_url") or _DEFAULT_AUTHORITY_BASE)
    graph_raw = str(config.get("graph_base_url") or _DEFAULT_GRAPH_BASE)
    authority = validate_connector_endpoint(authority_raw, allowed_hosts=_ALLOWED_AUTHORITY_HOSTS)
    graph = validate_connector_endpoint(graph_raw, allowed_hosts=_ALLOWED_GRAPH_HOSTS)
    return authority, graph


def _validate_same_graph_origin(candidate_url: str, graph_base: str) -> str:
    """Prevent @odata.nextLink / @odata.deltaLink from redirecting bearer tokens off-origin."""
    cand = urlsplit(candidate_url.strip())
    base = urlsplit(graph_base.strip())
    if cand.scheme.lower() != base.scheme.lower() or cand.netloc.lower() != base.netloc.lower():
        raise M365ConnectorError("Refusing Graph pagination/delta link pointing to untrusted origin")
    return candidate_url.strip()


def _acquire_access_token(
    *,
    connector_id: str,
    authority_base: str,
    azure_tenant_id: str,
    client_id: str,
    client_secret: str,
    force_refresh: bool = False,
) -> str:
    cache_key = f"{connector_id}:{azure_tenant_id}:{client_id}"
    now = time.monotonic()
    if not force_refresh:
        with _TOKEN_CACHE_LOCK:
            cached = _TOKEN_CACHE.get(cache_key)
            if cached and cached[1] > now:
                return cached[0]

    token_url = f"{authority_base}/{quote(azure_tenant_id, safe='')}/oauth2/v2.0/token"
    with connector_http_client(token_url) as client:
        resp = client.post(
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": "https://graph.microsoft.com/.default",
            },
        )
    if resp.status_code != 200:
        raise M365ConnectorError(f"M365 OAuth token acquisition failed with HTTP {resp.status_code}")

    data = resp.json()
    access_token = str(data.get("access_token") or "")
    if not access_token:
        raise M365ConnectorError("M365 OAuth token response missing access_token")
    expires_in = max(60, int(data.get("expires_in") or 3600))
    ttl_deadline = now + max(15.0, float(expires_in - 60))
    with _TOKEN_CACHE_LOCK:
        _TOKEN_CACHE[cache_key] = (access_token, ttl_deadline)
    return access_token


def _graph_get(
    *,
    url: str,
    connector: MailConnector,
    authority_base: str,
    azure_tenant_id: str,
    client_id: str,
    client_secret: str,
) -> httpx.Response:
    """Execute read-only GET against Graph API with automatic 401 token refresh and 429 Retry-After backoff."""
    force_refresh = False
    for attempt in range(3):
        token = _acquire_access_token(
            connector_id=connector.id,
            authority_base=authority_base,
            azure_tenant_id=azure_tenant_id,
            client_id=client_id,
            client_secret=client_secret,
            force_refresh=force_refresh,
        )
        with connector_http_client(url) as client:
            resp = client.get(url, headers={"Authorization": f"Bearer {token}"})

        if resp.status_code == 401 and not force_refresh:
            force_refresh = True
            continue
        if resp.status_code == 429 and attempt < 2:
            retry_hdr = (resp.headers.get("Retry-After") or "").strip()
            try:
                delay = min(2.0, max(0.05, float(retry_hdr)))
            except ValueError:
                delay = 0.25
            time.sleep(delay)
            continue
        if resp.status_code >= 400:
            raise M365ConnectorError(f"Microsoft Graph request failed with HTTP {resp.status_code}")
        return resp
    raise M365ConnectorError("Microsoft Graph request exhausted retries")


def _extract_m365_credentials(db: Session, connector: MailConnector) -> tuple[str, str, str, str]:
    config = connector.config or {}
    creds = unseal_connector_credentials(db, connector)
    azure_tenant_id = str(config.get("azure_tenant_id") or creds.get("azure_tenant_id") or "").strip()
    mailbox = str(config.get("mailbox") or "").strip()
    client_id = str(creds.get("client_id") or config.get("client_id") or "").strip()
    client_secret = str(creds.get("client_secret") or "").strip()
    if not (azure_tenant_id and mailbox and client_id and client_secret):
        raise M365ConnectorError(
            "M365 connector requires config.mailbox, config.azure_tenant_id, and sealed client_id/client_secret"
        )
    return azure_tenant_id, mailbox, client_id, client_secret


def test_m365_connection(db: Session, connector: MailConnector) -> str:
    """Verify OAuth token acquisition and read-only access to the target mailbox/folder."""
    authority_base, graph_base = _resolve_m365_bases(connector.config or {})
    azure_tenant_id, mailbox, client_id, client_secret = _extract_m365_credentials(db, connector)
    folder = str((connector.config or {}).get("folder") or "inbox").strip() or "inbox"
    probe_url = (
        f"{graph_base}/v1.0/users/{quote(mailbox, safe='@.')}/mailFolders/{quote(folder, safe='')}"
    )
    resp = _graph_get(
        url=probe_url,
        connector=connector,
        authority_base=authority_base,
        azure_tenant_id=azure_tenant_id,
        client_id=client_id,
        client_secret=client_secret,
    )
    data = resp.json()
    display = str(data.get("displayName") or folder)
    total_items = int(data.get("totalItemCount") or 0)
    return f"Verified read-only Graph access to {mailbox} folder '{display}' ({total_items} items)"


def sync_m365_connector(
    db: Session,
    connector: MailConnector,
    *,
    request_id: str | None = None,
    max_messages: int | None = None,
) -> SyncBatchSummary:
    """Poll incremental Graph delta changes and ingest new MIME payloads."""
    authority_base, graph_base = _resolve_m365_bases(connector.config or {})
    azure_tenant_id, mailbox, client_id, client_secret = _extract_m365_credentials(db, connector)
    folder = str((connector.config or {}).get("folder") or "inbox").strip() or "inbox"
    budget = max(1, max_messages or settings.CONNECTOR_SYNC_MAX_MESSAGES)

    if connector.sync_cursor:
        next_url: str | None = _validate_same_graph_origin(connector.sync_cursor, graph_base)
    elif folder.lower() == "all":
        next_url = f"{graph_base}/v1.0/users/{quote(mailbox, safe='@.')}/messages/delta?$select=id,internetMessageId,receivedDateTime"
    else:
        next_url = (
            f"{graph_base}/v1.0/users/{quote(mailbox, safe='@.')}/mailFolders/{quote(folder, safe='')}/messages/delta"
            "?$select=id,internetMessageId,receivedDateTime"
        )

    summary = SyncBatchSummary(sync_cursor=connector.sync_cursor)
    latest_delta_link: str | None = None

    while next_url and summary.fetched < budget:
        page_resp = _graph_get(
            url=next_url,
            connector=connector,
            authority_base=authority_base,
            azure_tenant_id=azure_tenant_id,
            client_id=client_id,
            client_secret=client_secret,
        )
        page = page_resp.json()
        items = page.get("value")
        if isinstance(items, list):
            for item in items:
                if summary.fetched >= budget:
                    break
                if not isinstance(item, dict) or "@removed" in item:
                    continue
                msg_id = str(item.get("id") or "").strip()
                if not msg_id:
                    continue
                summary.fetched += 1
                mime_url = f"{graph_base}/v1.0/users/{quote(mailbox, safe='@.')}/messages/{quote(msg_id, safe='')}/$value"
                try:
                    mime_resp = _graph_get(
                        url=mime_url,
                        connector=connector,
                        authority_base=authority_base,
                        azure_tenant_id=azure_tenant_id,
                        client_id=client_id,
                        client_secret=client_secret,
                    )
                    outcome = ingest_email_for_connector(
                        db,
                        tenant_id=connector.tenant_id,
                        connector_id=connector.id,
                        external_message_id=msg_id,
                        raw_bytes=mime_resp.content,
                        source_type="graph_delta",
                        request_id=request_id,
                    )
                    if outcome.duplicate:
                        summary.duplicates += 1
                    else:
                        summary.ingested += 1
                except Exception as exc:
                    logger.warning("m365_message_ingest_skipped connector=%s err=%s", connector.id, type(exc).__name__)
                    summary.skipped_errors += 1

        raw_next = page.get("@odata.nextLink")
        raw_delta = page.get("@odata.deltaLink")
        if isinstance(raw_next, str) and raw_next.strip():
            next_url = _validate_same_graph_origin(raw_next, graph_base)
        else:
            next_url = None
            if isinstance(raw_delta, str) and raw_delta.strip():
                latest_delta_link = _validate_same_graph_origin(raw_delta, graph_base)

    if latest_delta_link is not None:
        connector.sync_cursor = latest_delta_link
        summary.sync_cursor = latest_delta_link
    return summary


def ensure_m365_subscription(
    db: Session,
    connector: MailConnector,
    *,
    notification_url: str,
    ttl_minutes: int = 1440,
) -> tuple[str, str]:
    """Create or renew a Microsoft Graph change-notification subscription for read-only folder events."""
    authority_base, graph_base = _resolve_m365_bases(connector.config or {})
    azure_tenant_id, mailbox, client_id, client_secret = _extract_m365_credentials(db, connector)
    validated_notify_url = validate_connector_endpoint(notification_url)
    folder = str((connector.config or {}).get("folder") or "inbox").strip() or "inbox"

    creds = unseal_connector_credentials(db, connector)
    client_state = str(creds.get("subscription_client_state") or "").strip()
    if not client_state:
        client_state = secrets.token_urlsafe(32)
        updated_creds = dict(creds)
        updated_creds["subscription_client_state"] = client_state
        seal_connector_credentials(db, connector, updated_creds)

    bounded_minutes = max(15, min(4230, int(ttl_minutes)))
    exp_dt = (datetime.now(timezone.utc) + timedelta(minutes=bounded_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    token = _acquire_access_token(
        connector_id=connector.id,
        authority_base=authority_base,
        azure_tenant_id=azure_tenant_id,
        client_id=client_id,
        client_secret=client_secret,
    )

    cfg = dict(connector.config or {})
    existing_sub_id = str(cfg.get("subscription_id") or "").strip()
    with connector_http_client(graph_base) as client:
        if existing_sub_id:
            resp = client.patch(
                f"{graph_base}/v1.0/subscriptions/{quote(existing_sub_id, safe='')}",
                headers={"Authorization": f"Bearer {token}"},
                json={"expirationDateTime": exp_dt},
            )
            if resp.status_code in (200, 204):
                cfg["subscription_expires_at"] = exp_dt
                connector.config = cfg
                return existing_sub_id, exp_dt

        create_payload = {
            "changeType": "created",
            "notificationUrl": validated_notify_url,
            "resource": f"users/{mailbox}/mailFolders/{folder}/messages",
            "expirationDateTime": exp_dt,
            "clientState": client_state,
        }
        resp = client.post(
            f"{graph_base}/v1.0/subscriptions",
            headers={"Authorization": f"Bearer {token}"},
            json=create_payload,
        )
    if resp.status_code not in (200, 201):
        raise M365ConnectorError(f"M365 subscription creation failed with HTTP {resp.status_code}")
    sub_data = resp.json()
    sub_id = str(sub_data.get("id") or "")
    actual_exp = str(sub_data.get("expirationDateTime") or exp_dt)
    if not sub_id:
        raise M365ConnectorError("M365 subscription response missing id")
    cfg["subscription_id"] = sub_id
    cfg["subscription_expires_at"] = actual_exp
    connector.config = cfg
    return sub_id, actual_exp
