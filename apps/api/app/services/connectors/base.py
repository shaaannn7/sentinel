"""Shared ingestion, deduplication, SSRF endpoint checks, and health helpers for mail connectors."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import email
from email import policy
import hashlib
import logging
import re
import sys
from typing import Optional
from urllib.parse import urlsplit
import uuid

import httpx
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.metrics import record_connector_outcome
from app.db.tenant import TenantRepository
from app.models.connector import IngestedMessage, MailConnector
from app.services.analysis.orchestrator import (
    create_investigation_records,
    create_queued_investigation_records,
)
from app.services.analysis.stages import InvestigationStatus
from app.services.artifact_storage import LocalArtifactStorage
from app.services.email_parser.parser import parse_email
from app.services.queue import enqueue_analysis_job, resolve_queue_mode
from app.services.threat_intel import is_safe_url

logger = logging.getLogger(__name__)

_SECRET_LEAK_RE = re.compile(
    r"(?i)(bearer\s+[a-z0-9._\-+/=]+|snt_[a-z0-9_]+|secret=[^\s&]+|token=[^\s&]+|password=[^\s&]+)"
)


@dataclass
class IngestOutcome:
    investigation_id: str
    external_id: str
    status: str
    verdict: str
    duplicate: bool
    source_type: str
    internet_message_id: str | None
    content_sha256: str


@dataclass
class SyncBatchSummary:
    fetched: int = 0
    ingested: int = 0
    duplicates: int = 0
    skipped_errors: int = 0
    sync_cursor: str | None = None


def sanitize_connector_error(exc: Exception | str) -> str:
    """Return a bounded, secret-redacted connector error string (max 256 chars)."""
    text = f"{type(exc).__name__}: {exc}" if isinstance(exc, Exception) else str(exc)
    cleaned = _SECRET_LEAK_RE.sub("[REDACTED]", text)
    cleaned = re.sub(r"[\r\n\x00]+", " ", cleaned).strip()
    return cleaned[:256]


def record_connector_success(connector: MailConnector) -> None:
    """Mark connector healthy and update last_sync_at cleanly."""
    connector.health_status = "healthy"
    connector.last_sync_at = datetime.now(timezone.utc)
    connector.last_error = None
    connector.consecutive_failures = 0


def record_connector_error(connector: MailConnector, exc: Exception | str) -> str:
    """Record sanitized connector error without resetting sync cursor."""
    summary = sanitize_connector_error(exc)
    connector.consecutive_failures = int(connector.consecutive_failures or 0) + 1
    connector.last_error = summary
    connector.health_status = "error" if connector.consecutive_failures >= 3 else "degraded"
    record_connector_outcome(connector.connector_type, "error")
    return summary


def validate_connector_endpoint(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    """Validate an outbound connector HTTPS endpoint against SSRF unless local test mode allows loopback HTTP."""
    cleaned = (url or "").strip().rstrip("/")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Connector endpoint URL must include a valid hostname")

    if settings.CONNECTOR_ALLOW_INSECURE_LOCAL_HTTP and host in {"127.0.0.1", "localhost", "::1"}:
        if scheme not in {"http", "https"}:
            raise ValueError("Local test endpoint must use http or https")
        return cleaned

    if scheme != "https":
        raise ValueError("Connector endpoints must use https://")
    if allowed_hosts is not None and host not in allowed_hosts:
        raise ValueError(f"Connector endpoint host {host!r} is not in allowed provider allowlist")
    if not is_safe_url(cleaned, resolve_dns=True):
        raise ValueError("Connector endpoint URL targets a blocked or private network address")
    return cleaned


def connector_http_client(url: str) -> httpx.Client:
    """Create a bounded HTTP client that disables redirects and bypasses env proxies for loopback tests."""
    host = (urlsplit(url).hostname or "").lower()
    return httpx.Client(
        timeout=settings.CONNECTOR_HTTP_TIMEOUT_SECONDS,
        follow_redirects=False,
        trust_env=host not in {"127.0.0.1", "localhost", "::1"},
    )


def _extract_internet_message_id(raw_bytes: bytes) -> str | None:
    """Safely extract and normalize Message-ID without triggering full MIME bomb parsing."""
    try:
        head_only = raw_bytes[:65536]
        msg = email.message_from_bytes(head_only, policy=policy.compat32)
        raw_id = msg.get("Message-ID")
        if not raw_id:
            return None
        normalized = re.sub(r"[\r\n\x00\s]+", "", str(raw_id)).strip().lower()
        return normalized[:512] if normalized else None
    except Exception:
        return None


def _get_storage() -> LocalArtifactStorage:
    app_main = sys.modules.get("app.main")
    storage = getattr(app_main, "storage", None) if app_main is not None else None
    if isinstance(storage, LocalArtifactStorage):
        return storage
    return LocalArtifactStorage()


def ingest_email_for_connector(
    db: Session,
    *,
    tenant_id: str,
    connector_id: str,
    external_message_id: str,
    raw_bytes: bytes,
    source_type: str,
    request_id: str | None = None,
) -> IngestOutcome:
    """Deduplicate, persist/enqueue, and record provenance for one fetched RFC 5322 payload."""
    storage = _get_storage()

    if not raw_bytes:
        raise ValueError("Ingested email payload is empty")
    if len(raw_bytes) > settings.MAX_UPLOAD_SIZE:
        raise ValueError(
            f"Ingested email size ({len(raw_bytes)} bytes) exceeds MAX_UPLOAD_SIZE ({settings.MAX_UPLOAD_SIZE})"
        )

    repo = TenantRepository(db, tenant_id)
    org = repo.require_active_organization()

    content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    internet_msg_id = _extract_internet_message_id(raw_bytes)
    ext_msg_key = re.sub(r"[\r\n\x00]+", "", external_message_id).strip()[:256] or content_sha256

    existing: Optional[IngestedMessage] = (
        repo.query_ingested_messages()
        .filter(
            (
                (IngestedMessage.connector_id == connector_id)
                & (IngestedMessage.external_message_id == ext_msg_key)
            )
            | (IngestedMessage.content_sha256 == content_sha256)
        )
        .first()
    )
    if existing is None and internet_msg_id:
        existing = (
            repo.query_ingested_messages()
            .filter(IngestedMessage.internet_message_id == internet_msg_id)
            .first()
        )
    if existing is not None:
        inv = repo.get_investigation_or_404(existing.investigation_id)
        record_connector_outcome(source_type, "duplicate")
        return IngestOutcome(
            investigation_id=inv.id,
            external_id=inv.external_id,
            status=inv.status,
            verdict=inv.verdict,
            duplicate=True,
            source_type=existing.source_type,
            internet_message_id=existing.internet_message_id,
            content_sha256=existing.content_sha256,
        )

    inv_id = str(uuid.uuid4())
    ext_id = f"INV-{inv_id[:8].upper()}"
    filename = f"{source_type}-{inv_id[:8]}.eml"
    retain_raw = bool(settings.STORE_RAW_EMAIL and org.store_raw_email)

    if resolve_queue_mode() == "redis":
        staging_path = ""
        file_path = ""
        ephemeral_raw = False
        if retain_raw:
            file_path, content_sha256, file_size = storage.store(
                filename, raw_bytes, tenant_id=tenant_id
            )
            staging_path = file_path
        else:
            file_size = len(raw_bytes)
            staging_path = storage.store_ephemeral_staging(
                filename, raw_bytes, tenant_id=tenant_id
            )
            ephemeral_raw = True

        job_id = f"snt-job-{uuid.uuid4()}"
        inv, _art = create_queued_investigation_records(
            db,
            investigation_id=inv_id,
            external_id=ext_id,
            filename=filename,
            file_path=file_path,
            file_size=file_size,
            sha256=content_sha256,
            tenant_id=tenant_id,
            job_id=job_id,
            request_id=request_id,
        )
        ing = IngestedMessage(
            tenant_id=tenant_id,
            connector_id=connector_id,
            investigation_id=inv.id,
            external_message_id=ext_msg_key,
            internet_message_id=internet_msg_id,
            content_sha256=content_sha256,
            source_type=source_type,
        )
        db.add(ing)
        db.commit()
        try:
            enqueue_analysis_job(
                investigation_id=inv.id,
                tenant_id=tenant_id,
                staging_path=staging_path,
                ephemeral_raw=ephemeral_raw,
                run_enrichment=False,
                force_rerun=False,
                request_id=request_id,
                job_id=job_id,
            )
            record_connector_outcome(source_type, "ingested")
        except Exception:
            db.delete(ing)
            db.delete(inv)
            db.commit()
            if staging_path:
                storage.delete(staging_path)
            raise

        return IngestOutcome(
            investigation_id=inv.id,
            external_id=inv.external_id,
            status=InvestigationStatus.QUEUED.value,
            verdict=inv.verdict,
            duplicate=False,
            source_type=source_type,
            internet_message_id=internet_msg_id,
            content_sha256=content_sha256,
        )

    # Inline deterministic fallback when queue mode is inline / no Redis configured.
    parsed = parse_email(raw_bytes, max_mime_depth=settings.MAX_MIME_DEPTH)
    file_path = ""
    file_size = len(raw_bytes)
    if retain_raw:
        file_path, content_sha256, file_size = storage.store(
            filename, raw_bytes, tenant_id=tenant_id
        )

    inv, _art = create_investigation_records(
        db,
        investigation_id=inv_id,
        external_id=ext_id,
        subject=parsed.subject,
        sender=parsed.from_addr,
        filename=filename,
        file_path=file_path,
        file_size=file_size,
        sha256=content_sha256,
        parsed=parsed,
        tenant_id=tenant_id,
        initial_status="EXTRACTING",
        request_id=request_id,
    )
    ing = IngestedMessage(
        tenant_id=tenant_id,
        connector_id=connector_id,
        investigation_id=inv.id,
        external_message_id=ext_msg_key,
        internet_message_id=internet_msg_id,
        content_sha256=content_sha256,
        source_type=source_type,
    )
    db.add(ing)
    db.commit()
    record_connector_outcome(source_type, "ingested")
    return IngestOutcome(
        investigation_id=inv.id,
        external_id=inv.external_id,
        status=inv.status,
        verdict=inv.verdict,
        duplicate=False,
        source_type=source_type,
        internet_message_id=internet_msg_id,
        content_sha256=content_sha256,
    )
