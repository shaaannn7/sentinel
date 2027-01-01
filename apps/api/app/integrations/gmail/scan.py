"""Read-only Gmail scan orchestrator: query builder, deduplication, bounded fetch, and pipeline feed."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import logging
import re
import time
from typing import Any, Callable, Optional
import uuid

from sqlalchemy.orm import Session

from app.core.config import settings
from app.integrations.gmail.client import (
    GmailClientError,
    GmailHistoryExpiredError,
    GmailMessageMalformedError,
    GmailMessageMeta,
    GmailMessageOversizedError,
    GmailRateLimitError,
    GmailRawMessage,
    GmailReadOnlyClient,
)
from app.integrations.gmail.config import GmailEndpointConfig, GmailOAuthClientConfig
from app.integrations.gmail.oauth import GmailTokenRevokedError
from app.integrations.gmail.token_store import GmailTokenStore
from app.models.gmail import GmailAccount
from app.models.investigation import Investigation
from app.models.tenant import DEFAULT_TENANT_ID
from app.services.ai_investigation import run_investigation_ai
from app.services.analysis.orchestrator import create_investigation_records
from app.services.artifact_storage import LocalArtifactStorage
from app.services.email_parser.parser import parse_email
from app.services.threat_intel import ThreatIntelProvider

logger = logging.getLogger(__name__)

MAX_GMAIL_SCAN_LIMIT = 500
DEFAULT_GMAIL_QUERY = "newer_than:7d"
DEFAULT_GMAIL_LABEL = "INBOX"
MAX_GMAIL_WORKERS = 4
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class GmailScanError(RuntimeError):
    """Raised on invalid scan arguments, unauthenticated state, or fatal sync failures."""


class GmailScanConfigError(GmailScanError):
    """Raised when user-supplied scan options (limit, since, query) are invalid."""


@dataclass(frozen=True)
class GmailScanOptions:
    query: Optional[str] = None
    labels: tuple[str, ...] = ()
    include_spam: bool = False
    limit: int = 50
    since: Optional[str] = None
    incremental: bool = True
    dry_run: bool = False
    only_threats: bool = False
    force: bool = False
    run_ai: bool = False
    workers: int = MAX_GMAIL_WORKERS
    max_scan_bytes: int = 104_857_600  # 100 MiB cumulative ceiling per scan run


@dataclass(frozen=True)
class GmailScanItemResult:
    message_id: str
    thread_id: Optional[str]
    status: str  # analyzed | skipped_duplicate | failed | dry_run_new | dry_run_existing | dry_run_oversized
    investigation_id: Optional[str] = None
    external_id: Optional[str] = None
    subject: Optional[str] = None
    sender: Optional[str] = None
    verdict: Optional[str] = None
    risk_score: Optional[float] = None
    confidence_level: Optional[str] = None
    top_findings: tuple[str, ...] = ()
    size_bytes: Optional[int] = None
    label_ids: tuple[str, ...] = ()
    internal_date: Optional[str] = None
    snippet: str = ""
    error: Optional[str] = None
    retryable: bool = False


@dataclass
class GmailScanReport:
    account_email: str
    query_used: str
    label_ids_used: tuple[str, ...]
    include_spam_trash: bool
    dry_run: bool
    elapsed_seconds: float
    sync_mode: str = "query"  # query | incremental_history | history_expired_fallback
    history_fallback_reason: Optional[str] = None
    cursor_advanced: bool = False
    resumable_pending: bool = False
    candidate_count: int = 0
    analyzed_count: int = 0
    skipped_duplicate_count: int = 0
    failed_count: int = 0
    transient_failed_count: int = 0
    truncated_by_limit: bool = False
    bytes_fetched: int = 0
    history_id_before: Optional[str] = None
    history_id_after: Optional[str] = None
    third_party_ai_sent: bool = False
    third_party_ti_provider: str = "not_configured"
    items: list[GmailScanItemResult] = field(default_factory=list)


@dataclass(frozen=True)
class GmailAccountDbStats:
    account_id: Optional[str]
    history_id: Optional[str]
    last_scan_at: Optional[datetime]
    scanned_count: int


def parse_since_to_gmail_term(raw_since: str) -> str:
    """Convert YYYY-MM-DD or ISO-8601 string into Gmail `after:` search operator."""
    cleaned = (raw_since or "").strip()
    if not cleaned:
        raise GmailScanConfigError("--since requires a non-empty date (YYYY-MM-DD or ISO-8601).")
    if _DATE_ONLY_RE.fullmatch(cleaned):
        try:
            dt = datetime.strptime(cleaned, "%Y-%m-%d")
        except ValueError as exc:
            raise GmailScanConfigError(f"Invalid --since date {cleaned!r}; expected YYYY-MM-DD.") from exc
        return f"after:{dt.strftime('%Y/%m/%d')}"
    try:
        iso_norm = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        dt = datetime.fromisoformat(iso_norm)
    except ValueError as exc:
        raise GmailScanConfigError(
            f"Invalid --since value {cleaned!r}; expected YYYY-MM-DD or ISO-8601 timestamp."
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return f"after:{int(dt.timestamp())}"


def build_scan_query(options: GmailScanOptions) -> tuple[str, tuple[str, ...], bool]:
    """Validate scan filters and return (q, label_ids, include_spam_trash)."""
    if options.limit < 1 or options.limit > MAX_GMAIL_SCAN_LIMIT:
        raise GmailScanConfigError(
            f"--limit must be between 1 and {MAX_GMAIL_SCAN_LIMIT} (got {options.limit})."
        )

    explicit_labels = tuple(dict.fromkeys(lbl.strip() for lbl in options.labels if lbl and lbl.strip()))
    since_term = parse_since_to_gmail_term(options.since) if options.since else None
    raw_query = (options.query or "").strip()

    if raw_query and since_term:
        q = f"({raw_query}) {since_term}"
    elif raw_query:
        q = raw_query
    elif since_term:
        q = since_term
    else:
        q = DEFAULT_GMAIL_QUERY

    if explicit_labels:
        # Honor caller's exact labels; includeSpamTrash=True whenever SPAM or --spam requested.
        include_spam = options.include_spam or any(lbl.upper() == "SPAM" for lbl in explicit_labels)
        return q, explicit_labels, include_spam

    if options.include_spam:
        # Gmail API ANDs multiple labelIds, so scan across Inbox/All+Spam via includeSpamTrash while excluding Trash.
        q_with_spam = q if "-in:trash" in q.lower() else f"({q}) -in:trash"
        return q_with_spam, (), True

    return q, (DEFAULT_GMAIL_LABEL,), False


def upsert_gmail_account(
    db: Session,
    *,
    email: str,
    granted_scope: str,
    history_id: Optional[str] = None,
    tenant_id: str = DEFAULT_TENANT_ID,
) -> GmailAccount:
    """Create or update GmailAccount metadata record (never storing tokens)."""
    account = (
        db.query(GmailAccount)
        .filter(GmailAccount.tenant_id == tenant_id, GmailAccount.email == email)
        .first()
    )
    now = datetime.now(timezone.utc)
    if account is None:
        account = GmailAccount(
            tenant_id=tenant_id,
            email=email,
            granted_scope=granted_scope,
            history_id=history_id,
            created_at=now,
            updated_at=now,
        )
        db.add(account)
    else:
        account.granted_scope = granted_scope
        if history_id and not account.history_id:
            account.history_id = history_id
        account.updated_at = now
    db.flush()
    return account


def get_gmail_account_stats(
    db: Session,
    *,
    email: Optional[str],
    tenant_id: str = DEFAULT_TENANT_ID,
) -> GmailAccountDbStats:
    """Query stored history cursor, last_scan_at, and investigation count for gmail status."""
    if not email:
        return GmailAccountDbStats(account_id=None, history_id=None, last_scan_at=None, scanned_count=0)
    account = (
        db.query(GmailAccount)
        .filter(GmailAccount.tenant_id == tenant_id, GmailAccount.email == email)
        .first()
    )
    if account is None:
        return GmailAccountDbStats(account_id=None, history_id=None, last_scan_at=None, scanned_count=0)
    count = (
        db.query(Investigation)
        .filter(
            Investigation.tenant_id == tenant_id,
            Investigation.gmail_account_id == account.id,
        )
        .count()
    )
    return GmailAccountDbStats(
        account_id=account.id,
        history_id=account.history_id,
        last_scan_at=account.last_scan_at,
        scanned_count=int(count),
    )


def cleanup_gmail_account_db(
    db: Session,
    *,
    email: Optional[str],
    purge_investigations: bool = False,
    tenant_id: str = DEFAULT_TENANT_ID,
) -> int:
    """Remove GmailAccount record on disconnect; keep investigations unless purge=True."""
    if not email:
        return 0
    account = (
        db.query(GmailAccount)
        .filter(GmailAccount.tenant_id == tenant_id, GmailAccount.email == email)
        .first()
    )
    if account is None:
        return 0

    purged = 0
    if purge_investigations:
        existing = (
            db.query(Investigation)
            .filter(
                Investigation.tenant_id == tenant_id,
                Investigation.gmail_account_id == account.id,
            )
            .all()
        )
        for inv in existing:
            db.delete(inv)
            purged += 1
        db.flush()

    db.delete(account)
    db.flush()
    return purged


def _collect_candidate_ids(
    client: GmailReadOnlyClient,
    *,
    query: str,
    label_ids: tuple[str, ...],
    include_spam_trash: bool,
    limit: int,
) -> tuple[list[tuple[str, Optional[str]]], bool]:
    """Paginate users.messages.list up to `limit` unique message IDs; returns (items, truncated)."""
    seen: set[str] = set()
    ordered: list[tuple[str, Optional[str]]] = []
    page_token: Optional[str] = None
    truncated = False

    while len(ordered) < limit:
        remaining = limit - len(ordered)
        page = client.list_message_ids(
            query=query,
            label_ids=label_ids or None,
            include_spam_trash=include_spam_trash,
            max_results=min(100, remaining),
            page_token=page_token,
        )
        if not page.messages:
            break
        for idx, stub in enumerate(page.messages):
            if stub.id in seen:
                continue
            seen.add(stub.id)
            ordered.append((stub.id, stub.thread_id))
            if len(ordered) >= limit:
                has_unseen_tail = any(s.id not in seen for s in page.messages[idx + 1 :])
                truncated = bool(has_unseen_tail or page.next_page_token)
                break
        if len(ordered) >= limit or not page.next_page_token:
            break
        page_token = page.next_page_token
    return ordered, truncated


def _collect_history_candidate_ids(
    client: GmailReadOnlyClient,
    *,
    start_history_id: str,
    label_id: Optional[str],
    include_spam_trash: bool,
    limit: int,
) -> tuple[list[tuple[str, Optional[str]]], Optional[str], bool]:
    """Paginate users.history.list since start_history_id; returns (items, latest_hid, truncated)."""
    seen: set[str] = set()
    ordered: list[tuple[str, Optional[str]]] = []
    page_token: Optional[str] = None
    latest_hid: Optional[str] = None
    truncated = False

    while len(ordered) < limit:
        remaining = limit - len(ordered)
        page = client.list_history(
            start_history_id=start_history_id,
            label_id=label_id,
            page_token=page_token,
            max_results=min(100, remaining),
        )
        if page.history_id:
            latest_hid = page.history_id
        for idx, msg in enumerate(page.added_messages):
            lbl_upper = {lbl.upper() for lbl in msg.label_ids}
            if not include_spam_trash and (lbl_upper & {"SPAM", "TRASH"}):
                continue
            if include_spam_trash and "TRASH" in lbl_upper and label_id != "TRASH":
                continue
            if msg.id in seen:
                continue
            seen.add(msg.id)
            ordered.append((msg.id, msg.thread_id))
            if len(ordered) >= limit:
                has_tail = any(m.id not in seen for m in page.added_messages[idx + 1 :])
                truncated = bool(has_tail or page.next_page_token)
                break
        if len(ordered) >= limit or not page.next_page_token:
            break
        page_token = page.next_page_token
    return ordered, latest_hid, truncated


def _summarize_investigation(
    inv: Investigation,
    *,
    status: str,
    size_bytes: Optional[int] = None,
) -> GmailScanItemResult:
    findings = sorted(inv.findings or [], key=lambda f: float(getattr(f, "points", 0.0) or 0.0), reverse=True)
    top_titles = tuple(str(f.title) for f in findings[:4] if getattr(f, "title", None))
    internal_iso = inv.gmail_internal_date.isoformat() if inv.gmail_internal_date else None
    return GmailScanItemResult(
        message_id=inv.gmail_message_id or "",
        thread_id=inv.gmail_thread_id,
        status=status,
        investigation_id=inv.id,
        external_id=inv.external_id,
        subject=inv.subject,
        sender=inv.sender,
        verdict=inv.verdict,
        risk_score=float(inv.risk_score or 0.0),
        confidence_level=inv.confidence_level,
        top_findings=top_titles,
        size_bytes=size_bytes,
        label_ids=tuple(inv.gmail_label_ids or ()),
        internal_date=internal_iso,
    )


def _fetch_raw_with_preflight(
    client: GmailReadOnlyClient,
    message_id: str,
    *,
    max_message_bytes: int,
) -> GmailRawMessage:
    """Preflight metadata/sizeEstimate first, then download raw RFC 822 message."""
    meta = client.get_message_metadata(message_id)
    if meta.size_estimate is not None and meta.size_estimate > max_message_bytes:
        raise GmailMessageOversizedError(
            f"Message {message_id} sizeEstimate ({meta.size_estimate} B) "
            f"exceeds MAX_UPLOAD_SIZE ({max_message_bytes} B)."
        )
    return client.get_message_raw(message_id, max_bytes=max_message_bytes)


def _analyze_and_store_message(
    db: Session,
    *,
    account: GmailAccount,
    raw_msg: GmailRawMessage,
    force: bool,
    run_ai: bool,
    existing_inv: Optional[Investigation],
    tenant_id: str = DEFAULT_TENANT_ID,
) -> Investigation:
    """Feed raw RFC 822 bytes into SENTINEL's canonical parser and deterministic scorer."""
    parsed = parse_email(raw_msg.raw_bytes, max_mime_depth=settings.MAX_MIME_DEPTH)
    filename = f"gmail-{raw_msg.id}.eml"

    if settings.STORE_RAW_EMAIL:
        stored_path, sha256, file_size = LocalArtifactStorage().store(
            filename, raw_msg.raw_bytes, tenant_id=tenant_id
        )
    else:
        stored_path = ""
        sha256 = hashlib.sha256(raw_msg.raw_bytes).hexdigest()
        file_size = len(raw_msg.raw_bytes)

    if force and existing_inv is not None:
        db.delete(existing_inv)
        db.flush()

    inv_id = str(uuid.uuid4())
    ext_id = f"INV-{inv_id[:8].upper()}"

    inv, _artifact = create_investigation_records(
        db,
        investigation_id=inv_id,
        external_id=ext_id,
        subject=parsed.subject or "(no subject)",
        sender=parsed.from_addr or "(unknown)",
        filename=filename,
        file_path=stored_path,
        file_size=file_size,
        sha256=sha256,
        parsed=parsed,
        tenant_id=tenant_id,
    )
    inv.source = "gmail"
    inv.gmail_account_id = account.id
    inv.gmail_message_id = raw_msg.id
    inv.gmail_thread_id = raw_msg.thread_id
    inv.gmail_label_ids = list(raw_msg.label_ids)
    inv.gmail_internal_date = raw_msg.internal_date

    provider = ThreatIntelProvider()
    for indicator in inv.indicators[: settings.MAX_INDICATORS]:
        if indicator.type == "IP":
            res = provider.lookup_ip(indicator.normalized_value)
        elif indicator.type == "DOMAIN":
            res = provider.lookup_domain(indicator.normalized_value)
        elif indicator.type == "URL":
            res = provider.lookup_url(indicator.normalized_value)
        else:
            continue
        indicator.threat_verdict = res.verdict
        indicator.reputation_score = res.confidence / 100.0

    if run_ai:
        run_investigation_ai(db, inv)

    db.commit()
    db.refresh(inv)
    _ = (inv.findings, inv.indicators, inv.auth_results, inv.hops, inv.ai_audits, inv.artifacts)
    return inv


def _is_retryable_fetch_error(exc: Exception) -> bool:
    if isinstance(exc, (GmailMessageMalformedError, GmailMessageOversizedError)):
        return False
    if isinstance(exc, GmailRateLimitError):
        return True
    if isinstance(exc, GmailClientError):
        return "network error" in str(exc).lower()
    return True


def run_gmail_scan(
    db: Session,
    *,
    options: GmailScanOptions,
    store: Optional[GmailTokenStore] = None,
    client_cfg: Optional[GmailOAuthClientConfig] = None,
    endpoints: Optional[GmailEndpointConfig] = None,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    tenant_id: str = DEFAULT_TENANT_ID,
    client_max_retries: int = 4,
    client_base_backoff: float = 0.25,
    sleep_fn: Optional[Callable[[float], None]] = None,
) -> GmailScanReport:
    """Execute a read-only Gmail scan and return structured per-message investigation results."""
    t0 = time.perf_counter()
    query_used, label_ids_used, include_spam_trash = build_scan_query(options)
    token_store = store or GmailTokenStore()
    creds = token_store.load()
    if creds is None:
        raise GmailScanError("No connected Gmail account. Run `sentinel gmail connect` first.")

    report = GmailScanReport(
        account_email=creds.email,
        query_used=query_used,
        label_ids_used=label_ids_used,
        include_spam_trash=include_spam_trash,
        dry_run=options.dry_run,
        elapsed_seconds=0.0,
        third_party_ai_sent=bool(options.run_ai and settings.LLM_PROVIDER.lower() != "mock"),
        third_party_ti_provider=settings.THREAT_INTEL_PROVIDER,
    )

    with token_store.account_lock(creds.email):
        account = upsert_gmail_account(
            db,
            email=creds.email,
            granted_scope=creds.granted_scope,
            tenant_id=tenant_id,
        )
        db.commit()
        cursor_before = account.history_id
        report.history_id_before = cursor_before
        report.history_id_after = cursor_before

        client_kwargs: dict[str, Any] = {
            "client_cfg": client_cfg,
            "endpoints": endpoints,
            "max_retries": client_max_retries,
            "base_backoff_seconds": client_base_backoff,
        }
        if sleep_fn is not None:
            client_kwargs["sleep_fn"] = sleep_fn

        with GmailReadOnlyClient(token_store, **client_kwargs) as client:
            profile = client.get_profile()
            explicit_labels = tuple(
                dict.fromkeys(lbl.strip() for lbl in options.labels if lbl and lbl.strip())
            )
            using_default_inbox_scope = (
                not options.include_spam
                and (not explicit_labels or explicit_labels == (DEFAULT_GMAIL_LABEL,))
            )
            can_use_history = (
                bool(cursor_before)
                and options.incremental
                and not (options.query and options.query.strip())
                and not options.since
                and using_default_inbox_scope
            )

            latest_history_id: Optional[str] = None
            truncated = False
            stubs: list[tuple[str, Optional[str]]] = []

            if can_use_history and cursor_before is not None:
                history_label = (
                    explicit_labels[0]
                    if len(explicit_labels) == 1
                    else (None if options.include_spam else DEFAULT_GMAIL_LABEL)
                )
                try:
                    stubs, latest_history_id, truncated = _collect_history_candidate_ids(
                        client,
                        start_history_id=cursor_before,
                        label_id=history_label,
                        include_spam_trash=include_spam_trash,
                        limit=options.limit,
                    )
                    report.sync_mode = "incremental_history"
                except GmailHistoryExpiredError:
                    report.sync_mode = "history_expired_fallback"
                    report.history_fallback_reason = (
                        f"Stored Gmail historyId ({cursor_before}) expired (HTTP 404); "
                        "fell back to full query-based scan."
                    )
                    logger.warning(
                        "Gmail historyId expired for %s; falling back to query scan.",
                        creds.email,
                    )
                    stubs, truncated = _collect_candidate_ids(
                        client,
                        query=query_used,
                        label_ids=label_ids_used,
                        include_spam_trash=include_spam_trash,
                        limit=options.limit,
                    )
            else:
                report.sync_mode = "query"
                stubs, truncated = _collect_candidate_ids(
                    client,
                    query=query_used,
                    label_ids=label_ids_used,
                    include_spam_trash=include_spam_trash,
                    limit=options.limit,
                )

            report.truncated_by_limit = truncated
            report.candidate_count = len(stubs)
            unfiltered_scan = (
                report.sync_mode in ("incremental_history", "history_expired_fallback")
                or (
                    not (options.query and options.query.strip())
                    and not options.since
                    and using_default_inbox_scope
                )
            )
            target_hid = latest_history_id or profile.history_id

            if not stubs:
                if not options.dry_run:
                    account.last_scan_at = datetime.now(timezone.utc)
                    if unfiltered_scan and target_hid and not truncated:
                        if account.history_id != target_hid:
                            report.cursor_advanced = True
                        account.history_id = target_hid
                    db.commit()
                    report.history_id_after = account.history_id
                report.elapsed_seconds = time.perf_counter() - t0
                return report

            candidate_ids = [mid for mid, _tid in stubs]
            existing_rows = (
                db.query(Investigation)
                .filter(
                    Investigation.tenant_id == tenant_id,
                    Investigation.gmail_account_id == account.id,
                    Investigation.gmail_message_id.in_(candidate_ids),
                )
                .all()
            )
            existing_by_mid: dict[str, Investigation] = {
                row.gmail_message_id: row for row in existing_rows if row.gmail_message_id
            }

            worker_count = max(1, min(MAX_GMAIL_WORKERS, int(options.workers)))

            if options.dry_run:
                metas: dict[str, GmailMessageMeta] = {}
                meta_errors: dict[str, str] = {}
                with ThreadPoolExecutor(max_workers=worker_count) as pool:
                    fut_map = {
                        pool.submit(client.get_message_metadata, mid): mid
                        for mid, _tid in stubs
                    }
                    for idx, fut in enumerate(as_completed(fut_map), 1):
                        mid = fut_map[fut]
                        try:
                            metas[mid] = fut.result()
                        except GmailTokenRevokedError:
                            raise
                        except Exception as exc:
                            meta_errors[mid] = str(exc)
                        if progress_cb:
                            progress_cb("metadata", idx, len(stubs))

                for mid, tid in stubs:
                    if mid in meta_errors:
                        report.failed_count += 1
                        report.items.append(
                            GmailScanItemResult(
                                message_id=mid,
                                thread_id=tid,
                                status="failed",
                                error=meta_errors[mid],
                            )
                        )
                        continue
                    meta = metas[mid]
                    oversized = (
                        meta.size_estimate is not None
                        and meta.size_estimate > settings.MAX_UPLOAD_SIZE
                    )
                    if oversized:
                        st = "dry_run_oversized"
                    elif mid in existing_by_mid and not options.force:
                        st = "dry_run_existing"
                        report.skipped_duplicate_count += 1
                    else:
                        st = "dry_run_new"
                    report.items.append(
                        GmailScanItemResult(
                            message_id=mid,
                            thread_id=meta.thread_id or tid,
                            status=st,
                            investigation_id=existing_by_mid[mid].id if mid in existing_by_mid else None,
                            external_id=existing_by_mid[mid].external_id if mid in existing_by_mid else None,
                            size_bytes=meta.size_estimate,
                            label_ids=meta.label_ids,
                            internal_date=meta.internal_date.isoformat() if meta.internal_date else None,
                            snippet=meta.snippet,
                        )
                    )
                report.elapsed_seconds = time.perf_counter() - t0
                return report

            to_fetch: list[tuple[str, Optional[str]]] = []
            for mid, _tid in stubs:
                existing_inv = existing_by_mid.get(mid)
                if existing_inv is not None and not options.force:
                    report.skipped_duplicate_count += 1
                    report.items.append(
                        _summarize_investigation(existing_inv, status="skipped_duplicate")
                    )
                else:
                    to_fetch.append((mid, _tid))

            fetched_raw: dict[str, GmailRawMessage] = {}
            fetch_errors: dict[str, tuple[str, bool]] = {}
            if to_fetch:
                with ThreadPoolExecutor(max_workers=worker_count) as pool:
                    fut_map = {
                        pool.submit(
                            _fetch_raw_with_preflight,
                            client,
                            mid,
                            max_message_bytes=settings.MAX_UPLOAD_SIZE,
                        ): mid
                        for mid, _tid in to_fetch
                    }
                    for idx, fut in enumerate(as_completed(fut_map), 1):
                        mid = fut_map[fut]
                        try:
                            fetched_raw[mid] = fut.result()
                        except GmailTokenRevokedError:
                            raise
                        except Exception as exc:
                            fetch_errors[mid] = (str(exc), _is_retryable_fetch_error(exc))
                        if progress_cb:
                            progress_cb("fetch", idx, len(to_fetch))

            total_work = len(to_fetch)
            for idx, (mid, tid) in enumerate(to_fetch, 1):
                if mid in fetch_errors:
                    err_msg, is_retryable = fetch_errors[mid]
                    report.failed_count += 1
                    if is_retryable:
                        report.transient_failed_count += 1
                    report.items.append(
                        GmailScanItemResult(
                            message_id=mid,
                            thread_id=tid,
                            status="failed",
                            error=err_msg,
                            retryable=is_retryable,
                        )
                    )
                    continue

                raw_msg = fetched_raw[mid]
                if report.bytes_fetched + len(raw_msg.raw_bytes) > options.max_scan_bytes:
                    report.failed_count += 1
                    report.transient_failed_count += 1
                    report.items.append(
                        GmailScanItemResult(
                            message_id=mid,
                            thread_id=tid,
                            status="failed",
                            size_bytes=len(raw_msg.raw_bytes),
                            retryable=True,
                            error=(
                                f"Cumulative scan byte budget ({options.max_scan_bytes} B) exceeded; "
                                "rerun scan with a narrower query or lower --limit."
                            ),
                        )
                    )
                    continue

                try:
                    inv = _analyze_and_store_message(
                        db,
                        account=account,
                        raw_msg=raw_msg,
                        force=options.force,
                        run_ai=options.run_ai,
                        existing_inv=existing_by_mid.get(mid),
                        tenant_id=tenant_id,
                    )
                    report.bytes_fetched += len(raw_msg.raw_bytes)
                    report.analyzed_count += 1
                    report.items.append(
                        _summarize_investigation(
                            inv,
                            status="analyzed",
                            size_bytes=len(raw_msg.raw_bytes),
                        )
                    )
                except Exception as exc:
                    db.rollback()
                    report.failed_count += 1
                    logger.warning(
                        "Failed analyzing Gmail message %s (%s)",
                        mid,
                        type(exc).__name__,
                    )
                    report.items.append(
                        GmailScanItemResult(
                            message_id=mid,
                            thread_id=tid,
                            status="failed",
                            size_bytes=len(raw_msg.raw_bytes),
                            error=f"Analysis failed ({type(exc).__name__}): {exc}",
                        )
                    )
                if progress_cb:
                    progress_cb("analyze", idx, total_work)

            account.last_scan_at = datetime.now(timezone.utc)
            if (
                unfiltered_scan
                and target_hid
                and report.transient_failed_count == 0
                and not truncated
            ):
                if account.history_id != target_hid:
                    report.cursor_advanced = True
                account.history_id = target_hid
            report.resumable_pending = bool(
                report.transient_failed_count > 0 or truncated
            )
            db.commit()
            report.history_id_after = account.history_id

    report.elapsed_seconds = time.perf_counter() - t0
    return report
