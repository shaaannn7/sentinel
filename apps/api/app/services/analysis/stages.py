"""Stable analysis lifecycle states exposed to API consumers."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.models.investigation import Investigation


class InvestigationStatus(StrEnum):
    QUEUED = "queued"
    PARSING = "parsing"
    ANALYZING = "analyzing"
    ENRICHING = "enriching"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


TERMINAL_INVESTIGATION_STATES: frozenset[str] = frozenset({
    InvestigationStatus.COMPLETED.value,
    InvestigationStatus.PARTIAL.value,
    InvestigationStatus.FAILED.value,
})

ALLOWED_STATE_TRANSITIONS: dict[str, frozenset[str]] = {
    "pending": frozenset({
        InvestigationStatus.QUEUED.value,
        InvestigationStatus.PARSING.value,
        InvestigationStatus.FAILED.value,
    }),
    "EXTRACTING": frozenset({
        InvestigationStatus.QUEUED.value,
        InvestigationStatus.PARSING.value,
        InvestigationStatus.ANALYZING.value,
        InvestigationStatus.COMPLETED.value,
        InvestigationStatus.PARTIAL.value,
        InvestigationStatus.FAILED.value,
    }),
    InvestigationStatus.QUEUED.value: frozenset({
        InvestigationStatus.PARSING.value,
        InvestigationStatus.ANALYZING.value,
        InvestigationStatus.COMPLETED.value,
        InvestigationStatus.FAILED.value,
    }),
    InvestigationStatus.PARSING.value: frozenset({
        InvestigationStatus.ANALYZING.value,
        InvestigationStatus.COMPLETED.value,
        InvestigationStatus.FAILED.value,
    }),
    InvestigationStatus.ANALYZING.value: frozenset({
        InvestigationStatus.ENRICHING.value,
        InvestigationStatus.COMPLETED.value,
        InvestigationStatus.PARTIAL.value,
        InvestigationStatus.FAILED.value,
    }),
    InvestigationStatus.ENRICHING.value: frozenset({
        InvestigationStatus.COMPLETED.value,
        InvestigationStatus.PARTIAL.value,
        InvestigationStatus.FAILED.value,
    }),
    InvestigationStatus.PARTIAL.value: frozenset({
        InvestigationStatus.QUEUED.value,
        InvestigationStatus.ANALYZING.value,
        InvestigationStatus.ENRICHING.value,
        InvestigationStatus.COMPLETED.value,
        InvestigationStatus.FAILED.value,
    }),
    InvestigationStatus.FAILED.value: frozenset({
        InvestigationStatus.QUEUED.value,
    }),
    InvestigationStatus.COMPLETED.value: frozenset({
        InvestigationStatus.QUEUED.value,
        InvestigationStatus.ANALYZING.value,
        InvestigationStatus.ENRICHING.value,
    }),
}


def normalize_investigation_status_filter(raw_status: str) -> str:
    """Normalize status filter aliases (e.g. 'complete' -> 'completed')."""
    cleaned = raw_status.strip().lower()
    if cleaned == "complete":
        return InvestigationStatus.COMPLETED.value
    return cleaned


def transition_investigation_status(
    investigation: "Investigation",
    new_status: InvestigationStatus | str,
    *,
    error_class: str | None = None,
    error_message: str | None = None,
    request_id: str | None = None,
    job_id: str | None = None,
    to_dlq: bool = False,
) -> str:
    """Validate and apply an investigation lifecycle transition atomically."""
    target = new_status.value if isinstance(new_status, InvestigationStatus) else str(new_status).strip().lower()
    current = (investigation.status or "pending").strip()
    if current != target:
        allowed = ALLOWED_STATE_TRANSITIONS.get(current, frozenset())
        if target not in allowed:
            raise ValueError(f"Illegal investigation state transition: {current!r} -> {target!r}")
        investigation.status = target

    now = datetime.now(timezone.utc)
    if target == InvestigationStatus.QUEUED.value:
        investigation.queued_at = now
        investigation.error_class = None
        investigation.error_message = None
        investigation.dlq_at = None
    elif target == InvestigationStatus.PARSING.value:
        if investigation.started_at is None:
            investigation.started_at = now
    elif target == InvestigationStatus.ANALYZING.value:
        if investigation.started_at is None:
            investigation.started_at = now
    elif target in {InvestigationStatus.COMPLETED.value, InvestigationStatus.PARTIAL.value}:
        investigation.completed_at = now
        if target == InvestigationStatus.COMPLETED.value:
            investigation.error_class = None
            investigation.error_message = None
    elif target == InvestigationStatus.FAILED.value and to_dlq:
        investigation.dlq_at = now

    if error_class is not None:
        investigation.error_class = str(error_class)[:128]
    if error_message is not None:
        investigation.error_message = str(error_message)[:256]
    if request_id is not None:
        investigation.request_id = str(request_id)[:64]
    if job_id is not None:
        investigation.job_id = str(job_id)[:128]
    return target


class AnalysisStageState(StrEnum):
    QUEUED = "QUEUED"
    PARSING = "PARSING"
    EXTRACTING = "EXTRACTING"
    AUTHENTICATION_ANALYSIS = "AUTHENTICATION_ANALYSIS"
    HEADER_ANALYSIS = "HEADER_ANALYSIS"
    URL_ANALYSIS = "URL_ANALYSIS"
    DOMAIN_ANALYSIS = "DOMAIN_ANALYSIS"
    IP_ANALYSIS = "IP_ANALYSIS"
    ATTACHMENT_ANALYSIS = "ATTACHMENT_ANALYSIS"
    CONTENT_ANALYSIS = "CONTENT_ANALYSIS"
    SCORING = "SCORING"
    TIMELINE = "TIMELINE"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
