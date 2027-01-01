"""Phase 2 deterministic analysis orchestrator with stage isolation and persistence."""

from datetime import datetime, timezone
import logging
from typing import Callable
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.metrics import record_investigation_outcome, record_stage_duration
from app.core.tracing import start_span
from app.models.analysis import AnalysisStage, Evidence, Finding, TimelineEvent
from app.models.email_artifact import (
    ArtifactAttachment as DBAttachment,
    AuthenticationResult as DBAuthResult,
    EmailArtifact,
    EmailHeader as DBHeader,
    Indicator as DBIndicator,
    ReceivedHop as DBHop,
)
from app.models.investigation import Investigation
from app.models.tenant import DEFAULT_TENANT_ID
from app.services.email_parser.models import ParsedEmail
from app.services.analysis.models import AnalyzerResult, ScoreResult
from app.services.analysis.evidence import unique_evidence
from app.services.analysis.stages import InvestigationStatus
from app.services.analyzers.authentication import analyze as auth_analyze
from app.services.analyzers.headers import analyze as header_analyze
from app.services.analyzers.urls import analyze as url_analyze
from app.services.analyzers.domains import analyze as domain_analyze
from app.services.analyzers.ips import analyze as ip_analyze
from app.services.analyzers.attachments import analyze as attachment_analyze
from app.services.analyzers.content import analyze as content_analyze
from app.services.scoring.engine import CATEGORY_CAPS, calculate
from app.services.timeline.builder import build

logger = logging.getLogger(__name__)
ANALYSIS_STAGES = ("AUTHENTICATION_ANALYSIS", "HEADER_ANALYSIS", "URL_ANALYSIS", "DOMAIN_ANALYSIS",
                   "IP_ANALYSIS", "ATTACHMENT_ANALYSIS", "CONTENT_ANALYSIS", "SCORING", "TIMELINE")
_VERDICT_RANK = {
    "INCONCLUSIVE": 0,
    "BENIGN": 1,
    "SUSPICIOUS": 2,
    "PHISHING": 3,
    "MALICIOUS": 4,
}


def _emit_progress(
    callback: Callable[[str, str, dict], None] | None,
    event: str,
    stage: str,
    payload: dict,
) -> None:
    if callback is None:
        return
    try:
        callback(event, stage, payload)
    except Exception as exc:
        logger.debug("analysis_progress_callback_failed stage=%s err=%s", stage, type(exc).__name__)


class AnalysisOrchestrator:
    """Reusable orchestration facade for API handlers and future workers."""

    def __init__(self, db: Session | None = None):
        self.db = db

    def run(self, parsed: ParsedEmail, investigation_id: str | None = None) -> dict:
        return run(parsed, investigation_id=investigation_id, db=self.db)


def run(
    parsed: ParsedEmail,
    investigation_id: str | None = None,
    db: Session | None = None,
    tenant_id: str | None = None,
    progress_callback: Callable[[str, str, dict], None] | None = None,
    *,
    _include_brain: bool = True,
) -> dict:
    """Analyze one already-parsed email. Parsing is intentionally performed once by the caller."""
    functions = (auth_analyze, header_analyze, url_analyze, domain_analyze, ip_analyze, attachment_analyze, content_analyze)
    results: list[AnalyzerResult] = []
    all_findings = []
    all_evidence = []
    stage_names = ("AUTHENTICATION_ANALYSIS", "HEADER_ANALYSIS", "URL_ANALYSIS", "DOMAIN_ANALYSIS",
                   "IP_ANALYSIS", "ATTACHMENT_ANALYSIS", "CONTENT_ANALYSIS")
    stage_records = []
    for function, stage in zip(functions, stage_names, strict=True):
        started = datetime.now(timezone.utc)
        _emit_progress(progress_callback, "stage_started", stage, {})
        logger.info("analysis_stage_started", extra={"investigation_id": investigation_id, "stage": stage})
        with start_span(
            "sentinel.analysis.stage",
            attributes={"sentinel.stage": stage, "sentinel.investigation_id": investigation_id or ""},
        ):
            try:
                result = function(parsed)
            except Exception as exc:  # an analyzer must not take down the investigation
                logger.exception("analysis_stage_failed", extra={"investigation_id": investigation_id, "stage": stage})
                result = AnalyzerResult(stage=stage, success=False, errors=[str(exc)])
        finished = datetime.now(timezone.utc)
        outcome = "completed" if result.success else "failed"
        duration_ms = int((finished - started).total_seconds() * 1000)
        _emit_progress(
            progress_callback,
            "stage_completed",
            stage,
            {"status": outcome, "duration_ms": duration_ms, "findings": len(result.findings)},
        )
        record_stage_duration(stage, outcome, (finished - started).total_seconds())
        results.append(result)
        logger.info("analysis_stage_completed", extra={"investigation_id": investigation_id, "stage": stage,
                                                       "status": outcome,
                                                       "duration_ms": int((finished - started).total_seconds() * 1000)})
        all_findings.extend(result.findings)
        all_evidence.extend(result.evidence)
        stage_records.append((stage, result, started, finished))
    _emit_progress(progress_callback, "stage_started", "SCORING", {})
    score = calculate(all_findings, len(unique_evidence(all_evidence, namespace=investigation_id)), parsed)
    extra_warnings: list[str] = []

    # Independently analyze attached message/rfc822 emails and retain the worst verdict/score.
    for inner_idx, inner_parsed in enumerate(getattr(parsed, "attached_emails", []) or [], start=1):
        inner_out = run(inner_parsed, investigation_id=None, db=None, _include_brain=False)
        inner_score: ScoreResult = inner_out["score"]
        label = inner_parsed.subject or inner_parsed.from_addr or f"attachment #{inner_idx}"
        for ev in inner_out["evidence"]:
            ev_meta = dict(ev.metadata or {})
            ev_meta["attached_email_index"] = inner_idx
            ev_meta["attached_email_subject"] = inner_parsed.subject
            ev.metadata = ev_meta
            all_evidence.append(ev)
        for f in inner_out["findings"]:
            f.title = f"[Attached email] {f.title}"
            f.description = f"[Attached email: {label}] {f.description}"
            all_findings.append(f)
        outer_rank = _VERDICT_RANK.get(score.verdict, 0)
        inner_rank = _VERDICT_RANK.get(inner_score.verdict, 0)
        if inner_rank > outer_rank or (inner_rank == outer_rank and inner_score.score > score.score):
            merged_score = max(score.score, inner_score.score)
            merged_level = (
                "LOW" if merged_score < 25 else "MEDIUM" if merged_score < 45 else "HIGH" if merged_score < 70 else "CRITICAL"
            )
            merged_verdict = inner_score.verdict if inner_rank >= outer_rank else score.verdict
            merged_breakdown = {
                cat: min(CATEGORY_CAPS.get(cat, 15), max(score.breakdown.get(cat, 0), inner_score.breakdown.get(cat, 0)))
                for cat in CATEGORY_CAPS
            }
            extra_warnings.append(
                f"Attached email '{label}' escalated verdict from {score.verdict} ({score.score:.0f}/100) "
                f"to {merged_verdict} ({merged_score:.0f}/100)."
            )
            score = ScoreResult(
                score=merged_score,
                level=merged_level,
                verdict=merged_verdict,
                confidence=score.confidence if _VERDICT_RANK.get(score.verdict, 0) > inner_rank else inner_score.confidence,
                completeness=max(score.completeness, inner_score.completeness),
                breakdown=merged_breakdown,
                score_version=score.score_version,
            )

    all_evidence = unique_evidence(all_evidence, namespace=investigation_id)
    _emit_progress(
        progress_callback,
        "stage_completed",
        "SCORING",
        {"verdict": score.verdict, "score": score.score, "confidence": score.confidence},
    )
    timeline = build(parsed, results)

    # ── Advisory Brain Enrichment Layer ──────────────────────────────────────
    brain_result = None
    if _include_brain:
        try:
            from app.brain.orchestrator import Brain
            from app.models.tenant import DEFAULT_TENANT_ID
            brain_result = Brain.analyse(
                parsed,
                score,
                investigation_id=investigation_id,
                tenant_id=tenant_id or DEFAULT_TENANT_ID,
            )
        except Exception as _brain_exc:
            logger.warning("brain_layer_skipped: %s", _brain_exc)
    # ────────────────────────────────────────────────────────────────────────

    combined_warnings = [w for r in results for w in r.warnings] + extra_warnings
    if db and investigation_id:
        _persist(db, investigation_id, all_evidence, all_findings, timeline, score, stage_records,
                 combined_warnings + [e for r in results for e in r.errors],
                 brain_result=brain_result, tenant_id=tenant_id)
    return {"results": results, "evidence": all_evidence, "findings": all_findings,
            "score": score, "timeline": timeline, "stage_records": stage_records,
            "brain_result": brain_result,
            "brain": brain_result.report if brain_result else {},
            "warnings": combined_warnings,
            "errors": [e for r in results for e in r.errors]}


def persist_analysis_output(
    db: Session,
    investigation_id: str,
    analysis_output: dict,
    *,
    tenant_id: str | None = None,
) -> None:
    """Persist output returned by orchestrator.run(..., db=None) into PostgreSQL/SQLite."""
    _persist(
        db,
        investigation_id,
        analysis_output["evidence"],
        analysis_output["findings"],
        analysis_output["timeline"],
        analysis_output["score"],
        analysis_output["stage_records"],
        list(analysis_output.get("warnings", [])) + list(analysis_output.get("errors", [])),
        brain_result=analysis_output.get("brain_result"),
        tenant_id=tenant_id,
    )


def _persist(db: Session, investigation_id: str, evidence_items, findings, timeline, score,
             stage_records, warnings: list[str], brain_result=None, tenant_id: str | None = None) -> None:
    # Reruns replace deterministic output, preserving the artifact itself.
    investigation = db.get(Investigation, investigation_id)
    effective_tenant_id = tenant_id or (investigation.tenant_id if investigation else DEFAULT_TENANT_ID)
    db.query(Evidence).filter(Evidence.investigation_id == investigation_id).delete(synchronize_session=False)
    db.query(Finding).filter(Finding.investigation_id == investigation_id).delete(synchronize_session=False)
    db.query(TimelineEvent).filter(TimelineEvent.investigation_id == investigation_id).delete(synchronize_session=False)
    db.query(AnalysisStage).filter(AnalysisStage.investigation_id == investigation_id).delete(synchronize_session=False)
    for stage, result, started, completed in stage_records:
        db.add(AnalysisStage(tenant_id=effective_tenant_id, investigation_id=investigation_id, stage=stage,
                              status="COMPLETED" if result.success else "FAILED",
                              error="; ".join(result.errors) if result.errors else None,
                              started_at=started, completed_at=completed))
    now = datetime.now(timezone.utc)
    db.add(AnalysisStage(tenant_id=effective_tenant_id, investigation_id=investigation_id, stage="SCORING", status="COMPLETED",
                         started_at=now, completed_at=now))
    db.add(AnalysisStage(tenant_id=effective_tenant_id, investigation_id=investigation_id, stage="TIMELINE", status="COMPLETED",
                         started_at=now, completed_at=now))
    for item in evidence_items:
        db.add(Evidence(id=item.id, tenant_id=effective_tenant_id, investigation_id=investigation_id, type=item.type, source=item.source,
                        value=item.value, description=item.description, metadata_json=item.metadata))
    evidence_ids = {item.id for item in evidence_items}
    for draft in findings:
        refs = [item.id for item in draft.evidence if item.id in evidence_ids]
        if not refs:  # hard invariant: no evidence-free findings
            continue
        db.add(Finding(tenant_id=effective_tenant_id, investigation_id=investigation_id, severity=draft.severity, category=draft.category,
                       title=draft.title, description=draft.description, confidence=draft.confidence,
                       evidence_refs=refs, source=draft.source, rule_id=draft.rule_id, points=draft.points))
    for item in timeline:
        db.add(TimelineEvent(tenant_id=effective_tenant_id, investigation_id=investigation_id, timestamp=item.timestamp, event_type=item.event_type,
                             title=item.title, description=item.description, source=item.source, time_kind=item.time_kind))
    if investigation:
        investigation.status = InvestigationStatus.COMPLETED.value
        if investigation.completed_at is None:
            investigation.completed_at = now
        # Deterministic scoring is the authoritative source of truth.
        investigation.verdict = score.verdict.lower()
        investigation.risk_score = score.score
        investigation.confidence = score.completeness
        investigation.confidence_level = score.confidence
        base_summary = (
            f"{score.verdict.title()} assessment ({score.score:.0f}/100, {score.confidence.lower()} confidence). "
            f"{len(findings)} evidence-backed finding(s); evidence completeness {score.completeness:.0f}%."
        )
        if brain_result:
            investigation.summary = (
                f"{base_summary} Advisory Brain v2: {brain_result.verdict.lower()} "
                f"({brain_result.risk_score}/100, {brain_result.confidence.lower()} confidence)."
            )
        else:
            investigation.summary = base_summary
        investigation.score_breakdown = score.breakdown
        investigation.score_version = getattr(score, "score_version", "2026.10")
        investigation.analysis_warnings = warnings
    db.flush()


def sync_parsed_artifact_children(
    db: Session,
    *,
    investigation: Investigation,
    artifact: EmailArtifact,
    parsed: ParsedEmail,
    tenant_id: str = DEFAULT_TENANT_ID,
    replace_existing: bool = False,
) -> None:
    """Persist headers, attachments, indicators, auth results, and hops from ParsedEmail."""
    investigation.subject = parsed.subject
    investigation.sender = parsed.from_addr
    artifact.plain_body = parsed.plain_body
    artifact.html_body = parsed.html_body

    if replace_existing:
        db.query(DBHeader).filter(DBHeader.artifact_id == artifact.id).delete(synchronize_session=False)
        db.query(DBAttachment).filter(DBAttachment.artifact_id == artifact.id).delete(synchronize_session=False)
        db.query(DBIndicator).filter(DBIndicator.investigation_id == investigation.id).delete(synchronize_session=False)
        db.query(DBAuthResult).filter(DBAuthResult.investigation_id == investigation.id).delete(synchronize_session=False)
        db.query(DBHop).filter(DBHop.investigation_id == investigation.id).delete(synchronize_session=False)

    db.add_all([
        DBHeader(tenant_id=tenant_id, artifact_id=artifact.id, name=h.name[:200], value=h.value[:2000])
        for h in parsed.headers[:settings.MAX_HEADER_COUNT]
    ])
    db.add_all([
        DBAttachment(
            tenant_id=tenant_id,
            artifact_id=artifact.id,
            filename=attachment.filename[:200],
            mime_type=attachment.mime_type[:100],
            size=attachment.size,
            sha256=attachment.sha256,
            extension=attachment.extension,
            is_suspicious=attachment.is_suspicious,
            magic_bytes=attachment.magic_bytes,
        )
        for attachment in parsed.attachments[:settings.MAX_ATTACHMENTS]
    ])
    db.add_all([
        DBIndicator(
            tenant_id=tenant_id,
            investigation_id=investigation.id,
            type=ind.type,
            raw_value=ind.raw_value[:500],
            normalized_value=ind.normalized_value[:500],
            threat_verdict="unknown",
            reputation_score=0.0,
            is_private=ind.is_private,
        )
        for ind in parsed.indicators[:settings.MAX_INDICATORS]
    ])
    db.add_all([
        DBAuthResult(
            tenant_id=tenant_id,
            investigation_id=investigation.id,
            protocol=auth.protocol,
            result=auth.result if getattr(auth, "trusted", False) else "unverified",
            details={
                **dict(auth.details or {}),
                "authserv_id": getattr(auth, "authserv_id", None),
                "trusted": bool(getattr(auth, "trusted", False)),
                "raw_result": auth.result,
            },
        )
        for auth in parsed.auth_results
    ])
    db.add_all([
        DBHop(
            tenant_id=tenant_id,
            investigation_id=investigation.id,
            hop_number=hop.hop_number,
            from_host=hop.from_host,
            by_host=hop.by_host,
            ip_address=hop.ip_address,
            timestamp=hop.timestamp,
        )
        for hop in parsed.hops[:50]
    ])
    db.flush()


def create_queued_investigation_records(
    db: Session,
    *,
    investigation_id: str,
    external_id: str,
    filename: str,
    file_path: str,
    file_size: int,
    sha256: str,
    tenant_id: str = DEFAULT_TENANT_ID,
    job_id: str | None = None,
    request_id: str | None = None,
) -> tuple[Investigation, EmailArtifact]:
    """Persist minimal Investigation + EmailArtifact in 'queued' state prior to async worker parsing."""
    now = datetime.now(timezone.utc)
    investigation = Investigation(
        id=investigation_id,
        tenant_id=tenant_id,
        external_id=external_id,
        status=InvestigationStatus.QUEUED.value,
        verdict="inconclusive",
        risk_score=0.0,
        confidence=0.0,
        score_version=settings.SCORE_VERSION,
        max_attempts=max(1, int(settings.WORKER_MAX_RETRIES)),
        job_id=job_id,
        request_id=request_id,
        queued_at=now,
        summary="Queued for asynchronous analysis.",
    )
    db.add(investigation)
    artifact = EmailArtifact(
        tenant_id=tenant_id,
        investigation_id=investigation_id,
        filename=filename,
        file_path=file_path,
        file_size=file_size,
        mime_type="message/rfc822",
        sha256=sha256,
    )
    db.add(artifact)
    db.flush()
    return investigation, artifact


def create_investigation_records(
    db: Session,
    *,
    investigation_id: str,
    external_id: str,
    subject: str | None,
    sender: str | None,
    filename: str,
    file_path: str,
    file_size: int,
    sha256: str,
    parsed: ParsedEmail,
    tenant_id: str = DEFAULT_TENANT_ID,
    initial_status: str = "EXTRACTING",
    request_id: str | None = None,
    queued_at: datetime | None = None,
    progress_callback: Callable[[str, str, dict], None] | None = None,
) -> tuple[Investigation, EmailArtifact]:
    """Create Investigation, EmailArtifact, and all related child records from a ParsedEmail.

    Shared by the FastAPI route and the CLI so both persist parsed email
    artifacts identically. The caller owns db.commit()/db.refresh().

    Returns (investigation, artifact).
    """
    investigation = Investigation(
        id=investigation_id,
        tenant_id=tenant_id,
        external_id=external_id,
        status=initial_status,
        subject=subject,
        sender=sender,
        verdict="inconclusive",
        risk_score=0.0,
        confidence=0.0,
        score_version=settings.SCORE_VERSION,
        request_id=request_id,
        queued_at=queued_at,
        summary="Deterministic analysis queued.",
    )
    db.add(investigation)

    artifact = EmailArtifact(
        tenant_id=tenant_id,
        investigation_id=investigation_id,
        filename=filename,
        file_path=file_path,
        file_size=file_size,
        mime_type="message/rfc822",
        sha256=sha256,
        plain_body=parsed.plain_body,
        html_body=parsed.html_body,
    )
    db.add(artifact)
    db.flush()

    sync_parsed_artifact_children(
        db,
        investigation=investigation,
        artifact=artifact,
        parsed=parsed,
        tenant_id=tenant_id,
        replace_existing=False,
    )
    run(parsed, investigation_id=investigation_id, db=db, tenant_id=tenant_id, progress_callback=progress_callback)
    record_investigation_outcome(investigation.status, investigation.verdict, source="sync")

    return investigation, artifact
