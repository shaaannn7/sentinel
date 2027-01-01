"""
SENTINEL — Brain API Endpoints
===============================
Exposes REST endpoints for the Sentinel Brain v2:
  • GET  /api/v1/brain/status    — model accuracy, F1, training samples, memory stats
  • GET  /api/v1/brain/explain/{id} — explain why an investigation received its verdict
  • POST /api/v1/brain/retrain   — trigger asynchronous model retraining
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Request
from sqlalchemy.orm import Session

from app.brain.ensemble.engine import W_MEMORY, W_ML, W_RULE
from app.brain.explainer import explain
from app.brain.orchestrator import Brain
from app.core.auth import AuthUser
from app.core.config import settings
from app.core.limiter import limiter
from app.core.permissions import require_permission
from app.db.session import get_db
from app.eval.drift import compute_drift_report
from app.services.audit import record_audit_log
from app.services.email_parser.parser import parse_email
from app.api.routes.investigations import get_investigation_or_404

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1/brain",
    tags=["brain"],
)


@router.get("/status")
def get_brain_status(user: AuthUser = Depends(require_permission("brain:read"))) -> Dict[str, Any]:
    """Return model performance metrics, ensemble weights, and threat memory stats."""
    from app.brain.ml.classifier import BrainClassifier
    from app.brain.memory.store import MemoryStore

    try:
        clf = BrainClassifier.get()
        meta = clf.meta or {}
        model_loaded = clf._pipe is not None
        model_error = clf.last_retrain_error
    except Exception as exc:
        logger.error("brain_status_model_unavailable: %s", exc)
        clf = None
        meta = {}
        model_loaded = False
        model_error = "model unavailable; inspect server logs"

    memory = MemoryStore.get(tenant_id=user.tenant_id)
    mem_stats = memory.stats()

    return {
        "version": "2.0",
        "status": "experimental",
        "experimental_notice": (
            "Experimental synthetic-trained advisory model; deterministic rules remain "
            "authoritative until validated on real mail against a TF-IDF baseline."
        ),
        "architecture": "Stacked Ensemble (RandomForest + GradientBoosting + LogisticRegression)",
        "model_loaded": model_loaded,
        "model_error": model_error,
        "metrics": {
            "accuracy": meta.get("accuracy"),
            "macro_f1": meta.get("macro_f1"),
            "n_train": meta.get("n_train", 0),
            "n_test": meta.get("n_test", 0),
            "n_features": meta.get("n_features", 80),
            "trained_at": meta.get("trained_at", ""),
            "per_class": meta.get("per_class", {}),
        },
        "ensemble_weights": {
            "ml_classifier": W_ML,
            "deterministic_rules": W_RULE,
            "threat_memory": W_MEMORY,
        },
        "thresholds": {
            "malicious": 0.70,
            "phishing": 0.55,
            "suspicious": 0.35,
            "benign": 0.0,
        },
        "memory": mem_stats,
    }


@router.get("/drift")
def get_brain_drift(
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("brain:read")),
) -> Dict[str, Any]:
    """Return tenant-scoped score distribution drift and analyst feedback disagreement alerts."""
    return compute_drift_report(db, user.tenant_id)


@router.get("/explain/{investigation_id}")
def explain_investigation(
    investigation_id: str,
    top_n: int = 10,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("brain:read")),
) -> Dict[str, Any]:
    """Explain why the brain gave a specific verdict to an investigation."""
    from app import main as app_main

    inv = get_investigation_or_404(db, investigation_id, tenant_id=user.tenant_id)

    # Resolve stored artifact path safely
    artifact_path = None
    if inv.artifacts:
        stored_path = inv.artifacts[0].file_path
        if stored_path:
            candidate = Path(stored_path).resolve()
            upload_root = Path(getattr(getattr(app_main, "storage", None), "upload_dir", settings.UPLOAD_DIR)).resolve()
            try:
                if os.path.commonpath((str(candidate), str(upload_root))) == str(upload_root) and candidate.is_file():
                    artifact_path = candidate
            except ValueError:
                artifact_path = None

    if not artifact_path:
        candidate = (Path("artifacts") / f"{inv.id}.eml").resolve()
        if candidate.is_file():
            artifact_path = candidate

    if not artifact_path or not artifact_path.exists():
        raise HTTPException(status_code=404, detail="Email artifact bytes not available for explanation")

    try:
        raw_bytes = artifact_path.read_bytes()
        parsed = parse_email(raw_bytes, max_mime_depth=settings.MAX_MIME_DEPTH)
        report = explain(parsed, investigation_id=inv.id, top_n=top_n)

        return {
            "investigation_id": inv.id,
            "verdict": report.verdict,
            "risk_score": report.risk_score,
            "confidence": report.confidence,
            "ml_label": report.ml_label,
            "ml_confidence": report.ml_confidence,
            "narrative": report.narrative,
            "top_features": [
                {
                    "name": f.name,
                    "value": f.value,
                    "importance": f.importance,
                    "direction": f.direction,
                    "description": f.description,
                }
                for f in report.top_features
            ],
            "top_rules": [
                {
                    "rule_id": r.rule_id,
                    "signal_type": r.signal_type,
                    "severity": r.severity,
                    "points": r.points,
                    "description": r.description,
                }
                for r in report.top_rules
            ],
            "raw_proba": report.raw_proba,
        }
    except Exception as exc:
        logger.exception("investigation_explanation_failed investigation_id=%s", investigation_id)
        raise HTTPException(
            status_code=500,
            detail="Unable to generate the investigation explanation",
        ) from exc


@router.post("/retrain")
@limiter.limit(settings.RATE_LIMIT_EXPENSIVE)
def trigger_retrain(
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: AuthUser = Depends(require_permission("brain:retrain")),
) -> Dict[str, Any]:
    """Trigger background model retraining on real + synthetic data."""
    from app.core.logging import reset_request_id, set_request_id

    req_id = getattr(request.state, "request_id", None)
    record_audit_log(
        db,
        tenant_id=user.tenant_id,
        action="brain.retrain.queued",
        resource_type="brain_model",
        resource_id="ensemble",
        actor=user,
        request=request,
        details={"triggered_by": user.role},
    )
    db.commit()

    def _do_retrain():
        token = set_request_id(req_id)
        try:
            logger.info("Background brain retraining initiated (request_id=%s)...", req_id)
            Brain.retrain()
            logger.info("Background brain retraining complete (request_id=%s).", req_id)
        except Exception as e:
            logger.error("Background retrain failed (request_id=%s): %s", req_id, e)
        finally:
            reset_request_id(token)

    background_tasks.add_task(_do_retrain)
    return {
        "status": "queued",
        "message": "Brain retraining started in background.",
        "request_id": req_id,
    }
