"""Score distribution and analyst-feedback disagreement drift monitoring."""

from __future__ import annotations

from datetime import datetime, timezone
import math
from typing import Any

from sqlalchemy.orm import Session

from app.db.tenant import TenantRepository
from app.models.investigation import Investigation


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    idx = (len(sorted_vals) - 1) * pct
    low = math.floor(idx)
    high = math.ceil(idx)
    if low == high:
        return float(sorted_vals[low])
    return float(sorted_vals[low] + (sorted_vals[high] - sorted_vals[low]) * (idx - low))


def compute_drift_report(
    db: Session,
    tenant_id: str,
    *,
    limit: int = 200,
    min_score_samples: int = 8,
    score_shift_threshold: float = 15.0,
    min_feedback_samples: int = 5,
    disagreement_threshold: float = 0.25,
) -> dict[str, Any]:
    """Evaluate temporal score distribution shift and analyst feedback disagreement alerts."""
    repo = TenantRepository(db, tenant_id)
    invs = (
        repo.query_investigations()
        .filter(Investigation.status.in_(["completed", "partial"]))
        .order_by(Investigation.created_at.asc(), Investigation.id.asc())
        .limit(limit)
        .all()
    )
    scores = [float(inv.risk_score or 0.0) for inv in invs]
    sorted_scores = sorted(scores)
    mean_score = sum(scores) / len(scores) if scores else 0.0
    variance = (
        sum((s - mean_score) ** 2 for s in scores) / len(scores) if scores else 0.0
    )

    alerts: list[dict[str, Any]] = []
    window_shift = 0.0
    if len(scores) >= min_score_samples:
        mid = len(scores) // 2
        older_mean = sum(scores[:mid]) / max(mid, 1)
        recent_mean = sum(scores[mid:]) / max(len(scores) - mid, 1)
        window_shift = abs(recent_mean - older_mean)
        if window_shift >= score_shift_threshold:
            alerts.append(
                {
                    "code": "SCORE_DISTRIBUTION_SHIFT",
                    "severity": "warning",
                    "message": (
                        f"Recent risk-score mean ({recent_mean:.1f}) shifted by {window_shift:.1f} points "
                        f"relative to earlier window ({older_mean:.1f})."
                    ),
                }
            )

    feedback_rows = repo.query_feedback().all()
    fp_count = sum(1 for f in feedback_rows if f.label == "false_positive")
    fn_count = sum(1 for f in feedback_rows if f.label == "false_negative")
    correct_count = sum(1 for f in feedback_rows if f.label == "correct")
    total_fb = len(feedback_rows)
    disagreement_rate = ((fp_count + fn_count) / total_fb) if total_fb else 0.0

    if total_fb >= min_feedback_samples and disagreement_rate >= disagreement_threshold:
        alerts.append(
            {
                "code": "FEEDBACK_DISAGREEMENT_DRIFT",
                "severity": "warning",
                "message": (
                    f"Analyst disagreement rate ({disagreement_rate:.1%} across {total_fb} labels) "
                    f"exceeds threshold ({disagreement_threshold:.0%})."
                ),
            }
        )

    return {
        "tenant_id": tenant_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "drift_detected": len(alerts) > 0,
        "alerts": alerts,
        "score_distribution": {
            "count": len(scores),
            "mean": round(mean_score, 2),
            "std": round(math.sqrt(variance), 2),
            "p50": round(_percentile(sorted_scores, 0.50), 2),
            "p90": round(_percentile(sorted_scores, 0.90), 2),
            "window_mean_shift": round(window_shift, 2),
            "needs_review_rate": round(
                sum(1 for inv in invs if str(inv.verdict).lower() in {"suspicious", "inconclusive"}) / len(invs),
                4,
            )
            if invs
            else 0.0,
        },
        "analyst_feedback": {
            "total": total_fb,
            "correct": correct_count,
            "false_positive": fp_count,
            "false_negative": fn_count,
            "disagreement_rate": round(disagreement_rate, 4),
        },
    }
