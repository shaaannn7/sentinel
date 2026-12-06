"""Metrics, confidence intervals, baselines, confusion matrices, and category evaluation."""

from __future__ import annotations

import math
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_fscore_support
from sklearn.pipeline import Pipeline

from app.brain.features import extract as extract_brain_features
from app.brain.ml.classifier import LABEL_NAMES, BrainClassifier
from app.brain.orchestrator import Brain
from app.eval.schema import EvalSample
from app.services.analysis.orchestrator import run as run_deterministic
from app.services.email_parser.body import strip_html
from app.services.email_parser.parser import parse_email


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute exact 95% Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)


def _binary_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    tp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 1 and yp == 0)
    tn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == 0 and yp == 0)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "precision_ci95": list(wilson_ci(tp, tp + fp)),
        "recall_ci95": list(wilson_ci(tp, tp + fn)),
        "fpr_ci95": list(wilson_ci(fp, fp + tn)),
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }


def _sample_plain_for_tfidf(sample: EvalSample) -> str:
    parsed = parse_email(sample.raw_eml)
    body = parsed.plain_body or strip_html(parsed.html_body or "")
    attachments = " ".join(att.filename for att in parsed.attachments)
    return f"from:{parsed.from_addr or ''} reply:{parsed.reply_to or ''} subj:{parsed.subject or ''} {attachments} {body}"


def evaluate_splits(
    train_samples: list[EvalSample],
    eval_samples: list[EvalSample],
    *,
    operating_thresholds: tuple[float, ...] = (25.0, 40.0, 55.0, 70.0),
) -> dict[str, Any]:
    """Run deterministic, ML-only, open baseline, and combined pipeline evaluation."""
    # 1. Fit open baseline (TF-IDF + LogisticRegression strictly on train_samples)
    train_texts = [_sample_plain_for_tfidf(s) for s in train_samples]
    train_binary = [1 if s.is_threat else 0 for s in train_samples]
    baseline_pipe = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=3000, sublinear_tf=True)),
        ("clf", LogisticRegression(max_iter=500, random_state=42)),
    ])
    baseline_pipe.fit(train_texts, train_binary)
    eval_texts = [_sample_plain_for_tfidf(s) for s in eval_samples]
    baseline_preds = [int(p) for p in baseline_pipe.predict(eval_texts)]

    # 2. Evaluate SENTINEL layers cleanly sample-by-sample
    clf = BrainClassifier.get()
    y_true_bin: list[int] = []
    det_preds: list[int] = []
    det_scores: list[float] = []
    det_verdicts: list[str] = []
    ml_preds: list[int] = []
    combined_preds: list[int] = []
    per_sample_records: list[dict[str, Any]] = []

    for idx, sample in enumerate(eval_samples):
        parsed = parse_email(sample.raw_eml)
        analysis = run_deterministic(parsed, investigation_id=sample.sample_id)
        score_obj = analysis["score"]
        det_score = float(score_obj.score)
        det_verdict = str(score_obj.verdict).upper()
        det_is_flagged = 1 if det_verdict in {"MALICIOUS", "PHISHING", "SUSPICIOUS"} else 0

        vec = extract_brain_features(parsed)
        ml_out = clf.predict_one(vec)
        ml_verdict = str(ml_out.get("label_name") or LABEL_NAMES.get(int(ml_out.get("label", 0)), "BENIGN")).upper()
        ml_is_flagged = 1 if ml_verdict in {"MALICIOUS", "PHISHING", "SUSPICIOUS"} else 0

        brain_res = analysis.get("brain_result")
        if brain_res is None:
            brain_res = Brain.analyse(parsed, score_obj, investigation_id=sample.sample_id, persist_memory=False)
        comb_verdict = str(brain_res.verdict).upper()
        comb_is_flagged = 1 if comb_verdict in {"MALICIOUS", "PHISHING", "SUSPICIOUS"} else 0

        yt = 1 if sample.is_threat else 0
        y_true_bin.append(yt)
        det_preds.append(det_is_flagged)
        det_scores.append(det_score)
        det_verdicts.append(det_verdict)
        ml_preds.append(ml_is_flagged)
        combined_preds.append(comb_is_flagged)

        rule_ids = sorted(
            {
                str(f.evidence[0].metadata.get("rule_id") or "")
                for f in analysis["findings"]
                if f.evidence and isinstance(f.evidence[0].metadata, dict) and f.evidence[0].metadata.get("rule_id")
            }
        )
        per_sample_records.append(
            {
                "sample_id": sample.sample_id,
                "label": sample.label,
                "category_tags": list(sample.category_tags),
                "is_threat": yt == 1,
                "det_score": det_score,
                "det_verdict": det_verdict,
                "det_flagged": det_is_flagged == 1,
                "ml_verdict": ml_verdict,
                "ml_flagged": ml_is_flagged == 1,
                "combined_verdict": comb_verdict,
                "combined_flagged": comb_is_flagged == 1,
                "baseline_flagged": baseline_preds[idx] == 1,
                "rule_ids": rule_ids,
            }
        )

    # 3. Fixed score operating points on deterministic risk_score
    operating_points: dict[str, Any] = {}
    for thresh in operating_thresholds:
        thresh_preds = [1 if s >= thresh else 0 for s in det_scores]
        operating_points[f"score>={int(thresh)}"] = _binary_metrics(y_true_bin, thresh_preds)

    # 4. Category tag breakdown
    by_tag: dict[str, dict[str, Any]] = {}
    all_tags = sorted({tag for s in eval_samples for tag in s.category_tags})
    for tag in all_tags:
        tagged = [r for r in per_sample_records if tag in r["category_tags"]]
        yt_tag = [1 if r["is_threat"] else 0 for r in tagged]
        det_tag = [1 if r["det_flagged"] else 0 for r in tagged]
        ml_tag = [1 if r["ml_flagged"] else 0 for r in tagged]
        comb_tag = [1 if r["combined_flagged"] else 0 for r in tagged]
        by_tag[tag] = {
            "count": len(tagged),
            "threats": sum(yt_tag),
            "avg_det_score": round(float(np.mean([r["det_score"] for r in tagged])), 1),
            "deterministic": _binary_metrics(yt_tag, det_tag),
            "ml_only": _binary_metrics(yt_tag, ml_tag),
            "combined": _binary_metrics(yt_tag, comb_tag),
        }

    # 5. Per-label class detection stats (precision/recall/f1 on 4-class threat level if needed)
    prf = precision_recall_fscore_support(y_true_bin, det_preds, labels=[0, 1], zero_division=0)
    return {
        "sample_count": len(eval_samples),
        "threat_count": sum(y_true_bin),
        "non_threat_count": len(y_true_bin) - sum(y_true_bin),
        "layers": {
            "deterministic_only": _binary_metrics(y_true_bin, det_preds),
            "ml_only": _binary_metrics(y_true_bin, ml_preds),
            "combined_pipeline": _binary_metrics(y_true_bin, combined_preds),
            "open_baseline_tfidf_logreg": _binary_metrics(y_true_bin, baseline_preds),
        },
        "operating_points": operating_points,
        "by_category": by_tag,
        "det_binary_support": [int(v) for v in prf[3]],
        "records": per_sample_records,
    }
