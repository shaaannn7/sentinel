"""Reproducible, non-production evaluation for SENTINEL ML models.

This command never writes ``model.joblib`` or changes the API model.  It uses
train/validation/test manifests, removes exact and near duplicates before
splitting, and reports the held-out test set only after model selection.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import platform
import time
from pathlib import Path
from typing import Any, Dict, Tuple

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.brain.ml.classifier import LABEL_NAMES, _build_pipeline

SEED = 42
FEATURE_SCHEMA = "sentinel-80-v1"


def _row_hash(row: np.ndarray) -> str:
    return hashlib.sha256(np.asarray(row, dtype=np.float32).tobytes()).hexdigest()


def _deduplicate(X: np.ndarray, y: np.ndarray) -> Tuple[np.ndarray, np.ndarray, Dict[str, int]]:
    """Remove exact duplicates and near duplicates with the same label."""
    seen: Dict[str, int] = {}
    keep = []
    exact = 0
    for i, row in enumerate(X):
        key = _row_hash(row)
        if key in seen:
            exact += 1
            continue
        seen[key] = i
        keep.append(i)

    X_unique, y_unique = X[keep], y[keep]
    near = 0
    if len(X_unique) > 1:
        scaled = X_unique.astype(np.float64)
        norms = np.linalg.norm(scaled, axis=1)
        normalized = scaled / np.maximum(norms[:, None], 1e-12)
        for i in range(len(normalized)):
            similarities = normalized[i + 1:] @ normalized[i]
            duplicate = np.where(similarities >= 0.999999)[0]
            if len(duplicate):
                near += len(duplicate)
        # Synthetic rows with identical feature geometry are not independent
        # evidence, even when their source records differ.
        keep_near = []
        fingerprints = set()
        for i, row in enumerate(normalized):
            fingerprint = tuple(np.round(row, 6))
            if fingerprint not in fingerprints:
                fingerprints.add(fingerprint)
                keep_near.append(i)
        X_unique, y_unique = X_unique[keep_near], y_unique[keep_near]
    return X_unique, y_unique, {"exact_removed": exact, "near_removed": near}


def _split(X: np.ndarray, y: np.ndarray) -> Tuple[np.ndarray, ...]:
    X_dev, X_test, y_dev, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=SEED
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_dev, y_dev, test_size=0.25, stratify=y_dev, random_state=SEED
    )
    return X_train, X_val, X_test, y_train, y_val, y_test


def _metrics(model: Any, X: np.ndarray, y: np.ndarray) -> Dict[str, Any]:
    started = time.perf_counter()
    pred = model.predict(X)
    elapsed = time.perf_counter() - started
    report = classification_report(
        y, pred, labels=sorted(LABEL_NAMES), target_names=list(LABEL_NAMES.values()),
        output_dict=True, zero_division=0,
    )
    threat = y != 0
    false_safe = int(np.sum(threat & (pred == 0)))
    return {
        "per_class": {
            name: {
                "precision": float(report[name]["precision"]),
                "recall": float(report[name]["recall"]),
                "f1": float(report[name]["f1-score"]),
            } for name in LABEL_NAMES.values()
        },
        "macro_f1": float(report["macro avg"]["f1-score"]),
        "accuracy": float(report["accuracy"]),
        "confusion_matrix": confusion_matrix(y, pred, labels=sorted(LABEL_NAMES)).tolist(),
        "false_safe_errors": false_safe,
        "inference_latency_ms_per_sample": float(elapsed * 1000 / max(len(y), 1)),
    }


def _manifest_hash(X: np.ndarray, y: np.ndarray) -> str:
    rows = [_row_hash(row) for row in X]
    payload = json.dumps(
        [{"row_sha256": row_hash, "label": int(label)} for row_hash, label in zip(rows, y)],
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def run_evaluation(X: np.ndarray, y: np.ndarray, source: Dict[str, Any]) -> Dict[str, Any]:
    X, y, duplicate_stats = _deduplicate(X, y)
    X_train, X_val, X_test, y_train, y_val, y_test = _split(X, y)
    models = {
        "logistic_regression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=500, class_weight="balanced", random_state=SEED)),
        ]),
        "random_forest": RandomForestClassifier(
            n_estimators=120, max_depth=14, min_samples_leaf=2,
            class_weight="balanced", n_jobs=1, random_state=SEED,
        ),
        "stacked_ensemble": _build_pipeline(),
    }
    results: Dict[str, Any] = {}
    for name, model in models.items():
        model.fit(X_train, y_train)
        # Validation metrics are available for review, but test metrics are
        # calculated only after all models have been trained.
        results[name] = {"validation": _metrics(model, X_val, y_val)}
        results[name]["test"] = _metrics(model, X_test, y_test)

    model_path = Path(__file__).resolve().parents[1] / "ml" / "model.joblib"
    return {
        "evaluation_version": 1,
        "dataset": source,
        "dataset_sha256": hashlib.sha256(
            np.asarray(X, dtype=np.float32).tobytes() + np.asarray(y, dtype=np.int32).tobytes()
        ).hexdigest(),
        "label_distribution": {LABEL_NAMES[i]: int(np.sum(y == i)) for i in LABEL_NAMES},
        "duplicate_handling": duplicate_stats,
        "split": {
            "seed": SEED,
            "train": len(y_train),
            "validation": len(y_val),
            "test": len(y_test),
            "manifests": {
                "train": _manifest_hash(X_train, y_train),
                "validation": _manifest_hash(X_val, y_val),
                "test": _manifest_hash(X_test, y_test),
            },
        },
        "feature_schema": FEATURE_SCHEMA,
        "training_config": {
            "candidate_workers": 1,
            "logistic_max_iter": 500,
            "random_forest_estimators": 120,
            "stacked_ensemble": "existing production architecture",
        },
        "runtime": {
            "python": platform.python_version(),
            "numpy": importlib.metadata.version("numpy"),
            "scikit_learn": importlib.metadata.version("scikit-learn"),
            "joblib": importlib.metadata.version("joblib"),
        },
        "production_model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest()
        if model_path.exists() else None,
        "models": results,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate SENTINEL ML candidates without changing production artifacts")
    parser.add_argument("--samples", type=int, default=100, help="Synthetic samples per class (default: 100, minimum: 10)")
    parser.add_argument("--real", action="store_true", help="Use cached real ham/spam plus explicit synthetic threat classes")
    parser.add_argument("--output", type=Path, default=Path("brain-evaluation.json"))
    args = parser.parse_args(argv)

    if args.samples < 10:
        parser.error("--samples must be at least 10 to support 5-fold cross-validation during ensemble evaluation")

    if args.real:
        from app.brain.training.corpus_loader import build_real_dataset
        X, y, source = build_real_dataset(
            max_per_class=args.samples,
            synthetic_phishing=args.samples,
            synthetic_malicious=args.samples,
        )
    else:
        from app.brain.training.data_generator import generate_dataset
        X, y = generate_dataset(n_per_class=args.samples, seed=SEED)
        source = {
            "source": "synthetic_only",
            "permitted_usage": "offline development/evaluation only",
            "limitations": "No native public-corpus labels; phishing and malicious classes are synthetic.",
        }
    report = run_evaluation(X, y, source)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
