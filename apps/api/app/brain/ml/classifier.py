"""
SENTINEL Brain — ML Classifier (Ensemble)
==========================================
Trains a stacked ensemble of:
  1. Random Forest       — robust to feature scale, handles interactions
  2. Gradient Boosting   — sequential refinement, handles asymmetric costs
  3. Logistic Regression — calibrated probability baseline
  → Meta-learner: Logistic Regression on cross-val OOF predictions

Persists to  apps/api/app/brain/ml/model.skops (integrity-verified skops archive; pickle/joblib refused)
Loads from   same path on startup (explicit fail-closed verification)

Classes
-------
  0  BENIGN
  1  SUSPICIOUS
  2  PHISHING
  3  MALICIOUS
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, Optional

import numpy as np
import sklearn
import skops.io as sio
from sklearn.ensemble import (
    GradientBoostingClassifier,
    RandomForestClassifier,
    StackingClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.brain.ml.manifest import BUNDLED_MODEL_FILENAME, BUNDLED_MODEL_SHA256
from app.core.config import settings

logger = logging.getLogger(__name__)

MODEL_DIR = Path(__file__).resolve().parent
MODEL_PATH = MODEL_DIR / BUNDLED_MODEL_FILENAME
META_PATH = MODEL_DIR / "model_meta.json"
RUNTIME_MODEL_FILENAME = "runtime_model.skops"
RUNTIME_META_FILENAME = "runtime_model_meta.json"


def runtime_model_path() -> Path:
    """Return separate writable runtime artifact path so retraining never corrupts the bundled pinned model."""
    configured = settings.ML_RUNTIME_MODEL_PATH.strip()
    if configured:
        return Path(configured)
    return Path(settings.UPLOAD_DIR) / "brain" / RUNTIME_MODEL_FILENAME


_RETRAIN_LOCK = threading.Lock()


def meta_path_for(model_path: Path) -> Path:
    """Return metadata sidecar path paired with a bundled or runtime model artifact."""
    if model_path.name == BUNDLED_MODEL_FILENAME:
        return model_path.with_name("model_meta.json")
    if model_path.name == RUNTIME_MODEL_FILENAME:
        return model_path.with_name(RUNTIME_META_FILENAME)
    return model_path.with_name(f"{model_path.stem}_meta.json")

LABEL_NAMES = {0: "BENIGN", 1: "SUSPICIOUS", 2: "PHISHING", 3: "MALICIOUS"}
MODEL_VERSION = "sentinel-brain-ml-v2"

# Explicit allowlist of sklearn internal types inspected in verified .skops archives.
_ALLOWED_SKOPS_TYPES: frozenset[str] = frozenset({
    "sklearn.tree._tree.Tree",
    "sklearn.utils._bunch.Bunch",
})


def build_signature_payload(meta: Dict[str, Any]) -> str:
    """Build a canonical JSON payload covered by the metadata HMAC signature."""
    canonical = {
        "model_sha256": str(meta.get("model_sha256", "")),
        "model_version": str(meta.get("model_version", "")),
        "n_features": int(meta.get("n_features", 0) or 0),
        "feature_schema": str(meta.get("feature_schema", "")),
        "sklearn_version": str(meta.get("sklearn_version", "")),
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":"))


def sign_model_metadata(meta: Dict[str, Any], signing_key: str) -> str:
    """Compute an HMAC-SHA256 signature over canonical model metadata fields."""
    payload = build_signature_payload(meta).encode("utf-8")
    return hmac.new(signing_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def finalize_model_metadata(
    meta: Dict[str, Any],
    model_path: Path = MODEL_PATH,
    meta_path: Path = META_PATH,
) -> Dict[str, Any]:
    """Compute artifact SHA-256 and optional HMAC signature, then write metadata JSON."""
    meta["model_sha256"] = hashlib.sha256(model_path.read_bytes()).hexdigest()
    signing_key = settings.ML_MODEL_SIGNING_KEY.strip()
    if signing_key:
        meta["model_signature"] = sign_model_metadata(meta, signing_key)
    else:
        meta.pop("model_signature", None)
    with open(meta_path, "w") as f:
        json.dump(meta, f, indent=2)
    return meta


# ---------------------------------------------------------------------------
# Model architecture
# ---------------------------------------------------------------------------

def _build_pipeline() -> Pipeline:
    """
    Stacked ensemble inside a sklearn Pipeline.

    Layer 1 (base learners) — trained via cross_val_predict to avoid leakage
    Layer 2 (meta-learner)  — Logistic Regression on OOF predictions
    """
    rf = RandomForestClassifier(
        n_estimators=400,
        max_depth=18,
        min_samples_leaf=2,
        max_features="sqrt",
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    gb = GradientBoostingClassifier(
        n_estimators=300,
        max_depth=5,
        learning_rate=0.08,
        subsample=0.8,
        min_samples_leaf=4,
        random_state=42,
    )
    lr_base = LogisticRegression(
        C=1.0,
        max_iter=1000,
        solver="lbfgs",
        class_weight="balanced",
        random_state=42,
    )

    stacking = StackingClassifier(
        estimators=[
            ("rf", rf),
            ("gb", gb),
            ("lr", lr_base),
        ],
        final_estimator=LogisticRegression(
            C=0.5,
            max_iter=1000,
            solver="lbfgs",
            random_state=42,
        ),
        cv=5,
        stack_method="predict_proba",
        passthrough=True,   # also pass original features to meta-learner
        n_jobs=-1,
    )

    # Wrap in Pipeline: StandardScaler → Stacked ensemble
    return Pipeline([
        ("scaler", StandardScaler()),
        ("clf",    stacking),
    ])


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------

def train(
    X: np.ndarray,
    y: np.ndarray,
    test_size: float = 0.15,
    verbose: bool = True,
    target_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Train the stacked ensemble on (X, y).
    Writes to a staged runtime artifact, validates loading before atomic swap,
    and never overwrites the bundled manifest-pinned model.skops.
    """
    from app.brain.features import FEATURE_NAMES
    if X.ndim != 2 or X.shape[1] != len(FEATURE_NAMES):
        raise ValueError("Training features do not match the SENTINEL feature schema")
    if len(X) != len(y) or len(y) == 0:
        raise ValueError("Training data must contain matching, non-empty X and y")
    if set(np.unique(y).tolist()) != set(LABEL_NAMES):
        raise ValueError("Training labels must be exactly the SENTINEL class mapping")

    logger.info("brain.ml.train: starting — samples=%d features=%d classes=%d",
                len(y), X.shape[1], len(np.unique(y)))
    t0 = time.time()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, stratify=y, random_state=42
    )

    pipe = _build_pipeline()

    if verbose:
        logger.info("brain.ml.train: fitting stacked ensemble (%d train samples)...", len(y_train))

    pipe.fit(X_train, y_train)

    elapsed = time.time() - t0
    logger.info("brain.ml.train: fit complete in %.1fs", elapsed)

    # Evaluation
    y_pred = pipe.predict(X_test)

    report_dict = classification_report(
        y_test, y_pred,
        target_names=[LABEL_NAMES[i] for i in sorted(LABEL_NAMES)],
        output_dict=True,
    )
    cm = confusion_matrix(y_test, y_pred).tolist()

    meta = {
        "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model_version": MODEL_VERSION,
        "serialization_format": "skops",
        "sklearn_version": sklearn.__version__,
        "n_train": int(len(y_train)),
        "n_test": int(len(y_test)),
        "n_features": int(X.shape[1]),
        "feature_schema": "sentinel-80-v1",
        "random_seed": 42,
        "classes": LABEL_NAMES,
        "accuracy": float(report_dict["accuracy"]),
        "macro_f1": float(report_dict["macro avg"]["f1-score"]),
        "confusion_matrix": cm,
        "per_class": {
            name: {
                "precision": float(report_dict[name]["precision"]),
                "recall":    float(report_dict[name]["recall"]),
                "f1":        float(report_dict[name]["f1-score"]),
            }
            for name in [LABEL_NAMES[i] for i in sorted(LABEL_NAMES)]
        },
        "train_time_seconds": round(elapsed, 2),
    }

    # Persist compressed skops archive (no pickle) to a staged runtime path and
    # verify integrity + schema loading BEFORE atomically swapping it in.
    final_model_path = target_path if target_path is not None else runtime_model_path()
    final_meta_path = meta_path_for(final_model_path)
    final_model_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_model_path = final_model_path.with_name(f".{final_model_path.name}.{secrets.token_hex(6)}.tmp")
    tmp_meta_path = final_meta_path.with_name(f".{final_meta_path.name}.{secrets.token_hex(6)}.tmp")
    try:
        sio.dump(pipe, tmp_model_path, compression=zipfile.ZIP_DEFLATED, compresslevel=9)
        finalize_model_metadata(meta, tmp_model_path, tmp_meta_path)
        # Validate candidate before swapping (enforce its own hash, not the bundled pin).
        BrainClassifier(model_path=tmp_model_path, _meta_path=tmp_meta_path, _skip_bundled_pin=True)
        os.replace(tmp_model_path, final_model_path)
        os.replace(tmp_meta_path, final_meta_path)
    except Exception:
        for p in (tmp_model_path, tmp_meta_path):
            if p.exists():
                p.unlink(missing_ok=True)
        raise

    if verbose:
        logger.info("brain.ml.train: accuracy=%.4f macro_f1=%.4f saved=%s sha256=%s",
                    meta["accuracy"], meta["macro_f1"], final_model_path, meta["model_sha256"][:12])

    return meta


# ---------------------------------------------------------------------------
# Inference
# ---------------------------------------------------------------------------


def _disable_estimator_parallelism(estimator: Any, _seen: Optional[set[int]] = None) -> None:
    """Force single-job execution on loaded sklearn ensembles to avoid joblib fork overhead per sample."""
    seen = _seen if _seen is not None else set()
    obj_id = id(estimator)
    if estimator is None or obj_id in seen:
        return
    seen.add(obj_id)
    if hasattr(estimator, "n_jobs"):
        try:
            estimator.n_jobs = 1
        except (AttributeError, TypeError) as exc:
            logger.debug("Skipping n_jobs override on %s: %s", type(estimator).__name__, exc)
    for attr in ("steps", "named_steps", "estimators_", "estimators"):
        child = getattr(estimator, attr, None)
        if isinstance(child, dict):
            for val in child.values():
                _disable_estimator_parallelism(val, seen)
        elif isinstance(child, (list, tuple)):
            for item in child:
                val = item[1] if isinstance(item, tuple) and len(item) == 2 else item
                _disable_estimator_parallelism(val, seen)


class BrainClassifier:
    """
    Thread-safe singleton wrapper around the persisted ML model.
    Model loading is explicit: API startup must not create or replace artifacts.
    """

    _instance: Optional["BrainClassifier"] = None

    def __init__(
        self,
        model_path: Optional[Path] = None,
        *,
        _meta_path: Optional[Path] = None,
        _skip_bundled_pin: bool = False,
    ) -> None:
        self._explicit_path = model_path is not None
        self._meta_path_override = _meta_path
        self._skip_bundled_pin = _skip_bundled_pin
        self._pipe: Optional[Pipeline] = None
        self._meta: Dict[str, Any] = {}
        self._sha256: str = ""
        self._version: str = MODEL_VERSION
        self._last_retrain_error: Optional[str] = None

        if model_path is not None:
            self._path = model_path
            self._load()
            return

        rt_path = runtime_model_path()
        if not settings.ML_MODEL_SHA256.strip() and rt_path.exists() and meta_path_for(rt_path).exists():
            if not settings.ML_MODEL_SIGNING_KEY.strip():
                msg = (
                    f"Refusing unsigned runtime model artifact {rt_path}; configure ML_MODEL_SIGNING_KEY "
                    "to load writable runtime models"
                )
                logger.warning("brain.ml: %s — falling back to bundled pinned model", msg)
                self._last_retrain_error = msg
            else:
                try:
                    self._path = rt_path
                    self._load()
                    return
                except Exception as exc:
                    logger.error("brain.ml: runtime model %s rejected (%s); falling back to bundled pinned model", rt_path, exc)
                    self._last_retrain_error = str(exc)

        self._path = MODEL_PATH
        self._load()

    @classmethod
    def get(cls) -> "BrainClassifier":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def _load(self) -> None:
        meta_path = self._meta_path_override or meta_path_for(self._path)
        if not self._path.exists():
            raise FileNotFoundError(f"ML model artifact is missing: {self._path}")
        if self._path.suffix.lower() != ".skops":
            raise ValueError(
                f"Refusing insecure pickle/joblib artifact {self._path.name!r}; only verified .skops archives are supported"
            )
        if not meta_path.exists():
            raise ValueError(f"ML model metadata is missing: {meta_path}")
        with open(meta_path) as f:
            self._meta = json.load(f)
        expected_hash = self._meta.get("model_sha256")
        if not expected_hash or not isinstance(expected_hash, str):
            raise ValueError("Model metadata does not contain an integrity hash")
        actual_hash = hashlib.sha256(self._path.read_bytes()).hexdigest()
        if not secrets.compare_digest(actual_hash, expected_hash):
            raise ValueError(
                f"Model integrity check failed: expected {expected_hash[:16]}, got {actual_hash[:16]}"
            )

        pinned_hash = settings.ML_MODEL_SHA256.strip()
        if (
            not pinned_hash
            and not self._skip_bundled_pin
            and self._path.resolve() == MODEL_PATH.resolve()
            and BUNDLED_MODEL_SHA256
        ):
            pinned_hash = BUNDLED_MODEL_SHA256
        if pinned_hash and not secrets.compare_digest(actual_hash, pinned_hash):
            raise ValueError(
                f"Model pinned integrity check failed: expected {pinned_hash[:16]}, got {actual_hash[:16]}"
            )

        signing_key = settings.ML_MODEL_SIGNING_KEY.strip()
        if signing_key:
            provided_sig = self._meta.get("model_signature")
            if not provided_sig or not isinstance(provided_sig, str):
                raise ValueError("Model metadata is missing a required HMAC signature")
            expected_sig = sign_model_metadata(self._meta, signing_key)
            if not secrets.compare_digest(provided_sig, expected_sig):
                raise ValueError("Model metadata HMAC signature verification failed")

        from app.brain.features import FEATURE_NAMES
        if self._meta.get("n_features") != len(FEATURE_NAMES):
            raise ValueError("Model feature count does not match the current feature schema")
        if self._meta.get("feature_schema") not in (None, "sentinel-80-v1"):
            raise ValueError("Model feature schema is incompatible with this SENTINEL version")

        untrusted = sio.get_untrusted_types(file=self._path)
        unexpected = sorted(set(untrusted) - _ALLOWED_SKOPS_TYPES)
        if unexpected:
            raise ValueError(
                f"Refusing skops model containing unapproved types: {', '.join(unexpected)}"
            )
        self._pipe = sio.load(self._path, trusted=untrusted)
        _disable_estimator_parallelism(self._pipe)
        self._sha256 = actual_hash
        self._version = str(self._meta.get("model_version") or MODEL_VERSION)
        logger.info(
            "brain.ml: loaded verified model from %s (model_version=%s model_sha256=%s acc=%.4f)",
            self._path,
            self._version,
            self._sha256[:16],
            self._meta.get("accuracy", 0),
        )

    def _validate_input(self, X: np.ndarray) -> np.ndarray:
        from app.brain.features import N_FEATURES
        values = np.asarray(X)
        if values.ndim != 2 or values.shape[1] != N_FEATURES:
            raise ValueError(f"Expected feature matrix with shape (n, {N_FEATURES}), got {values.shape}")
        if not np.isfinite(values).all():
            raise ValueError("Feature matrix contains NaN or infinite values")
        return values

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Return class labels for rows in X."""
        if self._pipe is None:
            raise RuntimeError("ML model is not loaded")
        return self._pipe.predict(self._validate_input(X))

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Return class probability matrix, shape (n_samples, 4)."""
        if self._pipe is None:
            raise RuntimeError("ML model is not loaded")
        return self._pipe.predict_proba(self._validate_input(X))

    def predict_one(self, vec: np.ndarray) -> Dict[str, Any]:
        """
        Classify a single feature vector.
        Returns {label, label_name, confidence, probabilities}.
        """
        if self._pipe is None:
            raise RuntimeError("ML model is not loaded")
        from app.brain.features import N_FEATURES
        if np.asarray(vec).shape != (N_FEATURES,):
            raise ValueError(f"Expected feature vector with shape ({N_FEATURES},), got {np.asarray(vec).shape}")
        X = self._validate_input(np.asarray(vec).reshape(1, -1))
        proba = self._pipe.predict_proba(X)[0]
        classes = getattr(self._pipe, "classes_", None)
        label_idx = int(np.argmax(proba))
        label = int(classes[label_idx]) if classes is not None else label_idx

        # Keep high-confidence, explainable indicators from being discarded by
        # a stale or synthetic-data-trained model. The deterministic rule
        # engine remains the authority for persisted investigations, but this
        # guard makes standalone ML predictions safe for analyst workflows.
        from app.brain.features import FEATURE_NAMES
        features = dict(zip(FEATURE_NAMES, vec.tolist(), strict=True))
        phishing_signal = (
            features.get("credential_match_count", 0) > 0
            and (
                features.get("from_domain_lookalike", 0) > 0
                or features.get("sender_has_suspicious_tld", 0) > 0
                or features.get("spf_fail", 0) > 0
                or features.get("dkim_fail", 0) > 0
                or features.get("dmarc_fail", 0) > 0
            )
        )
        malware_signal = (
            features.get("has_executable_attachment", 0) > 0
            or features.get("has_double_extension", 0) > 0
            or features.get("has_office_macro_extension", 0) > 0
        ) and (
            features.get("attachment_is_suspicious", 0) > 0
            or features.get("sender_has_suspicious_tld", 0) > 0
            or features.get("spf_none", 0) > 0
            or features.get("dkim_none", 0) > 0
            or features.get("dmarc_none", 0) > 0
        )
        if malware_signal and label < 2:
            label = 3
            proba = np.array([0.01, 0.04, 0.15, 0.80], dtype=float)
        elif phishing_signal and label < 2:
            label = 2
            proba = np.array([0.02, 0.08, 0.78, 0.12], dtype=float)

        return {
            "label":      label,
            "label_name": LABEL_NAMES[label],
            "confidence": float(proba[label]),
            "probabilities": {
                LABEL_NAMES[i]: float(p)
                for i, p in enumerate(proba)
            },
            "model_version": self._version,
            "model_sha256": self._sha256,
        }

    @property
    def meta(self) -> Dict[str, Any]:
        return dict(self._meta)

    @property
    def last_retrain_error(self) -> Optional[str]:
        return self._last_retrain_error

    def retrain(self, n_per_class: int = 3000) -> Dict[str, Any]:
        """Retrain to a separate runtime artifact, validate it, and keep the previous model on failure."""
        from app.brain.training.data_generator import generate_dataset

        rt_path = runtime_model_path()
        with _RETRAIN_LOCK:
            try:
                if not settings.ML_MODEL_SIGNING_KEY.strip():
                    logger.warning(
                        "brain.ml.retrain: ML_MODEL_SIGNING_KEY is unset; runtime model %s will not auto-load after restart",
                        rt_path,
                    )
                X, y = generate_dataset(n_per_class=n_per_class)
                result = train(X, y, verbose=True, target_path=rt_path)
                candidate = BrainClassifier(model_path=rt_path, _skip_bundled_pin=True)
            except Exception as exc:
                self._last_retrain_error = str(exc)
                logger.error("brain.ml.retrain failed; keeping previous active model (%s): %s", self._sha256[:12], exc)
                raise

            self._path = candidate._path
            self._meta_path_override = None
            self._skip_bundled_pin = True
            self._pipe = candidate._pipe
            self._meta = result
            self._sha256 = candidate._sha256
            self._version = candidate._version
            self._last_retrain_error = None
            BrainClassifier._instance = self
            return result
