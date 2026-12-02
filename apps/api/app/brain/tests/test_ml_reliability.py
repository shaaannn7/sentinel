from __future__ import annotations

import json
import hashlib
from pathlib import Path

import numpy as np
import pytest


def test_generated_dataset_is_reproducible_and_schema_compatible():
    from app.brain.features import N_FEATURES
    from app.brain.training.data_generator import generate_dataset

    x1, y1 = generate_dataset(n_per_class=2, seed=7)
    x2, y2 = generate_dataset(n_per_class=2, seed=7)
    assert x1.shape == (8, N_FEATURES)
    assert np.array_equal(x1, x2)
    assert np.array_equal(y1, y2)
    assert set(y1.tolist()) == {0, 1, 2, 3}


def test_classifier_rejects_incompatible_feature_shape():
    from app.brain.ml.classifier import BrainClassifier

    classifier = BrainClassifier.get()
    with pytest.raises(ValueError, match="Expected feature matrix"):
        classifier.predict(np.zeros((1, 79), dtype=np.float32))


def test_training_rejects_empty_and_invalid_labels():
    from app.brain.features import N_FEATURES
    from app.brain.ml.classifier import train

    with pytest.raises(ValueError, match="non-empty"):
        train(np.zeros((0, N_FEATURES), dtype=np.float32), np.array([], dtype=np.int32), verbose=False)
    with pytest.raises(ValueError, match="exactly"):
        train(np.zeros((4, N_FEATURES), dtype=np.float32), np.array([0, 0, 1, 2]), verbose=False)


def test_missing_real_corpus_is_explicit(monkeypatch):
    from app.brain.training import corpus_loader

    monkeypatch.setattr(corpus_loader, "logger", corpus_loader.logger)
    monkeypatch.setattr(
        "app.brain.training.download_corpus.corpus_size",
        lambda: {"total": 0, "ham": 0, "spam": 0},
    )
    with pytest.raises(RuntimeError, match="real corpus unavailable"):
        corpus_loader.build_real_dataset(max_per_class=1, synthetic_phishing=1, synthetic_malicious=1)


def test_model_metadata_contains_integrity_and_schema():
    meta_path = Path(__file__).resolve().parents[1] / "ml" / "model_meta.json"
    meta = json.loads(meta_path.read_text())
    assert meta["n_features"] == 80
    assert meta["model_sha256"]


def test_missing_or_corrupt_artifact_does_not_trigger_training(tmp_path):
    from app.brain.ml.classifier import BrainClassifier

    missing = tmp_path / "missing.skops"
    with pytest.raises(FileNotFoundError, match="artifact is missing"):
        BrainClassifier(model_path=missing)

    legacy_joblib = tmp_path / "model.joblib"
    legacy_joblib.write_bytes(b"not-a-skops")
    with pytest.raises(ValueError, match="pickle|joblib|skops"):
        BrainClassifier(model_path=legacy_joblib)

    corrupt = tmp_path / "model.skops"
    corrupt.write_bytes(b"not-a-skops")
    meta = corrupt.with_name("model_meta.json")
    meta.write_text(json.dumps({
        "model_sha256": hashlib.sha256(corrupt.read_bytes()).hexdigest(),
        "n_features": 80,
        "feature_schema": "sentinel-80-v1",
    }))
    with pytest.raises(Exception):
        BrainClassifier(model_path=corrupt)
