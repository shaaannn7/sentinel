"""Regression tests for P2-05: safe ML serialization, pinned hashes, signatures, and provenance logging."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from pathlib import Path

import numpy as np
import pytest

from app.core.config import settings


def test_refuses_pickle_joblib_artifacts(tmp_path):
    """BrainClassifier must refuse pickle/joblib files to prevent CWE-502 deserialization."""
    from app.brain.ml.classifier import BrainClassifier

    fake_joblib = tmp_path / "model.joblib"
    fake_joblib.write_bytes(b"not-a-skops-archive")
    digest = hashlib.sha256(fake_joblib.read_bytes()).hexdigest()
    (tmp_path / "model_meta.json").write_text(json.dumps({
        "model_sha256": digest,
        "n_features": 80,
        "feature_schema": "sentinel-80-v1",
    }))

    with pytest.raises(ValueError, match="pickle|joblib|skops"):
        BrainClassifier(model_path=fake_joblib)


def test_refuses_tampered_model_even_when_colocated_meta_is_updated(monkeypatch, tmp_path):
    """Updating both model file and co-located model_meta.json must still fail pinned hash check."""
    import skops.io as sio
    from sklearn.dummy import DummyClassifier
    from app.brain.ml.classifier import BrainClassifier

    clf = DummyClassifier(strategy="most_frequent")
    clf.fit(np.zeros((4, 80)), np.array([0, 1, 2, 3]))
    model_path = tmp_path / "model.skops"
    sio.dump(clf, model_path)
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()

    (tmp_path / "model_meta.json").write_text(json.dumps({
        "model_sha256": digest,
        "model_version": "test-v1",
        "n_features": 80,
        "feature_schema": "sentinel-80-v1",
    }))

    monkeypatch.setattr(settings, "ML_MODEL_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="pinned|integrity"):
        BrainClassifier(model_path=model_path)


def test_hmac_signature_verification_required_when_signing_key_set(monkeypatch, tmp_path):
    """When ML_MODEL_SIGNING_KEY is configured, unsigned or forged artifacts are rejected and valid ones load."""
    import skops.io as sio
    from sklearn.dummy import DummyClassifier
    from app.brain.ml.classifier import BrainClassifier, build_signature_payload

    clf = DummyClassifier(strategy="most_frequent")
    clf.fit(np.zeros((4, 80)), np.array([0, 1, 2, 3]))
    model_path = tmp_path / "model.skops"
    sio.dump(clf, model_path)
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()

    signing_key = "test-hmac-signing-key-2026"
    monkeypatch.setattr(settings, "ML_MODEL_SIGNING_KEY", signing_key)
    monkeypatch.setattr(settings, "ML_MODEL_SHA256", digest)

    meta = {
        "model_sha256": digest,
        "model_version": "test-signed-v1",
        "n_features": 80,
        "feature_schema": "sentinel-80-v1",
        "sklearn_version": "1.9.1",
    }
    (tmp_path / "model_meta.json").write_text(json.dumps(meta))
    with pytest.raises(ValueError, match="signature"):
        BrainClassifier(model_path=model_path)

    payload = build_signature_payload(meta).encode("utf-8")
    meta["model_signature"] = hmac.new(signing_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    (tmp_path / "model_meta.json").write_text(json.dumps(meta))

    loaded = BrainClassifier(model_path=model_path)
    assert loaded.meta["model_version"] == "test-signed-v1"


def test_brain_analyse_logs_and_reports_model_version(caplog):
    """Brain.analyse logs model_version and model_sha256 and records them in report['ml']."""
    from app.brain.orchestrator import Brain
    from app.services.email_parser.parser import parse_email
    from app.services.scoring.engine import calculate

    parsed = parse_email(b"From: a@example.com\r\nSubject: Hi\r\n\r\nHello")
    score = calculate([], 0, parsed)
    with caplog.at_level(logging.INFO):
        res = Brain.analyse(parsed, score, investigation_id="inv-prov-1", persist_memory=False)

    assert "model_version" in res.report["ml"]
    assert "model_sha256" in res.report["ml"]
    assert any("model_version=" in rec.message and "model_sha256=" in rec.message for rec in caplog.records)


def test_bundled_manifest_pin_and_untrusted_type_allowlist(monkeypatch, tmp_path):
    """Bundled model matches manifest.py pin, and unexpected skops types are rejected."""
    import skops.io as sio
    from sklearn.dummy import DummyClassifier
    from app.brain.ml.classifier import MODEL_PATH, BrainClassifier
    from app.brain.ml.manifest import BUNDLED_MODEL_SHA256

    assert MODEL_PATH.suffix == ".skops"
    assert hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest() == BUNDLED_MODEL_SHA256

    clf = DummyClassifier(strategy="most_frequent")
    clf.fit(np.zeros((4, 80)), np.array([0, 1, 2, 3]))
    model_path = tmp_path / "model.skops"
    sio.dump(clf, model_path)
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    (tmp_path / "model_meta.json").write_text(json.dumps({
        "model_sha256": digest,
        "model_version": "test-type-guard",
        "n_features": 80,
        "feature_schema": "sentinel-80-v1",
    }))

    monkeypatch.setattr(settings, "ML_MODEL_SHA256", digest)
    monkeypatch.setattr(sio, "get_untrusted_types", lambda file: ["posix.system"])
    with pytest.raises(ValueError, match="unapproved types"):
        BrainClassifier(model_path=model_path)
