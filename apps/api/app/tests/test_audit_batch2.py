"""Regression tests for Audit Batch 2 findings (#7, #8, #9, #10, #11, #12, #15, #16, #19, #20)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest
import skops.io as sio
from fastapi.testclient import TestClient
from sklearn.dummy import DummyClassifier
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.brain.memory.store import MemoryStore
from app.brain.ml.classifier import MODEL_PATH, BrainClassifier, finalize_model_metadata, meta_path_for
from app.core.auth import _authenticate_db_key, generate_api_key
from app.core.config import settings
from app.core.limiter import rate_limit_ip_key_func
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.api_key import ApiKeyRecord
from app.models.tenant import Organization
from app.services.analysis.models import EvidenceItem, FindingDraft
from app.services.analyzers.domains.analyzer import analyze as analyze_domains
from app.services.email_parser.models import Indicator, ParsedEmail
from app.services.email_parser.parser import parse_email
from app.services.scoring.engine import calculate


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def test_finding_7_retrain_uses_runtime_path_and_preserves_old_model_on_failure(monkeypatch, tmp_path: Path):
    """#7: Retrain writes to a separate runtime artifact and keeps the old model intact when validation fails."""
    bundled_before = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    rt_model = tmp_path / "brain" / "runtime_model.skops"
    monkeypatch.setattr(settings, "ML_RUNTIME_MODEL_PATH", str(rt_model))
    monkeypatch.setattr(settings, "ML_MODEL_SHA256", "")

    clf_orig = BrainClassifier(model_path=MODEL_PATH)
    orig_sha = clf_orig._sha256

    # Build a tiny valid skops model at runtime path.
    rt_model.parent.mkdir(parents=True, exist_ok=True)
    dummy = DummyClassifier(strategy="most_frequent")
    dummy.fit(np.zeros((4, 80)), np.array([0, 1, 2, 3]))
    sio.dump(dummy, rt_model)
    meta_dict = {
        "model_version": "runtime-test-v1",
        "n_features": 80,
        "feature_schema": "sentinel-80-v1",
    }
    monkeypatch.setattr(settings, "ML_MODEL_SIGNING_KEY", "")
    finalize_model_metadata(meta_dict, rt_model, meta_path_for(rt_model))
    unsigned_fallback = BrainClassifier()
    assert unsigned_fallback._sha256 == orig_sha
    assert unsigned_fallback.last_retrain_error and "ML_MODEL_SIGNING_KEY" in unsigned_fallback.last_retrain_error

    # With ML_MODEL_SIGNING_KEY set and runtime artifact signed, BrainClassifier prefers runtime model.
    monkeypatch.setattr(settings, "ML_MODEL_SIGNING_KEY", "test-runtime-signing-key-2026")
    signed_meta = finalize_model_metadata(dict(meta_dict), rt_model, meta_path_for(rt_model))
    rt_sha = signed_meta["model_sha256"]
    loaded_rt = BrainClassifier()
    assert loaded_rt._sha256 == rt_sha
    assert hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest() == bundled_before

    # Corrupt runtime model -> rejected; with ML_MODEL_SIGNING_KEY set, unsigned fallback also fails closed.
    rt_model.write_bytes(b"corrupt-bytes")
    with pytest.raises(ValueError, match="HMAC signature"):
        BrainClassifier()
    # With signing key unset, falls back cleanly to bundled manifest-pinned model and records refusal error.
    monkeypatch.setattr(settings, "ML_MODEL_SIGNING_KEY", "")
    fallback = BrainClassifier()
    assert fallback._sha256 == orig_sha
    assert fallback.last_retrain_error

    # Retrain failure preserves active model state.
    monkeypatch.setattr(
        "app.brain.training.data_generator.generate_dataset",
        lambda n_per_class=3000: (_ for _ in ()).throw(RuntimeError("synthetic training boom")),
    )
    with pytest.raises(RuntimeError, match="synthetic training boom"):
        clf_orig.retrain(n_per_class=10)
    assert clf_orig._sha256 == orig_sha
    assert clf_orig.last_retrain_error == "synthetic training boom"


def test_finding_8_and_9_threat_memory_no_freemail_and_tenant_isolation(tmp_path: Path, monkeypatch):
    """#8/#9: Freemail domains are never penalized; memory is tenant-scoped; confirm_safe removes entries."""
    monkeypatch.setattr(settings, "THREAT_MEMORY_PATH", str(tmp_path / "threat_memory.json"))
    MemoryStore.reset_cache()

    gmail_bad = ParsedEmail(
        from_addr="scammer@gmail.com",
        indicators=[Indicator(type="URL", raw_value="https://bad-a.test/login", normalized_value="https://bad-a.test/login")],
    )
    gmail_innocent = ParsedEmail(from_addr="colleague@gmail.com")

    corp_bad = ParsedEmail(
        from_addr="phish@evil-corp.test",
        indicators=[Indicator(type="URL", raw_value="https://evil-corp.test/reset", normalized_value="https://evil-corp.test/reset")],
    )

    store_a = MemoryStore.get(tenant_id="org-alpha")
    store_b = MemoryStore.get(tenant_id="org-beta")
    for i in range(5):
        store_a.confirm_threat(f"inv-gmail-{i}", gmail_bad, verdict="PHISHING")
    assert "gmail.com" not in store_a._data["threat_domains"]
    assert store_a.threat_boost(gmail_innocent) == 0.0

    store_a.confirm_threat("inv-corp-1", corp_bad, verdict="PHISHING")
    assert store_a.threat_boost(corp_bad) >= 0.6
    # Isolated tenant B sees zero pollution from tenant A.
    assert store_b.threat_boost(corp_bad) == 0.0

    # confirm_safe removes recorded sender/domain/URL entries cleanly.
    store_a.confirm_safe("inv-corp-1")
    assert store_a.threat_boost(corp_bad) == 0.0
    MemoryStore.reset_cache()


def test_finding_10_lookalikes_require_real_trick_and_allow_official_cc_domains():
    """#10: ample.com, maple.com, and amazon.in are clean; real deception tricks still fire."""
    for safe_host in ("ample.com", "maple.com", "amazon.in", "amazon.co.uk", "google.co.in"):
        parsed = ParsedEmail(from_addr=f"hello@{safe_host}")
        res = analyze_domains(parsed)
        assert not any(f.rule_id in {"DOM-LOOKALIKE", "DOM-HOMOGLYPH"} for f in res.findings), safe_host

    for bad_host in ("paypa1-example.test", "microsoft-verify.test", "p\u0430ypal.com", "arnazon.com"):
        parsed = ParsedEmail(from_addr=f"alert@{bad_host}")
        res = analyze_domains(parsed)
        assert any(f.rule_id in {"DOM-LOOKALIKE", "DOM-HOMOGLYPH"} for f in res.findings), bad_host


def test_finding_11_score_and_verdict_are_strictly_monotonic():
    """#11: Single score scale ensures higher score can never yield a safer verdict."""
    rank = {"BENIGN": 0, "SUSPICIOUS": 1, "PHISHING": 2, "MALICIOUS": 3}
    parsed = parse_email(b"From: a@example.test\r\nSubject: Hi\r\n\r\nBody text")
    prev_rank = -1
    for pts in (0, 10, 21, 24, 25, 30, 44, 45, 56, 69, 70, 95):
        findings = [
            FindingDraft(
                severity="MEDIUM",
                category="AUTHENTICATION" if i == 0 else "DOMAIN" if i == 1 else "URL" if i == 2 else "CONTENT",
                title=f"f{i}",
                description="d",
                evidence=[EvidenceItem("HEADER", "s", f"v{i}", "desc")],
                source="test",
                points=min(25, max(0, pts - 25 * i)),
                rule_id="TEST",
            )
            for i in range(4)
            if pts - 25 * i > 0
        ]
        res = calculate(findings, max(1, len(findings)), parsed)
        cur_rank = rank[res.verdict]
        assert cur_rank >= prev_rank, f"score={res.score} verdict={res.verdict}"
        prev_rank = cur_rank

    # 30/100 must NOT be MALICIOUS.
    out_30 = calculate(
        [
            FindingDraft("MEDIUM", "AUTHENTICATION", "a", "d", [EvidenceItem("HEADER", "s", "1", "d")], "t", 10, rule_id="R1"),
            FindingDraft("MEDIUM", "DOMAIN", "b", "d", [EvidenceItem("HEADER", "s", "2", "d")], "t", 10, rule_id="R2"),
            FindingDraft("MEDIUM", "URL", "c", "d", [EvidenceItem("HEADER", "s", "3", "d")], "t", 10, rule_id="R3"),
        ],
        3,
        parsed,
    )
    assert out_30.score == 30.0
    assert out_30.verdict == "SUSPICIOUS"


def test_finding_12_brain_status_marks_ml_experimental(monkeypatch):
    """#12: /api/v1/brain/status labels ML as experimental."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "viewer-secret-key-2026")
    try:
        with TestClient(app) as client:
            res = client.get("/api/v1/brain/status", headers={"X-API-Key": "viewer-secret-key-2026"})
            assert res.status_code == 200
            body = res.json()
            assert body["status"] == "experimental"
            assert "experimental" in body["experimental_notice"].lower()
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_finding_16_trusted_proxy_ips_handles_forwarded_for(monkeypatch):
    """#16: X-Forwarded-For is honored only when direct client IP is in TRUSTED_PROXY_IPS."""
    req = SimpleNamespace(
        headers={"x-forwarded-for": "203.0.113.55, 172.18.0.5"},
        client=SimpleNamespace(host="172.18.0.5"),
    )
    monkeypatch.setattr(settings, "TRUSTED_PROXY_IPS", "")
    assert rate_limit_ip_key_func(req) == "ip:172.18.0.5"  # type: ignore[arg-type]

    monkeypatch.setattr(settings, "TRUSTED_PROXY_IPS", "172.18.0.0/16")
    assert rate_limit_ip_key_func(req) == "ip:203.0.113.55"  # type: ignore[arg-type]


def test_finding_20_db_key_lookup_requires_snt_prefix_and_avoids_full_scan():
    """#20: Unknown or non-snt_ keys never fall back to scanning every active API key."""
    engine, Session = _make_test_db()
    with Session() as db:
        db.add(Organization(id="org-k", slug="orgk", name="Org K", is_active=True))
        db.flush()
        raw, pfx, h = generate_api_key()
        db.add(ApiKeyRecord(tenant_id="org-k", name="k1", role="analyst", key_prefix=pfx, key_hash=h, is_active=True))
        db.commit()

        assert _authenticate_db_key(db, "arbitrary-non-snt-key") is None
        assert _authenticate_db_key(db, "snt_deadbeef_notmatching") is None
        user = _authenticate_db_key(db, raw)
        assert user is not None and user.tenant_id == "org-k"
    engine.dispose()


def test_finding_15_compose_and_audit_history_moved():
    """#15/#18: Compose runs API/worker as non-owner role; AUDIT_REPORT.md moved to docs/history."""
    root = Path(__file__).resolve().parents[4]
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "POSTGRES_APP_PASSWORD" in compose
    assert "sentinel_app" in compose
    assert "10-init-app-role.sh" in compose
    assert not (root / "AUDIT_REPORT.md").exists()
    hist = (root / "docs" / "history" / "AUDIT_REPORT-2026-10-04.md").read_text(encoding="utf-8")
    assert "Historical document" in hist
