"""Tests for P7-02: per-tenant AI switch, drift monitoring, LLM grounding/prompt injection, and Brain weights."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.eval.llm_eval import evaluate_llm_layer
from app.main import app
from app.models.ai_audit import AIAudit
from app.models.api_key import ApiKeyRecord
from app.models.investigation import Investigation
from app.models.outbound import AnalystFeedback
from app.models.tenant import Organization
from app.services.ai_investigation import run_agent
from app.services.artifact_storage import LocalArtifactStorage
from app.services.llm_provider import LLMProvider


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _seed_key(db, *, tenant_id: str, name: str, role: str) -> str:
    raw, pfx, hashed = generate_api_key()
    db.add(ApiKeyRecord(tenant_id=tenant_id, name=name, role=role, key_prefix=pfx, key_hash=hashed, is_active=True))
    db.flush()
    return raw


def test_per_tenant_third_party_ai_switch_defaults_off_and_blocks_egress(tmp_path: Path, monkeypatch):
    """External LLM egress is blocked by default per tenant until admin sets allow_third_party_ai=true."""
    engine, Session = _make_test_db()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)
    monkeypatch.setattr(settings, "LLM_PROVIDER", "openai")
    monkeypatch.setattr(settings, "LLM_API_KEY", "sk-dummy-external-key")
    monkeypatch.setattr(settings, "LLM_MOCK_ENABLED", False)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with Session() as db:
            db.add(Organization(id="org-ai-1", slug="ai1", name="AI Org 1", is_active=True))
            db.flush()
            admin_key = _seed_key(db, tenant_id="org-ai-1", name="ai-admin", role="admin")
            analyst_key = _seed_key(db, tenant_id="org-ai-1", name="ai-analyst", role="analyst")
            inv = Investigation(
                id="inv-ai-1",
                tenant_id="org-ai-1",
                external_id="INV-AI-1",
                status="completed",
                subject="Probe",
                sender="a@b.test",
                verdict="malicious",
                risk_score=60.0,
                confidence=80.0,
                confidence_level="HIGH",
                score_version="2026.10",
            )
            db.add(inv)
            db.commit()

            # Direct service-level guard blocks external provider when org.allow_third_party_ai is False
            out, audit = run_agent(db, inv, "header", provider=LLMProvider())
            assert out is None
            assert audit.validation_status == "blocked_by_policy"
            db.rollback()

        with TestClient(app) as client:
            r_settings = client.get("/api/v1/tenant/settings", headers={"X-API-Key": admin_key})
            assert r_settings.status_code == 200
            assert r_settings.json()["allow_third_party_ai"] is False

            r_blocked = client.post(
                "/api/v1/investigations/inv-ai-1/ai-analysis",
                headers={"X-API-Key": analyst_key},
            )
            assert r_blocked.status_code == 403
            assert "allow_third_party_ai" in r_blocked.text

            r_enable = client.patch(
                "/api/v1/tenant/settings",
                headers={"X-API-Key": admin_key},
                json={"allow_third_party_ai": True},
            )
            assert r_enable.status_code == 200
            assert r_enable.json()["allow_third_party_ai"] is True
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
        assert AIAudit is not None


def test_drift_monitoring_endpoint_and_llm_grounding_eval(tmp_path: Path, monkeypatch):
    """Verify GET /api/v1/brain/drift alerts on score/feedback drift and LLM eval catches hallucinations."""
    engine, Session = _make_test_db()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with Session() as db:
            db.add(Organization(id="org-dr", slug="dr", name="Drift Org", is_active=True))
            db.flush()
            viewer_key = _seed_key(db, tenant_id="org-dr", name="dr-viewer", role="viewer")

            llm_metrics = evaluate_llm_layer(db, "org-dr")
            assert llm_metrics["grounded_validated"] is True
            assert llm_metrics["hallucination_rejected"] is True
            assert llm_metrics["prompt_injection_contained"] is True
            assert llm_metrics["valid_citation_rate"] == 1.0
            assert llm_metrics["hallucination_catch_rate"] == 1.0

            # Seed temporal score shift (older low scores -> recent high scores) and feedback disagreement
            for i in range(10):
                inv_id = str(uuid.uuid4())
                ts = datetime(2026, 12, 1 + i // 5, i, 0, tzinfo=timezone.utc)
                score = 5.0 if i < 5 else 80.0
                inv = Investigation(
                    id=inv_id,
                    tenant_id="org-dr",
                    external_id=f"INV-DR-{i}",
                    status="completed",
                    subject=f"Sample {i}",
                    sender="s@dr.test",
                    verdict="benign" if i < 5 else "malicious",
                    risk_score=score,
                    confidence=85.0,
                    confidence_level="HIGH",
                    score_version="2026.10",
                    created_at=ts,
                    updated_at=ts,
                )
                db.add(inv)
                if i < 6:
                    db.add(
                        AnalystFeedback(
                            id=str(uuid.uuid4()),
                            tenant_id="org-dr",
                            investigation_id=inv_id,
                            actor_name=f"analyst-{i}",
                            label="false_positive" if i < 3 else "correct",
                            verdict_at_feedback=inv.verdict,
                            risk_score_at_feedback=score,
                            model_version="sentinel-brain-ml-v2",
                            score_version="2026.10",
                        )
                    )
            db.commit()

        with TestClient(app) as client:
            r_drift = client.get("/api/v1/brain/drift", headers={"X-API-Key": viewer_key})
            assert r_drift.status_code == 200
            body = r_drift.json()
            assert body["drift_detected"] is True
            alert_codes = {a["code"] for a in body["alerts"]}
            assert "SCORE_DISTRIBUTION_SHIFT" in alert_codes
            assert "FEEDBACK_DISAGREEMENT_DRIFT" in alert_codes
            assert body["analyst_feedback"]["disagreement_rate"] >= 0.4
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
