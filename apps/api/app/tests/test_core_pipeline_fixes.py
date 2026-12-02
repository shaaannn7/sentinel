"""Regression tests for P2-03: deterministic-first scoring, brain explain, duplicate uploads, and memory isolation."""

from __future__ import annotations

import json
from email.message import EmailMessage
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.services.artifact_storage import LocalArtifactStorage


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _benign_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "notices@example.com"
    msg["To"] = "analyst@example.net"
    msg["Subject"] = "Team update"
    msg["Authentication-Results"] = "mx.example.com; spf=pass dkim=pass dmarc=pass"
    msg["Date"] = "Tue, 01 Jan 2024 00:00:00 +0000"
    msg.set_content("Hello team, the meeting is at 10:00.")
    return msg.as_bytes()


def test_deterministic_scoring_is_authoritative_over_brain_advisory(monkeypatch, tmp_path):
    """Persisted verdict and risk_score must match deterministic scoring, not Brain overrides."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)

    try:
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/investigations",
                files={"file": ("benign.eml", _benign_eml(), "message/rfc822")},
            )
            assert res.status_code == 200, res.text
            data = res.json()
            assert data["verdict"] == "benign"
            assert data["risk_score"] == 0.0
            assert sum(data["score_breakdown"].values()) == data["risk_score"]
    finally:
        app.dependency_overrides.clear()


def test_brain_explain_resolves_stored_artifact_and_returns_200(monkeypatch, tmp_path):
    """GET /api/v1/brain/explain/{id} must resolve stored artifact bytes and return 200."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)

    try:
        with TestClient(app) as client:
            up = client.post(
                "/api/v1/investigations",
                files={"file": ("benign.eml", _benign_eml(), "message/rfc822")},
            )
            assert up.status_code == 200
            inv_id = up.json()["id"]

            exp = client.get(f"/api/v1/brain/explain/{inv_id}")
            assert exp.status_code == 200, exp.text
            body = exp.json()
            assert body["investigation_id"] == inv_id
            assert "top_features" in body
            assert "raw_proba" in body
    finally:
        app.dependency_overrides.clear()


def test_duplicate_eml_uploads_succeed_with_unique_external_ids(monkeypatch, tmp_path):
    """Uploading identical .eml bytes twice must not fail with IntegrityError."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)

    eml = _benign_eml()
    try:
        with TestClient(app) as client:
            r1 = client.post("/api/v1/investigations", files={"file": ("a.eml", eml, "message/rfc822")})
            r2 = client.post("/api/v1/investigations", files={"file": ("a.eml", eml, "message/rfc822")})
            assert r1.status_code == 200, r1.text
            assert r2.status_code == 200, r2.text
            assert r1.json()["id"] != r2.json()["id"]
            assert r1.json()["external_id"] != r2.json()["external_id"]
    finally:
        app.dependency_overrides.clear()


def test_store_raw_email_false_skips_disk_persistence(monkeypatch, tmp_path):
    """When STORE_RAW_EMAIL=False, raw .eml bytes must not be written to UPLOAD_DIR."""
    from app.models.email_artifact import EmailArtifact

    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)
    monkeypatch.setattr(settings, "STORE_RAW_EMAIL", False)

    try:
        with TestClient(app) as client:
            res = client.post(
                "/api/v1/investigations",
                files={"file": ("benign.eml", _benign_eml(), "message/rfc822")},
            )
            assert res.status_code == 200, res.text
            assert list(tmp_path.iterdir()) == []
            inv_id = res.json()["id"]
            with Session() as db:
                artifact = db.query(EmailArtifact).filter(EmailArtifact.investigation_id == inv_id).one()
                assert artifact.file_path == ""
            rerun = client.post(f"/api/v1/investigations/{inv_id}/analyze")
            assert rerun.status_code == 409
    finally:
        app.dependency_overrides.clear()


def test_source_tree_threat_memory_is_clean_and_runtime_writes_elsewhere(tmp_path, monkeypatch):
    """Committed threat_memory.json must contain no poisoned test entries and runtime writes go to THREAT_MEMORY_PATH."""
    from app.brain.memory.store import MEMORY_PATH, MemoryStore

    repo_mem = json.loads(MEMORY_PATH.read_text())
    assert repo_mem["total_records"] == 0
    assert repo_mem["threat_domains"] == {}
    assert repo_mem["threat_senders"] == {}

    runtime_mem_path = tmp_path / "runtime_memory.json"
    monkeypatch.setattr(settings, "THREAT_MEMORY_PATH", str(runtime_mem_path))
    MemoryStore._instance = None
    store = MemoryStore.get()
    assert Path(store._path) == runtime_mem_path
    MemoryStore._instance = None
