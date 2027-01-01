"""Regression tests for P4-02: Redis/RQ job queuing, tenant backpressure, isolation, DLQ, and requeue."""

from __future__ import annotations

from pathlib import Path
import socket

import fakeredis
from fastapi.testclient import TestClient
import pytest
from rq import SimpleWorker
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings, validate_runtime_security
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.api_key import ApiKeyRecord
from app.models.email_artifact import EmailArtifact
from app.models.investigation import Investigation
from app.models.tenant import Organization
from app.services.artifact_storage import LocalArtifactStorage
from app.services.queue import set_test_redis_client
from app.services.worker_tasks import (
    execute_investigation_pipeline,
    offline_parsing_sandbox,
    set_worker_session_factory,
)


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _configure_queue_env(monkeypatch, tmp_path: Path, engine, fake_redis) -> None:
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "")
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "")
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "")
    monkeypatch.setattr(settings, "API_AUTH_KEY", "")
    monkeypatch.setattr(settings, "REDIS_URL", "redis://:strong-redis-pass-2026@localhost:6379/0")
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "redis")
    monkeypatch.setattr(settings, "JOB_QUEUE_NAME", "sentinel-test-queue")
    monkeypatch.setattr(settings, "STORE_RAW_EMAIL", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)
    set_test_redis_client(fake_redis)


def _sample_eml(marker: str) -> bytes:
    return (
        "From: notice@paypa1-example.test\r\n"
        "To: victim@alpha.test\r\n"
        f"Subject: Async Urgent {marker}\r\n"
        "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"Urgent password verify {marker}: https://paypa1-example.test/login\r\n"
    ).encode("utf-8")


def test_runtime_security_validates_queue_mode(monkeypatch):
    """JOB_QUEUE_MODE=redis without REDIS_URL or invalid modes fail closed."""
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "strong-admin-key-2026-xyz")
    monkeypatch.setattr(settings, "DATABASE_URL", "sqlite:///./test.db")
    monkeypatch.setattr(settings, "CORS_ORIGINS", "http://localhost:3000")
    monkeypatch.setattr(settings, "JWT_SECRET", "")
    monkeypatch.setattr(settings, "OIDC_ENABLED", False)

    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "bogus")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    with pytest.raises(RuntimeError, match="JOB_QUEUE_MODE"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "redis")
    with pytest.raises(RuntimeError, match="REDIS_URL"):
        validate_runtime_security()


def test_async_upload_queues_202_and_worker_completes_pipeline(monkeypatch, tmp_path: Path):
    """Upload returns 202 queued; isolated RQ worker runs pipeline and marks completed."""
    engine, Session = _make_test_db()
    fake_redis = fakeredis.FakeRedis()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_queue_env(monkeypatch, tmp_path, engine, fake_redis)
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.example")
    set_worker_session_factory(Session)

    raw_a, pfx_a, hash_a = generate_api_key()
    with Session() as db:
        db.add(Organization(id="org-a", slug="alpha", name="Alpha", is_active=True, store_raw_email=True))
        db.flush()
        db.add(ApiKeyRecord(tenant_id="org-a", name="a-analyst", role="analyst", key_prefix=pfx_a, key_hash=hash_a, is_active=True))
        db.commit()

    try:
        with TestClient(app) as client:
            queued = client.post(
                "/api/v1/investigations",
                files={"file": ("async.eml", _sample_eml("case1"), "message/rfc822")},
                headers={"X-API-Key": raw_a, "X-Request-ID": "req-async-202"},
            )
            assert queued.status_code == 202, queued.text
            body = queued.json()
            assert body["status"] == "queued"
            assert body["job_id"].startswith("snt-job-")
            assert body["request_id"] == "req-async-202"
            inv_id = body["id"]

            # Queue status reflects queued item before worker runs
            st_before = client.get("/api/v1/jobs/status", headers={"X-API-Key": raw_a})
            assert st_before.status_code == 200
            assert st_before.json()["tenant_queued"] == 1

            worker = SimpleWorker([settings.JOB_QUEUE_NAME], connection=fake_redis)
            worker.work(burst=True)

            done = client.get(f"/api/v1/investigations/{inv_id}", headers={"X-API-Key": raw_a})
            assert done.status_code == 200
            res = done.json()
            assert res["status"] == "completed"
            assert res["verdict"] == "phishing"
            assert res["risk_score"] > 0
            assert res["attempt_count"] == 1
            assert res["started_at"] is not None
            assert res["completed_at"] is not None
            assert len(res["findings"]) >= 1

            # Idempotent re-execution skips terminal investigation cleanly
            with Session() as db:
                idem = execute_investigation_pipeline(db, investigation_id=inv_id, tenant_id="org-a")
                assert idem["status"] == "skipped_idempotent"
    finally:
        set_worker_session_factory(None)
        set_test_redis_client(None)
        app.dependency_overrides.clear()


def test_ephemeral_staging_deleted_after_worker_when_store_raw_email_false(monkeypatch, tmp_path: Path):
    """When store_raw_email=false in async mode, worker parses ephemeral file and deletes it cleanly."""
    engine, Session = _make_test_db()
    fake_redis = fakeredis.FakeRedis()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_queue_env(monkeypatch, tmp_path, engine, fake_redis)
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.example")
    set_worker_session_factory(Session)

    raw_a, pfx_a, hash_a = generate_api_key()
    with Session() as db:
        db.add(Organization(id="org-noraw", slug="noraw", name="NoRaw", is_active=True, store_raw_email=False))
        db.flush()
        db.add(ApiKeyRecord(tenant_id="org-noraw", name="nr-analyst", role="analyst", key_prefix=pfx_a, key_hash=hash_a, is_active=True))
        db.commit()

    try:
        with TestClient(app) as client:
            queued = client.post(
                "/api/v1/investigations",
                files={"file": ("secret.eml", _sample_eml("noraw"), "message/rfc822")},
                headers={"X-API-Key": raw_a},
            )
            assert queued.status_code == 202
            inv_id = queued.json()["id"]
            assert len(list(tmp_path.rglob("*.eml"))) == 1  # staged in .staging while queued

            worker = SimpleWorker([settings.JOB_QUEUE_NAME], connection=fake_redis)
            worker.work(burst=True)

            done = client.get(f"/api/v1/investigations/{inv_id}", headers={"X-API-Key": raw_a})
            assert done.status_code == 200
            assert done.json()["status"] == "completed"
            assert not list(tmp_path.rglob("*.eml"))  # staging file deleted cleanly
            with Session() as db:
                art = db.query(EmailArtifact).filter(EmailArtifact.investigation_id == inv_id).one()
                assert art.file_path == ""
    finally:
        set_worker_session_factory(None)
        set_test_redis_client(None)
        app.dependency_overrides.clear()


def test_per_tenant_queue_backpressure_dlq_and_requeue(monkeypatch, tmp_path: Path):
    """Tenant queue cap rejects noisy tenant with 429 without blocking other tenants; DLQ + requeue work cleanly."""
    engine, Session = _make_test_db()
    fake_redis = fakeredis.FakeRedis()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_queue_env(monkeypatch, tmp_path, engine, fake_redis)
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.example")
    set_worker_session_factory(Session)
    monkeypatch.setattr(settings, "WORKER_TENANT_MAX_QUEUED", 2)
    monkeypatch.setattr(settings, "MAX_MIME_DEPTH", 2)

    nested_bomb = (
        "From: bomb@alpha.test\r\nSubject: Bomb\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n"
        "--b1\r\nContent-Type: multipart/mixed; boundary=b2\r\n\r\n"
        "--b2\r\nContent-Type: multipart/mixed; boundary=b3\r\n\r\n"
        "--b3\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b3--\r\n--b2--\r\n--b1--\r\n"
    ).encode("utf-8")

    raw_a_adm, pfx_aa, hash_aa = generate_api_key()
    raw_b_adm, pfx_ba, hash_ba = generate_api_key()
    with Session() as db:
        db.add_all([
            Organization(id="org-a", slug="alpha", name="Alpha", is_active=True),
            Organization(id="org-b", slug="beta", name="Beta", is_active=True),
        ])
        db.flush()
        db.add_all([
            ApiKeyRecord(tenant_id="org-a", name="a-admin", role="admin", key_prefix=pfx_aa, key_hash=hash_aa, is_active=True),
            ApiKeyRecord(tenant_id="org-b", name="b-admin", role="admin", key_prefix=pfx_ba, key_hash=hash_ba, is_active=True),
        ])
        db.commit()

    try:
        with TestClient(app) as client:
            # 1. Noisy tenant hits backpressure at 3rd concurrent queued item while tenant B proceeds
            assert client.post(
                "/api/v1/investigations",
                files={"file": ("a1.eml", b"From: a@test\r\nSubject: A\r\n\r\nhi\r\n", "message/rfc822")},
                headers={"X-API-Key": raw_a_adm},
            ).status_code == 202
            bad_upload = client.post(
                "/api/v1/investigations",
                files={"file": ("broken.eml", nested_bomb, "message/rfc822")},
                headers={"X-API-Key": raw_a_adm},
            )
            assert bad_upload.status_code == 202
            bad_id = bad_upload.json()["id"]

            capped = client.post(
                "/api/v1/investigations",
                files={"file": ("a3.eml", _sample_eml("cap"), "message/rfc822")},
                headers={"X-API-Key": raw_a_adm},
            )
            assert capped.status_code == 429
            assert "retry-after" in {k.lower() for k in capped.headers}

            # Tenant B is completely unaffected by Tenant A's cap
            tenant_b = client.post(
                "/api/v1/investigations",
                files={"file": ("b1.eml", _sample_eml("beta"), "message/rfc822")},
                headers={"X-API-Key": raw_b_adm},
            )
            assert tenant_b.status_code == 202

            # Drain jobs: broken.eml lands in failed + DLQ for Alpha only
            worker = SimpleWorker([settings.JOB_QUEUE_NAME], connection=fake_redis)
            worker.work(burst=True)

            dlq_a = client.get("/api/v1/jobs/dlq", headers={"X-API-Key": raw_a_adm})
            assert dlq_a.status_code == 200
            assert dlq_a.json()["total"] == 1
            assert dlq_a.json()["items"][0]["id"] == bad_id
            assert dlq_a.json()["items"][0]["status"] == "failed"
            assert dlq_a.json()["items"][0]["dlq_at"] is not None

            dlq_b = client.get("/api/v1/jobs/dlq", headers={"X-API-Key": raw_b_adm})
            assert dlq_b.status_code == 200
            assert dlq_b.json()["total"] == 0

            # Repair stored artifact and requeue cleanly
            with Session() as db:
                art = db.query(EmailArtifact).filter(EmailArtifact.investigation_id == bad_id).one()
                Path(art.file_path).write_bytes(_sample_eml("repaired"))
                inv_row = db.get(Investigation, bad_id)
                assert inv_row is not None
            req_res = client.post(f"/api/v1/investigations/{bad_id}/requeue", headers={"X-API-Key": raw_a_adm})
            assert req_res.status_code == 202
            assert req_res.json()["status"] == "queued"

            # Refuses double-enqueue while already queued
            assert client.post(f"/api/v1/investigations/{bad_id}/requeue", headers={"X-API-Key": raw_a_adm}).status_code == 409

            worker.work(burst=True)
            repaired = client.get(f"/api/v1/investigations/{bad_id}", headers={"X-API-Key": raw_a_adm})
            assert repaired.status_code == 200
            assert repaired.json()["status"] == "completed"
    finally:
        set_worker_session_factory(None)
        set_test_redis_client(None)
        app.dependency_overrides.clear()


def test_offline_parsing_sandbox_blocks_outbound_network():
    """Isolated parsing/deterministic analysis context denies outbound socket creation."""
    with offline_parsing_sandbox():
        with pytest.raises(PermissionError, match="Outbound network access is disabled"):
            socket.create_connection(("93.184.216.34", 80), timeout=1.0)
