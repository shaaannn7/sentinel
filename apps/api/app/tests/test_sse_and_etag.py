"""Regression tests for P4-04: conditional ETag polling (304) and tenant-isolated SSE progress streams."""

from __future__ import annotations

import json
import threading
import time

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.api_key import ApiKeyRecord
from app.models.investigation import Investigation
from app.models.tenant import Organization
from app.services.artifact_storage import LocalArtifactStorage


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _configure_env(monkeypatch, tmp_path, engine) -> None:
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "")
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "")
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "")
    monkeypatch.setattr(settings, "API_AUTH_KEY", "")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "inline")
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)


def test_etag_conditional_polling_and_sse_stream_isolation(monkeypatch, tmp_path):
    """Test ETag / 304 Not Modified on detail & list endpoints, SSE progress events, and cross-tenant 404."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_env(monkeypatch, tmp_path, engine)

    raw_a, pfx_a, hash_a = generate_api_key()
    raw_b, pfx_b, hash_b = generate_api_key()
    with Session() as db:
        db.add_all([
            Organization(id="org-a", slug="alpha", name="Alpha", is_active=True),
            Organization(id="org-b", slug="beta", name="Beta", is_active=True),
        ])
        db.flush()
        db.add_all([
            ApiKeyRecord(tenant_id="org-a", name="a-viewer", role="viewer", key_prefix=pfx_a, key_hash=hash_a, is_active=True),
            ApiKeyRecord(tenant_id="org-b", name="b-viewer", role="viewer", key_prefix=pfx_b, key_hash=hash_b, is_active=True),
        ])
        db.add(
            Investigation(
                id="inv-sse-1",
                tenant_id="org-a",
                external_id="INV-SSE0001",
                status="queued",
                verdict="inconclusive",
                risk_score=0.0,
                subject="Sensitive Secret Subject",
            )
        )
        db.commit()

    try:
        with TestClient(app) as client:
            # 1. Detail ETag & 304 Not Modified
            first = client.get("/api/v1/investigations/inv-sse-1", headers={"X-API-Key": raw_a})
            assert first.status_code == 200
            etag_1 = first.headers.get("ETag")
            assert etag_1 is not None and etag_1.startswith('"')

            cached_304 = client.get(
                "/api/v1/investigations/inv-sse-1",
                headers={"X-API-Key": raw_a, "If-None-Match": etag_1},
            )
            assert cached_304.status_code == 304

            # List ETag & 304 Not Modified
            list_first = client.get("/api/v1/investigations", headers={"X-API-Key": raw_a})
            assert list_first.status_code == 200
            list_etag = list_first.headers.get("ETag")
            assert list_etag is not None
            assert client.get(
                "/api/v1/investigations",
                headers={"X-API-Key": raw_a, "If-None-Match": list_etag},
            ).status_code == 304

            # 2. Cross-tenant SSE access fails with 404 before opening stream
            assert client.get(
                "/api/v1/investigations/inv-sse-1/events",
                headers={"X-API-Key": raw_b},
            ).status_code == 404

            # 3. SSE emits queued -> completed progression and finishes cleanly on terminal state
            def _advance_state():
                time.sleep(0.08)
                with Session() as bg_db:
                    row = bg_db.get(Investigation, "inv-sse-1")
                    assert row is not None
                    row.status = "completed"
                    row.verdict = "malicious"
                    row.risk_score = 72.0
                    bg_db.commit()

            updater = threading.Thread(target=_advance_state, daemon=True)
            updater.start()
            with client.stream(
                "GET",
                "/api/v1/investigations/inv-sse-1/events?poll_interval_seconds=0.05&max_events=20",
                headers={"X-API-Key": raw_a},
            ) as stream_res:
                assert stream_res.status_code == 200
                text_body = "".join(stream_res.iter_text())
            updater.join(timeout=2.0)

            assert "event: status" in text_body
            assert "event: complete" in text_body
            assert "Sensitive Secret Subject" not in text_body
            data_lines = [
                json.loads(line[len("data: "):])
                for line in text_body.splitlines()
                if line.startswith("data: ")
            ]
            assert data_lines[0]["status"] == "queued"
            assert data_lines[-1]["status"] == "completed"
            assert data_lines[-1]["verdict"] == "malicious"

            # After completion, old ETag returns 200 with updated ETag
            changed = client.get(
                "/api/v1/investigations/inv-sse-1",
                headers={"X-API-Key": raw_a, "If-None-Match": etag_1},
            )
            assert changed.status_code == 200
            assert changed.headers.get("ETag") != etag_1
    finally:
        app.dependency_overrides.clear()
