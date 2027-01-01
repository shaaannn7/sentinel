"""Regression tests for P2-04: request tracing, unified errors, rate limiting, pagination, and CORS."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from email.message import EmailMessage
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings, validate_runtime_security
from app.core.limiter import rate_limit_key_func
from app.core.logging import JSONFormatter, RequestIDFilter, get_request_id, set_request_id
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.investigation import Investigation
from app.services.artifact_storage import LocalArtifactStorage


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _sample_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "analyst@example.net"
    msg["Subject"] = "Test"
    msg.set_content("Hello")
    return msg.as_bytes()


def test_request_id_propagates_to_logs_and_background_jobs(monkeypatch, tmp_path, caplog):
    """X-Request-ID is echoed, injected into structured logs, and propagated into background tasks."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "admin-secret-key-2026")
    monkeypatch.setattr(settings, "REDIS_URL", "")

    observed_bg_req_id: list[str | None] = []

    def _fake_retrain():
        observed_bg_req_id.append(get_request_id())
        return {}

    monkeypatch.setattr("app.brain.orchestrator.Brain.retrain", _fake_retrain)

    try:
        with caplog.at_level(logging.INFO):
            with TestClient(app) as client:
                res = client.post(
                    "/api/v1/brain/retrain",
                    headers={
                        "X-API-Key": "admin-secret-key-2026",
                        "X-Request-ID": "req-trace-abc123",
                    },
                )
        assert res.status_code == 200
        assert res.headers.get("X-Request-ID") == "req-trace-abc123"
        assert observed_bg_req_id == ["req-trace-abc123"]
        assert get_request_id() is None

        # JSONFormatter emits request_id via RequestIDFilter
        req_filter = RequestIDFilter()
        fmt = JSONFormatter()
        token = set_request_id("req-json-999")
        try:
            rec = logging.LogRecord("test", logging.INFO, "x.py", 1, "hello", (), None)
            req_filter.filter(rec)
            parsed = json.loads(fmt.format(rec))
            assert parsed["request_id"] == "req-json-999"
        finally:
            from app.core.logging import reset_request_id
            reset_request_id(token)
    finally:
        app.dependency_overrides.clear()


def test_unified_error_model_across_status_codes(monkeypatch, tmp_path):
    """401, 404, 422, and 500 responses all return unified {error, code, request_id} without leaks."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "analyst-secret-key-2026")
    monkeypatch.setattr(settings, "REDIS_URL", "")

    try:
        with TestClient(app, raise_server_exceptions=False) as client:
            r401 = client.get("/api/v1/investigations", headers={"X-Request-ID": "rid-401"})
            assert r401.status_code == 401
            assert r401.json()["code"] == "UNAUTHORIZED"
            assert r401.json()["request_id"] == "rid-401"
            assert isinstance(r401.json()["error"], str)

            r404 = client.get(
                "/api/v1/investigations/nonexistent-id",
                headers={"X-API-Key": "analyst-secret-key-2026", "X-Request-ID": "rid-404"},
            )
            assert r404.status_code == 404
            assert r404.json()["code"] == "NOT_FOUND"
            assert r404.json()["request_id"] == "rid-404"

            r422 = client.get(
                "/api/v1/investigations?limit=999",
                headers={"X-API-Key": "analyst-secret-key-2026", "X-Request-ID": "rid-422"},
            )
            assert r422.status_code == 422
            assert r422.json()["code"] == "VALIDATION_ERROR"
            assert r422.json()["request_id"] == "rid-422"

            monkeypatch.setattr(
                "app.api.routes.investigations.get_investigation_or_404",
                lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("/secret/internal/path leaked")),
            )
            r500 = client.get(
                "/api/v1/investigations/boom",
                headers={"X-API-Key": "analyst-secret-key-2026", "X-Request-ID": "rid-500"},
            )
            assert r500.status_code == 500
            body500 = r500.json()
            assert body500["code"] == "INTERNAL_SERVER_ERROR"
            assert body500["request_id"] == "rid-500"
            assert "/secret/internal/path" not in r500.text
    finally:
        app.dependency_overrides.clear()


def test_rate_limit_key_distinguishes_long_tokens_and_enforces_429(monkeypatch, tmp_path):
    """Unverified headers share IP bucket; verified tokens hash in full without prefix collision."""
    from app.core.limiter import set_verified_rate_limit_key

    unverified_a = SimpleNamespace(
        headers={"authorization": "Bearer random-unverified-token-A"},
        client=SimpleNamespace(host="127.0.0.1"),
        state=SimpleNamespace(),
    )
    unverified_b = SimpleNamespace(
        headers={"authorization": "Bearer random-unverified-token-B"},
        client=SimpleNamespace(host="127.0.0.1"),
        state=SimpleNamespace(),
    )
    assert rate_limit_key_func(unverified_a) == "ip:127.0.0.1"  # type: ignore[arg-type]
    assert rate_limit_key_func(unverified_b) == "ip:127.0.0.1"  # type: ignore[arg-type]

    req_a = SimpleNamespace(
        headers={"authorization": "Bearer snt_shared_prefix_0123456789_TOKEN_A"},
        client=SimpleNamespace(host="127.0.0.1"),
        state=SimpleNamespace(),
    )
    req_b = SimpleNamespace(
        headers={"authorization": "Bearer snt_shared_prefix_0123456789_TOKEN_B"},
        client=SimpleNamespace(host="127.0.0.1"),
        state=SimpleNamespace(),
    )
    set_verified_rate_limit_key(req_a, "snt_shared_prefix_0123456789_TOKEN_A")  # type: ignore[arg-type]
    set_verified_rate_limit_key(req_b, "snt_shared_prefix_0123456789_TOKEN_B")  # type: ignore[arg-type]
    key_a = rate_limit_key_func(req_a)  # type: ignore[arg-type]
    key_b = rate_limit_key_func(req_b)  # type: ignore[arg-type]
    assert key_a != key_b
    assert "TOKEN_A" not in key_a
    assert "TOKEN_B" not in key_b

    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)

    # Temporarily enable limiter with tight upload quota
    from app.core.limiter import limiter
    orig_enabled = limiter.enabled
    limiter.enabled = True
    limiter.reset()
    try:
        with TestClient(app) as client:
            statuses = []
            for _ in range(16):
                resp = client.post(
                    "/api/v1/investigations",
                    files={"file": ("test.eml", _sample_eml(), "message/rfc822")},
                )
                statuses.append(resp.status_code)
                if resp.status_code == 429:
                    assert "retry-after" in {k.lower() for k in resp.headers}
                    assert resp.json()["code"] == "RATE_LIMIT_EXCEEDED"
                    assert resp.json()["request_id"]
                    break
            assert 429 in statuses
    finally:
        limiter.enabled = orig_enabled
        limiter.reset()
        app.dependency_overrides.clear()


def test_production_rejects_wildcard_cors_and_pagination_ordering_is_stable(monkeypatch, tmp_path):
    """Production refuses CORS '*' and list_investigations orders deterministically across pages."""
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "admin-secret-key-2026")
    monkeypatch.setattr(settings, "DATABASE_URL", "sqlite:///./test.db")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "CORS_ORIGINS", "*")
    with pytest.raises(RuntimeError, match="CORS_ORIGINS"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "CORS_ORIGINS", "http://localhost:3000")
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))

    ts = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
    with Session() as db:
        for idx, uid in enumerate(("00000000-0000-0000-0000-000000000002", "00000000-0000-0000-0000-000000000001")):
            db.add(Investigation(
                id=uid,
                external_id=f"INV-TEST000{idx}",
                status="completed",
                verdict="benign",
                risk_score=0.0,
                confidence=100.0,
                created_at=ts,
                updated_at=ts,
            ))
        db.commit()

    try:
        with TestClient(app) as client:
            p1 = client.get("/api/v1/investigations?skip=0&limit=1", headers={"X-API-Key": "admin-secret-key-2026"})
            p2 = client.get("/api/v1/investigations?skip=1&limit=1", headers={"X-API-Key": "admin-secret-key-2026"})
            assert p1.status_code == 200 and p2.status_code == 200
            id1 = p1.json()["items"][0]["id"]
            id2 = p2.json()["items"][0]["id"]
            assert id1 != id2
            assert {id1, id2} == {
                "00000000-0000-0000-0000-000000000001",
                "00000000-0000-0000-0000-000000000002",
            }
    finally:
        app.dependency_overrides.clear()
