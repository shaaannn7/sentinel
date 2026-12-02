"""Regression tests for P2-02: fail-closed auth defaults, secret validation, and hashed API key lifecycle."""

from __future__ import annotations

import logging
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
import pytest

from app.core.config import Settings, settings, validate_runtime_security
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


def test_settings_default_to_auth_enforced_and_non_demo(monkeypatch):
    """AUTH_ENFORCE must default to True and DEMO_MODE must default to False."""
    for var in ("AUTH_ENFORCE", "DEMO_MODE", "REDIS_URL", "ADMIN_API_KEY", "ANALYST_API_KEY", "VIEWER_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    fresh = Settings(_env_file=None)
    assert fresh.AUTH_ENFORCE is True
    assert fresh.DEMO_MODE is False


def test_demo_mode_rejects_public_bind_address_and_logs_warning(monkeypatch, caplog):
    """Demo mode is restricted to localhost and must log a loud warning."""
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)

    with pytest.raises(RuntimeError, match="localhost"):
        validate_runtime_security(bind_host="0.0.0.0")

    with caplog.at_level(logging.WARNING):
        validate_runtime_security(bind_host="127.0.0.1")
    assert any("DEMO_MODE" in rec.message for rec in caplog.records)


def test_production_rejects_default_or_unauthenticated_secrets(monkeypatch):
    """Startup must fail fast when default placeholder secrets or unauthenticated Redis are configured."""
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "strong-random-admin-key-2026-xyz")
    monkeypatch.setattr(settings, "DATABASE_URL", "postgresql+psycopg2://sentinel:change_me_in_prod@postgres:5432/sentinel")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    with pytest.raises(RuntimeError, match="default or weak"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "DATABASE_URL", "sqlite:///./test.db")
    monkeypatch.setattr(settings, "REDIS_URL", "redis://redis:6379/0")
    with pytest.raises(RuntimeError, match="REDIS_URL"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "REDIS_URL", "redis://:change_me@redis:6379/0")
    with pytest.raises(RuntimeError, match="default or weak"):
        validate_runtime_security()


def test_hashed_api_key_creation_rotation_and_revocation(monkeypatch, tmp_path):
    """Admin can issue, rotate, and revoke DB-backed hashed API keys; raw keys are never stored."""
    from app.models.api_key import ApiKeyRecord

    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "bootstrap-admin-secret-2026")
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "")
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "")
    monkeypatch.setattr(settings, "API_AUTH_KEY", "")
    monkeypatch.setattr(settings, "REDIS_URL", "")

    try:
        with TestClient(app) as client:
            # Create analyst key
            created = client.post(
                "/api/v1/auth/keys",
                json={"name": "ci-analyst", "role": "analyst"},
                headers={"X-API-Key": "bootstrap-admin-secret-2026"},
            )
            assert created.status_code == 201, created.text
            payload = created.json()
            raw_key = payload["api_key"]
            key_id = payload["id"]
            assert raw_key.startswith("snt_")
            assert payload["key_prefix"] == raw_key[:12]

            # Raw key must never be stored in DB
            with Session() as db:
                row = db.get(ApiKeyRecord, key_id)
                assert row is not None
                assert raw_key not in row.key_hash
                assert row.key_hash.startswith("sha256$")

            # Listing keys must never expose raw key or hash
            listed = client.get("/api/v1/auth/keys", headers={"X-API-Key": "bootstrap-admin-secret-2026"})
            assert listed.status_code == 200
            assert "api_key" not in listed.json()["items"][0]
            assert "key_hash" not in listed.json()["items"][0]

            # New key can access viewer/analyst route
            res_ok = client.get("/api/v1/investigations", headers={"X-API-Key": raw_key})
            assert res_ok.status_code == 200

            # Rotate key: old key immediately rejected, new key accepted
            rotated = client.post(
                f"/api/v1/auth/keys/{key_id}/rotate",
                headers={"X-API-Key": "bootstrap-admin-secret-2026"},
            )
            assert rotated.status_code == 200
            new_raw_key = rotated.json()["api_key"]
            new_key_id = rotated.json()["id"]
            assert new_raw_key != raw_key

            assert client.get("/api/v1/investigations", headers={"X-API-Key": raw_key}).status_code == 401
            assert client.get("/api/v1/investigations", headers={"X-API-Key": new_raw_key}).status_code == 200

            # Revoke new key: immediately rejected
            revoked = client.post(
                f"/api/v1/auth/keys/{new_key_id}/revoke",
                headers={"X-API-Key": "bootstrap-admin-secret-2026"},
            )
            assert revoked.status_code == 200
            assert revoked.json()["is_active"] is False
            assert client.get("/api/v1/investigations", headers={"X-API-Key": new_raw_key}).status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_prehashed_env_key_authentication(monkeypatch, tmp_path):
    """Pre-hashed env keys (ADMIN_API_KEY_HASH) authenticate without plaintext keys in settings."""
    from app.core.auth import hash_api_key

    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "")
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "")
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "")
    monkeypatch.setattr(settings, "API_AUTH_KEY", "")
    monkeypatch.setattr(settings, "REDIS_URL", "")

    raw_admin = "snt_env_strong_admin_key_2026_abc"
    monkeypatch.setattr(settings, "ADMIN_API_KEY_HASH", hash_api_key(raw_admin))
    try:
        with TestClient(app) as client:
            assert client.get("/api/v1/auth/keys").status_code == 401
            assert client.get("/api/v1/auth/keys", headers={"X-API-Key": raw_admin}).status_code == 200
    finally:
        app.dependency_overrides.clear()


def test_alembic_api_keys_migration_round_trip(tmp_path):
    """Alembic migration 20261202_api_keys upgrades and rolls back cleanly while preserving existing rows."""
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import inspect, text

    db_file = tmp_path / "alembic_test.db"
    db_url = f"sqlite:///{db_file}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    # Upgrade base schema (38907ae8a829), simulate score_version column on SQLite, and stamp 20261004_score_version
    command.upgrade(cfg, "38907ae8a829")
    engine = create_engine(db_url)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE investigations ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'"))
        conn.execute(
            text(
                "INSERT INTO investigations (id, external_id, status, verdict, risk_score, confidence, "
                "confidence_level, score_breakdown, score_version, analysis_warnings, created_at, updated_at) "
                "VALUES ('inv-1', 'INV-00000001', 'completed', 'benign', 0.0, 100.0, 'HIGH', '{}', '2026.10', '[]', "
                "'2026-10-04T00:00:00Z', '2026-10-04T00:00:00Z')"
            )
        )
    command.stamp(cfg, "20261004_score_version")

    command.upgrade(cfg, "head")
    assert "api_keys" in inspect(engine).get_table_names()
    with engine.connect() as conn:
        count = conn.execute(text("SELECT COUNT(*) FROM investigations WHERE id = 'inv-1'")).scalar_one()
        assert count == 1

    command.downgrade(cfg, "20261004_score_version")
    assert "api_keys" not in inspect(engine).get_table_names()

    command.upgrade(cfg, "head")
    assert "api_keys" in inspect(engine).get_table_names()
    engine.dispose()

