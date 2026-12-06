"""Regression tests for P6-00: outbound integration foundation, sealing, rotation, and migrations."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import os

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings, validate_runtime_security
from app.db.base import Base
from app.db.tenant import ALL_TENANT_OWNED_TABLES, build_postgres_rls_statements
from app.models.outbound import OutboundIntegration
from app.models.tenant import DEFAULT_TENANT_ID, Organization
from app.services.connectors.secrets import (
    rotate_tenant_keys,
    seal_outbound_credentials,
    unseal_outbound_credentials,
)


def _gen_b64_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def test_outbound_runtime_security_and_key_rotation(monkeypatch):
    """OUTBOUND_INTEGRATIONS_ENABLED requires CREDENTIALS_MASTER_KEY and secrets rotate atomically."""
    kek_v1 = _gen_b64_key()
    kek_v2 = _gen_b64_key()

    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "strong-admin-key-2026-xyz")
    monkeypatch.setattr(settings, "DATABASE_URL", "sqlite:///./test.db")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "CORS_ORIGINS", "http://localhost:3000")
    monkeypatch.setattr(settings, "JWT_SECRET", "")
    monkeypatch.setattr(settings, "OIDC_ENABLED", False)
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "auto")
    monkeypatch.setattr(settings, "CONNECTORS_ENABLED", False)
    monkeypatch.setattr(settings, "OUTBOUND_INTEGRATIONS_ENABLED", True)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", "")
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", "")

    with pytest.raises(RuntimeError, match="CREDENTIALS_MASTER_KEY"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", kek_v1)
    validate_runtime_security()

    engine, Session = _make_test_db()
    with Session() as db:
        db.add(Organization(id="org-out", slug="outorg", name="OutOrg", is_active=True))
        db.flush()
        integ = OutboundIntegration(
            id="int-slack-1",
            tenant_id="org-out",
            name="SOC Slack",
            integration_type="slack",
            config={"channel": "#soc-alerts"},
        )
        db.add(integ)
        seal_outbound_credentials(db, integ, {"webhook_url": "https://hooks.slack.test/services/T1/B2/secret9999"})
        db.commit()

        assert "secret9999" not in (integ.encrypted_credentials or "")
        assert integ.credentials_masked == {"webhook_url": "****9999"}
        assert unseal_outbound_credentials(db, integ)["webhook_url"].endswith("secret9999")

        monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", kek_v2)
        monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", kek_v1)
        new_ver, rotated = rotate_tenant_keys(db, "org-out")
        db.commit()
        assert new_ver == 2
        assert rotated == 1

        monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", "")
        db.refresh(integ)
        assert unseal_outbound_credentials(db, integ)["webhook_url"].endswith("secret9999")
    engine.dispose()


def test_outbound_migration_round_trip(tmp_path, monkeypatch):
    """Alembic upgrade from 20261206_connectors creates outbound & feedback tables + RLS and downgrades cleanly."""
    from alembic import command
    from alembic.config import Config

    monkeypatch.delenv("DATABASE_URL", raising=False)
    db_file = tmp_path / "outbound_mig.db"
    db_url = f"sqlite:///{db_file}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "38907ae8a829")
    engine = create_engine(db_url)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE investigations ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'"))
    command.stamp(cfg, "20261004_score_version")
    command.upgrade(cfg, "20261206_connectors")

    now_iso = datetime.now(timezone.utc).isoformat()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO investigations (id, tenant_id, external_id, status, verdict, risk_score, confidence, "
                "confidence_level, score_breakdown, score_version, analysis_warnings, created_at, updated_at) "
                "VALUES ('inv-p5', :tid, 'INV-P5KEEP', 'completed', 'benign', 1.0, 95.0, 'HIGH', '{}', '2026.10', '[]', :ts, :ts)"
            ),
            {"tid": DEFAULT_TENANT_ID, "ts": now_iso},
        )

    command.upgrade(cfg, "head")
    tables = set(inspect(engine).get_table_names())
    assert {"outbound_integrations", "outbound_delivery_logs", "analyst_feedback"}.issubset(tables)

    rls_sql = "\n".join(build_postgres_rls_statements(ALL_TENANT_OWNED_TABLES))
    for table in ("outbound_integrations", "outbound_delivery_logs", "analyst_feedback"):
        assert table in ALL_TENANT_OWNED_TABLES
        assert f"{table}_tenant_isolation" in rls_sql

    with engine.connect() as conn:
        kept = conn.execute(text("SELECT external_id FROM investigations WHERE id = 'inv-p5'")).scalar()
        assert kept == "INV-P5KEEP"

    command.downgrade(cfg, "20261206_connectors")
    tables_after = set(inspect(engine).get_table_names())
    assert {"outbound_integrations", "outbound_delivery_logs", "analyst_feedback"}.isdisjoint(tables_after)
    engine.dispose()
