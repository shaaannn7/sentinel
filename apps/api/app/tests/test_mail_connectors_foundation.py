"""Regression tests for P5-00: envelope encryption, key rotation, runtime validation, and migrations."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import os

from cryptography.exceptions import InvalidTag
import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings, validate_runtime_security
from app.db.base import Base
from app.db.tenant import ALL_TENANT_OWNED_TABLES, build_postgres_rls_statements
from app.models.connector import MailConnector, TenantEncryptionKey
from app.models.tenant import DEFAULT_TENANT_ID, Organization
from app.services.connectors.secrets import (
    rotate_tenant_keys,
    seal_connector_credentials,
    unseal_connector_credentials,
)
from app.services.crypto import (
    decrypt_credentials_payload,
    encrypt_credentials_payload,
    generate_dek,
    mask_credentials,
    parse_master_key,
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


def test_master_key_parsing_and_runtime_validation(monkeypatch):
    """Master key parsing accepts 32-byte hex/base64url and fails closed when enabled or weak."""
    raw_bytes = os.urandom(32)
    b64_key = base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")
    hex_key = raw_bytes.hex()
    assert parse_master_key(b64_key) == raw_bytes
    assert parse_master_key(hex_key) == raw_bytes

    with pytest.raises(ValueError, match="32 bytes"):
        parse_master_key(base64.urlsafe_b64encode(b"short").decode("ascii"))

    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "strong-admin-key-2026-xyz")
    monkeypatch.setattr(settings, "DATABASE_URL", "sqlite:///./test.db")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "CORS_ORIGINS", "http://localhost:3000")
    monkeypatch.setattr(settings, "JWT_SECRET", "")
    monkeypatch.setattr(settings, "OIDC_ENABLED", False)
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "auto")

    monkeypatch.setattr(settings, "CONNECTORS_ENABLED", True)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", "")
    with pytest.raises(RuntimeError, match="CREDENTIALS_MASTER_KEY"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", "change_me_master")
    with pytest.raises(RuntimeError, match="weak placeholder"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", b64_key)
    validate_runtime_security()


def test_envelope_encryption_aad_binding_tamper_and_rotation(monkeypatch):
    """Envelope encryption binds AAD to tenant+connector, masks secrets, and rotates KEK cleanly."""
    kek_v1 = _gen_b64_key()
    kek_v2 = _gen_b64_key()
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", kek_v1)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", "")

    # Direct crypto AAD binding & tamper check
    dek = generate_dek()
    sealed = encrypt_credentials_payload(
        {"client_secret": "super-secret-value-1234"},
        dek=dek,
        tenant_id="org-a",
        connector_id="conn-1",
        key_id="k1",
    )
    assert "super-secret-value-1234" not in sealed
    decoded = decrypt_credentials_payload(sealed, dek=dek, tenant_id="org-a", connector_id="conn-1")
    assert decoded["client_secret"] == "super-secret-value-1234"

    with pytest.raises(InvalidTag):
        decrypt_credentials_payload(sealed, dek=dek, tenant_id="org-b", connector_id="conn-1")
    with pytest.raises(InvalidTag):
        decrypt_credentials_payload(sealed, dek=dek, tenant_id="org-a", connector_id="conn-2")

    tampered = json.loads(sealed)
    tampered["ct"] = tampered["ct"][:-4] + ("AAAA" if not tampered["ct"].endswith("AAAA") else "BBBB")
    with pytest.raises(InvalidTag):
        decrypt_credentials_payload(json.dumps(tampered), dek=dek, tenant_id="org-a", connector_id="conn-1")

    masked = mask_credentials({"client_email": "svc@example.iam.gserviceaccount.com", "private_key": "-----BEGIN PRIVATE KEY-----abc12345"})
    assert masked["client_email"] == "svc@example.iam.gserviceaccount.com"
    assert masked["private_key"] == "****2345"

    # DB-backed seal, unseal, and KEK/DEK rotation
    engine, Session = _make_test_db()
    with Session() as db:
        db.add(Organization(id="org-a", slug="alpha", name="Alpha", is_active=True))
        db.flush()
        conn = MailConnector(
            id="conn-alpha-1",
            tenant_id="org-a",
            name="M365 Phish",
            connector_type="m365",
            config={"mailbox": "phish@alpha.test"},
        )
        db.add(conn)
        seal_connector_credentials(db, conn, {"client_secret": "alpha-secret-xyz9"})
        db.commit()

        assert conn.credentials_masked == {"client_secret": "****xyz9"}
        assert "alpha-secret-xyz9" not in (conn.encrypted_credentials or "")
        assert unseal_connector_credentials(db, conn)["client_secret"] == "alpha-secret-xyz9"

        # Stage new master key with previous key for transition window
        monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", kek_v2)
        monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", kek_v1)

        new_ver, count = rotate_tenant_keys(db, "org-a")
        db.commit()
        assert new_ver == 2
        assert count == 1

        # Drop previous master key; new KEK unwraps new DEK cleanly
        monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", "")
        db.refresh(conn)
        assert unseal_connector_credentials(db, conn)["client_secret"] == "alpha-secret-xyz9"
        keys = db.query(TenantEncryptionKey).filter(TenantEncryptionKey.tenant_id == "org-a").all()
        assert len(keys) == 2
        assert sum(1 for k in keys if k.is_active) == 1
    engine.dispose()


def test_mail_connectors_migration_round_trip(tmp_path, monkeypatch):
    """Alembic upgrade from 20261206_async_state adds connector tables and downgrades cleanly."""
    from alembic import command
    from alembic.config import Config

    monkeypatch.delenv("DATABASE_URL", raising=False)
    db_file = tmp_path / "connectors_mig.db"
    db_url = f"sqlite:///{db_file}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "38907ae8a829")
    engine = create_engine(db_url)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE investigations ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'"))
    command.stamp(cfg, "20261004_score_version")
    command.upgrade(cfg, "20261206_async_state")

    now_iso = datetime.now(timezone.utc).isoformat()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO investigations (id, tenant_id, external_id, status, verdict, risk_score, confidence, "
                "confidence_level, score_breakdown, score_version, analysis_warnings, created_at, updated_at) "
                "VALUES ('inv-p4', :tid, 'INV-P4KEEP', 'completed', 'benign', 2.0, 95.0, 'HIGH', '{}', '2026.10', '[]', :ts, :ts)"
            ),
            {"tid": DEFAULT_TENANT_ID, "ts": now_iso},
        )

    command.upgrade(cfg, "head")
    tables = set(inspect(engine).get_table_names())
    assert {"tenant_encryption_keys", "mail_connectors", "ingested_messages"}.issubset(tables)

    rls_sql = "\n".join(build_postgres_rls_statements(ALL_TENANT_OWNED_TABLES))
    for table in ("tenant_encryption_keys", "mail_connectors", "ingested_messages"):
        assert table in ALL_TENANT_OWNED_TABLES
        assert f"{table}_tenant_isolation" in rls_sql

    with engine.connect() as conn:
        kept = conn.execute(text("SELECT external_id FROM investigations WHERE id = 'inv-p4'")).scalar()
        assert kept == "INV-P4KEEP"

    command.downgrade(cfg, "20261206_async_state")
    tables_after = set(inspect(engine).get_table_names())
    assert {"tenant_encryption_keys", "mail_connectors", "ingested_messages"}.isdisjoint(tables_after)
    engine.dispose()
