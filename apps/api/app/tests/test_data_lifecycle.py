"""Regression tests for P3-05: delete investigation, tenant storage/retention policy, purge, and offboarding."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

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
from app.models.email_artifact import EmailArtifact
from app.models.investigation import Investigation
from app.models.tenant import DEFAULT_TENANT_ID, AuditLog, Membership, Organization, RefreshTokenRecord, User
from app.services.artifact_storage import LocalArtifactStorage


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _configure_env(monkeypatch, tmp_path: Path, engine) -> None:
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "")
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "")
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "")
    monkeypatch.setattr(settings, "API_AUTH_KEY", "")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "STORE_RAW_EMAIL", True)
    monkeypatch.setattr(settings, "JWT_SECRET", "lifecycle-test-jwt-secret-key-at-least-32-chars")


def _sample_eml(marker: str) -> bytes:
    return (
        "From: sender@alpha.test\r\n"
        "To: target@alpha.test\r\n"
        f"Subject: Lifecycle Test {marker}\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"Message content {marker}.\r\n"
    ).encode("utf-8")


def test_delete_investigation_retention_purge_and_storage_policy(monkeypatch, tmp_path: Path):
    """Test single investigation delete (DB + disk + audit), per-tenant raw storage toggle, and retention purge."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_env(monkeypatch, tmp_path, engine)

    raw_a_admin, pfx_aa, hash_aa = generate_api_key()
    raw_a_analyst, pfx_aan, hash_aan = generate_api_key()
    raw_a_viewer, pfx_av, hash_av = generate_api_key()
    raw_b_admin, pfx_ba, hash_ba = generate_api_key()

    with Session() as db:
        db.add_all([
            Organization(id="org-a", slug="alpha", name="Alpha", is_active=True, store_raw_email=True),
            Organization(id="org-b", slug="beta", name="Beta", is_active=True, store_raw_email=True),
        ])
        db.flush()
        db.add_all([
            ApiKeyRecord(tenant_id="org-a", name="a-admin", role="admin", key_prefix=pfx_aa, key_hash=hash_aa, is_active=True),
            ApiKeyRecord(tenant_id="org-a", name="a-analyst", role="analyst", key_prefix=pfx_aan, key_hash=hash_aan, is_active=True),
            ApiKeyRecord(tenant_id="org-a", name="a-viewer", role="viewer", key_prefix=pfx_av, key_hash=hash_av, is_active=True),
            ApiKeyRecord(tenant_id="org-b", name="b-admin", role="admin", key_prefix=pfx_ba, key_hash=hash_ba, is_active=True),
        ])
        db.commit()

    try:
        with TestClient(app) as client:
            # Create two investigations in Alpha and one in Beta
            inv1 = client.post(
                "/api/v1/investigations",
                files={"file": ("one.eml", _sample_eml("one"), "message/rfc822")},
                headers={"X-API-Key": raw_a_analyst},
            )
            inv2 = client.post(
                "/api/v1/investigations",
                files={"file": ("two.eml", _sample_eml("two"), "message/rfc822")},
                headers={"X-API-Key": raw_a_analyst},
            )
            inv3 = client.post(
                "/api/v1/investigations",
                files={"file": ("three.eml", _sample_eml("three"), "message/rfc822")},
                headers={"X-API-Key": raw_a_analyst},
            )
            inv_b = client.post(
                "/api/v1/investigations",
                files={"file": ("beta.eml", _sample_eml("beta"), "message/rfc822")},
                headers={"X-API-Key": raw_b_admin},
            )
            assert inv1.status_code == 200
            assert inv2.status_code == 200
            assert inv3.status_code == 200
            assert inv_b.status_code == 200

            inv1_id = inv1.json()["id"]
            inv2_id = inv2.json()["id"]
            inv3_id = inv3.json()["id"]
            inv_b_id = inv_b.json()["id"]
            assert "file_path" not in inv1.json()["artifacts"][0]

            with Session() as db:
                inv1_path = Path(db.query(EmailArtifact).filter(EmailArtifact.investigation_id == inv1_id).one().file_path)
                inv2_path = Path(db.query(EmailArtifact).filter(EmailArtifact.investigation_id == inv2_id).one().file_path)
                inv3_path = Path(db.query(EmailArtifact).filter(EmailArtifact.investigation_id == inv3_id).one().file_path)
                inv_b_path = Path(db.query(EmailArtifact).filter(EmailArtifact.investigation_id == inv_b_id).one().file_path)
            assert inv1_path.is_file()
            assert inv2_path.is_file()
            assert inv3_path.is_file()
            assert inv_b_path.is_file()

            # RBAC & cross-tenant protections on DELETE investigation
            assert client.delete(f"/api/v1/investigations/{inv1_id}", headers={"X-API-Key": raw_a_viewer}).status_code == 403
            assert client.delete(f"/api/v1/investigations/{inv1_id}", headers={"X-API-Key": raw_a_analyst}).status_code == 403
            assert client.delete(f"/api/v1/investigations/{inv1_id}", headers={"X-API-Key": raw_b_admin}).status_code == 404
            assert inv1_path.is_file()

            # Alpha admin deletes inv1 -> removed from DB & disk and audited
            deleted = client.delete(f"/api/v1/investigations/{inv1_id}", headers={"X-API-Key": raw_a_admin})
            assert deleted.status_code == 200
            assert deleted.json()["deleted_artifacts"] == 1
            assert not inv1_path.exists()
            assert client.get(f"/api/v1/investigations/{inv1_id}", headers={"X-API-Key": raw_a_admin}).status_code == 404

            # Tenant settings RBAC and updates
            assert client.get("/api/v1/tenant/settings", headers={"X-API-Key": raw_a_analyst}).status_code == 403
            updated = client.patch(
                "/api/v1/tenant/settings",
                json={"store_raw_email": False, "retention_days": 30},
                headers={"X-API-Key": raw_a_admin},
            )
            assert updated.status_code == 200
            assert updated.json()["store_raw_email"] is False
            assert updated.json()["retention_days"] == 30
            assert updated.json()["effective_store_raw_email"] is False

            # Upload under org store_raw_email=False skips storing raw file
            no_raw_inv = client.post(
                "/api/v1/investigations",
                files={"file": ("no_raw.eml", _sample_eml("no-raw"), "message/rfc822")},
                headers={"X-API-Key": raw_a_analyst},
            )
            assert no_raw_inv.status_code == 200
            with Session() as db:
                no_raw_art = db.query(EmailArtifact).filter(EmailArtifact.investigation_id == no_raw_inv.json()["id"]).one()
                assert no_raw_art.file_path == ""

            # Global STORE_RAW_EMAIL=False fails closed even when org flag is True
            monkeypatch.setattr(settings, "STORE_RAW_EMAIL", False)
            re_enabled = client.patch(
                "/api/v1/tenant/settings",
                json={"store_raw_email": True},
                headers={"X-API-Key": raw_a_admin},
            )
            assert re_enabled.status_code == 200
            assert re_enabled.json()["global_store_raw_email"] is False
            assert re_enabled.json()["effective_store_raw_email"] is False
            still_no_raw = client.post(
                "/api/v1/investigations",
                files={"file": ("global_off.eml", _sample_eml("global-off"), "message/rfc822")},
                headers={"X-API-Key": raw_a_analyst},
            )
            assert still_no_raw.status_code == 200
            with Session() as db:
                global_off_art = db.query(EmailArtifact).filter(EmailArtifact.investigation_id == still_no_raw.json()["id"]).one()
                assert global_off_art.file_path == ""

            # Backdate inv2 in Alpha and inv_b in Beta; purge-expired in Alpha removes only inv2
            old_ts = datetime.now(timezone.utc) - timedelta(days=45)
            with Session() as db:
                row_a = db.get(Investigation, inv2_id)
                row_b = db.get(Investigation, inv_b_id)
                assert row_a is not None and row_b is not None
                row_a.created_at = old_ts
                row_b.created_at = old_ts
                db.commit()

            purged = client.post("/api/v1/tenant/purge-expired", headers={"X-API-Key": raw_a_admin})
            assert purged.status_code == 200
            assert purged.json()["deleted_investigations"] == 1
            assert purged.json()["deleted_artifacts"] == 1
            assert not inv2_path.exists()
            assert inv3_path.is_file()
            assert inv_b_path.is_file()
            assert client.get(f"/api/v1/investigations/{inv2_id}", headers={"X-API-Key": raw_a_admin}).status_code == 404
            assert client.get(f"/api/v1/investigations/{inv3_id}", headers={"X-API-Key": raw_a_admin}).status_code == 200
            assert client.get(f"/api/v1/investigations/{inv_b_id}", headers={"X-API-Key": raw_b_admin}).status_code == 200

            # Verify lifecycle actions were audited
            logs = client.get("/api/v1/audit-logs?limit=100", headers={"X-API-Key": raw_a_admin}).json()
            actions = {item["action"] for item in logs["items"]}
            assert {"investigation.deleted", "tenant.settings_updated", "tenant.retention_purged"}.issubset(actions)
    finally:
        app.dependency_overrides.clear()


def test_tenant_offboarding_owner_only_and_default_org_guard(monkeypatch, tmp_path: Path):
    """Owner-only DELETE /api/v1/tenant removes all tenant data/files cleanly without affecting other orgs."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_env(monkeypatch, tmp_path, engine)

    raw_a_owner, pfx_ao, hash_ao = generate_api_key()
    raw_a_admin, pfx_aa, hash_aa = generate_api_key()
    raw_b_owner, pfx_bo, hash_bo = generate_api_key()
    raw_def_owner, pfx_do, hash_do = generate_api_key()

    with Session() as db:
        db.add_all([
            Organization(id=DEFAULT_TENANT_ID, slug="default", name="Default Organization", is_active=True),
            Organization(id="org-a", slug="alpha", name="Alpha", is_active=True),
            Organization(id="org-b", slug="beta", name="Beta", is_active=True),
        ])
        db.flush()
        user_a = User(id="ua-1", email="owner@alpha.test", display_name="Alpha Owner", is_active=True)
        db.add(user_a)
        db.flush()
        db.add(Membership(organization_id="org-a", user_id="ua-1", role="owner"))
        db.add(RefreshTokenRecord(
            organization_id="org-a",
            user_id="ua-1",
            token_hash="dummyhash-offboard-1",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
        ))
        db.add_all([
            ApiKeyRecord(tenant_id=DEFAULT_TENANT_ID, name="def-owner", role="owner", key_prefix=pfx_do, key_hash=hash_do, is_active=True),
            ApiKeyRecord(tenant_id="org-a", name="a-owner", role="owner", key_prefix=pfx_ao, key_hash=hash_ao, is_active=True),
            ApiKeyRecord(tenant_id="org-a", name="a-admin", role="admin", key_prefix=pfx_aa, key_hash=hash_aa, is_active=True),
            ApiKeyRecord(tenant_id="org-b", name="b-owner", role="owner", key_prefix=pfx_bo, key_hash=hash_bo, is_active=True),
        ])
        db.commit()

    try:
        with TestClient(app) as client:
            inv_a = client.post(
                "/api/v1/investigations",
                files={"file": ("alpha.eml", _sample_eml("alpha"), "message/rfc822")},
                headers={"X-API-Key": raw_a_owner},
            )
            inv_b = client.post(
                "/api/v1/investigations",
                files={"file": ("beta.eml", _sample_eml("beta"), "message/rfc822")},
                headers={"X-API-Key": raw_b_owner},
            )
            assert inv_a.status_code == 200
            assert inv_b.status_code == 200
            with Session() as db:
                path_a = Path(db.query(EmailArtifact).filter(EmailArtifact.investigation_id == inv_a.json()["id"]).one().file_path)
                path_b = Path(db.query(EmailArtifact).filter(EmailArtifact.investigation_id == inv_b.json()["id"]).one().file_path)
            assert path_a.is_file() and path_b.is_file()

            # Admin (non-owner) cannot offboard
            assert client.delete("/api/v1/tenant", headers={"X-API-Key": raw_a_admin}).status_code == 403

            # Default org requires explicit confirm_default=true
            assert client.delete("/api/v1/tenant", headers={"X-API-Key": raw_def_owner}).status_code == 400

            # Owner of Alpha offboards Alpha completely
            off = client.delete("/api/v1/tenant", headers={"X-API-Key": raw_a_owner})
            assert off.status_code == 200
            assert off.json()["tenant_id"] == "org-a"
            assert off.json()["deleted_investigations"] == 1
            assert off.json()["deleted_artifacts"] == 1
            assert not path_a.exists()
            assert not (tmp_path / "tenants" / "org-a").exists()

            # Alpha records are completely gone from DB, Beta records intact
            with Session() as db:
                assert db.get(Organization, "org-a") is None
                assert db.query(Investigation).filter(Investigation.tenant_id == "org-a").count() == 0
                assert db.query(EmailArtifact).filter(EmailArtifact.tenant_id == "org-a").count() == 0
                assert db.query(ApiKeyRecord).filter(ApiKeyRecord.tenant_id == "org-a").count() == 0
                assert db.query(Membership).filter(Membership.organization_id == "org-a").count() == 0
                assert db.query(RefreshTokenRecord).filter(RefreshTokenRecord.organization_id == "org-a").count() == 0
                assert db.query(AuditLog).filter(AuditLog.tenant_id == "org-a").count() == 0

            # Alpha keys no longer authenticate, Beta still works cleanly
            assert client.get("/api/v1/investigations", headers={"X-API-Key": raw_a_owner}).status_code == 401
            assert client.get("/api/v1/investigations", headers={"X-API-Key": raw_b_owner}).status_code == 200
            assert path_b.is_file()
    finally:
        app.dependency_overrides.clear()
