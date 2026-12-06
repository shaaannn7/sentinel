"""Regression tests for P3-02: RBAC permission matrix and strict cross-tenant route isolation."""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings
from app.core.permissions import ALL_PERMISSIONS, has_permission
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.api_key import ApiKeyRecord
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


def _sample_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "analyst@example.net"
    msg["Subject"] = "Tenant Isolation Probe"
    msg["Authentication-Results"] = "mx.example; spf=pass dkim=pass dmarc=pass"
    msg.set_content("Hello team")
    return msg.as_bytes()


def _seed_key(db, *, tenant_id: str, name: str, role: str) -> tuple[str, str]:
    raw_key, key_prefix, key_hash = generate_api_key()
    rec = ApiKeyRecord(
        tenant_id=tenant_id,
        name=name,
        role=role,
        key_prefix=key_prefix,
        key_hash=key_hash,
        is_active=True,
    )
    db.add(rec)
    db.flush()
    return rec.id, raw_key


def test_rbac_permission_matrix():
    """Centralized permissions module matches the documented four-role matrix exactly."""
    expected = {
        "viewer": {"investigations:read", "brain:read"},
        "analyst": {
            "investigations:read",
            "brain:read",
            "investigations:create",
            "investigations:analyze",
            "ai:run",
            "enrich:run",
        },
        "admin": ALL_PERMISSIONS - {"tenant:offboard"},
        "owner": set(ALL_PERMISSIONS),
        "unknown": set(),
    }
    for role, allowed in expected.items():
        for perm in ALL_PERMISSIONS:
            assert has_permission(role, perm) is (perm in allowed), (role, perm)


def test_cross_tenant_investigation_and_brain_isolation(monkeypatch, tmp_path: Path):
    """Org B principals receive 404/empty-list on every investigation and Brain route for Org A resources."""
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
    monkeypatch.setattr(settings, "STORE_RAW_EMAIL", True)

    with Session() as db:
        db.add_all([
            Organization(id="org-alpha", slug="alpha", name="Alpha Corp", is_active=True),
            Organization(id="org-beta", slug="beta", name="Beta Corp", is_active=True),
        ])
        db.flush()
        _, key_a_analyst = _seed_key(db, tenant_id="org-alpha", name="alpha-analyst", role="analyst")
        _, key_a_viewer = _seed_key(db, tenant_id="org-alpha", name="alpha-viewer", role="viewer")
        _, key_b_analyst = _seed_key(db, tenant_id="org-beta", name="beta-analyst", role="analyst")
        _, key_b_viewer = _seed_key(db, tenant_id="org-beta", name="beta-viewer", role="viewer")
        db.commit()

    try:
        with TestClient(app) as client:
            # Viewer cannot create investigation even inside same tenant
            denied_viewer = client.post(
                "/api/v1/investigations",
                files={"file": ("probe.eml", _sample_eml(), "message/rfc822")},
                headers={"X-API-Key": key_a_viewer},
            )
            assert denied_viewer.status_code == 403

            # Org A analyst uploads
            created = client.post(
                "/api/v1/investigations",
                files={"file": ("probe.eml", _sample_eml(), "message/rfc822")},
                headers={"X-API-Key": key_a_analyst},
            )
            assert created.status_code == 200, created.text
            inv_id = created.json()["id"]
            ext_id = created.json()["external_id"]

            # Stored under tenant-partitioned folder
            tenant_dir = tmp_path / "tenants" / "org-alpha"
            assert tenant_dir.is_dir() and any(tenant_dir.iterdir())

            # Org B list returns empty
            listed_b = client.get("/api/v1/investigations", headers={"X-API-Key": key_b_viewer})
            assert listed_b.status_code == 200
            assert listed_b.json()["total"] == 0
            assert listed_b.json()["items"] == []

            # Org B cannot read or mutate Org A investigation across any route
            for method, path in (
                ("GET", f"/api/v1/investigations/{inv_id}"),
                ("GET", f"/api/v1/investigations/{ext_id}"),
                ("GET", f"/api/v1/investigations/{inv_id}/report?format=json"),
                ("GET", f"/api/v1/investigations/{inv_id}/report?format=html"),
                ("GET", f"/api/v1/investigations/{inv_id}/ai-reports"),
                ("GET", f"/api/v1/brain/explain/{inv_id}"),
                ("POST", f"/api/v1/investigations/{inv_id}/analyze"),
                ("POST", f"/api/v1/investigations/{inv_id}/ai-analysis"),
                ("POST", f"/api/v1/investigations/{inv_id}/enrich"),
            ):
                key = key_b_viewer if method == "GET" else key_b_analyst
                resp = client.request(method, path, headers={"X-API-Key": key})
                assert resp.status_code == 404, f"{method} {path} leaked cross-tenant status {resp.status_code}"

            # Org A retains full access
            assert client.get(f"/api/v1/investigations/{inv_id}", headers={"X-API-Key": key_a_viewer}).status_code == 200
            assert client.get(f"/api/v1/brain/explain/{inv_id}", headers={"X-API-Key": key_a_viewer}).status_code == 200
            assert client.post(f"/api/v1/investigations/{inv_id}/analyze", headers={"X-API-Key": key_a_analyst}).status_code == 200
            assert client.post(f"/api/v1/investigations/{inv_id}/ai-analysis", headers={"X-API-Key": key_a_analyst}).status_code == 200
            assert client.get(f"/api/v1/investigations/{inv_id}/ai-reports", headers={"X-API-Key": key_a_viewer}).status_code == 200
            assert client.post(f"/api/v1/investigations/{inv_id}/enrich", headers={"X-API-Key": key_a_analyst}).status_code == 200
    finally:
        app.dependency_overrides.clear()


def test_cross_tenant_api_key_isolation_and_no_escalation(monkeypatch, tmp_path: Path):
    """Admins only manage keys inside their own tenant and cannot mint higher-role keys."""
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

    with Session() as db:
        db.add_all([
            Organization(id="org-alpha", slug="alpha", name="Alpha Corp", is_active=True),
            Organization(id="org-beta", slug="beta", name="Beta Corp", is_active=True),
        ])
        db.flush()
        admin_a_id, key_admin_a = _seed_key(db, tenant_id="org-alpha", name="alpha-admin", role="admin")
        admin_b_id, key_admin_b = _seed_key(db, tenant_id="org-beta", name="beta-admin", role="admin")
        db.commit()

    try:
        with TestClient(app) as client:
            # Admin cannot escalate to owner key
            esc = client.post(
                "/api/v1/auth/keys",
                json={"name": "escalated", "role": "owner"},
                headers={"X-API-Key": key_admin_a},
            )
            assert esc.status_code == 403

            # Admin A issues an analyst key in Alpha
            created = client.post(
                "/api/v1/auth/keys",
                json={"name": "alpha-worker", "role": "analyst"},
                headers={"X-API-Key": key_admin_a},
            )
            assert created.status_code == 201
            worker_id = created.json()["id"]
            assert created.json()["tenant_id"] == "org-alpha"

            # Admin B sees only Beta keys
            listed_b = client.get("/api/v1/auth/keys", headers={"X-API-Key": key_admin_b})
            assert listed_b.status_code == 200
            ids_b = {item["id"] for item in listed_b.json()["items"]}
            assert ids_b == {admin_b_id}
            assert admin_a_id not in ids_b
            assert worker_id not in ids_b

            # Admin B gets 404 rotating or revoking Alpha's key
            assert client.post(f"/api/v1/auth/keys/{worker_id}/rotate", headers={"X-API-Key": key_admin_b}).status_code == 404
            assert client.post(f"/api/v1/auth/keys/{worker_id}/revoke", headers={"X-API-Key": key_admin_b}).status_code == 404

            # Admin A can rotate and revoke Alpha's key
            rotated = client.post(f"/api/v1/auth/keys/{worker_id}/rotate", headers={"X-API-Key": key_admin_a})
            assert rotated.status_code == 200
            new_id = rotated.json()["id"]
            assert client.post(f"/api/v1/auth/keys/{new_id}/revoke", headers={"X-API-Key": key_admin_a}).status_code == 200
    finally:
        app.dependency_overrides.clear()


def test_inactive_org_and_per_tenant_store_raw_email(monkeypatch, tmp_path: Path):
    """Inactive orgs are blocked with 403, and org.store_raw_email=False skips disk writes."""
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
    monkeypatch.setattr(settings, "STORE_RAW_EMAIL", True)

    with Session() as db:
        db.add_all([
            Organization(id="org-no-raw", slug="no-raw", name="No Raw Org", store_raw_email=False, is_active=True),
            Organization(id="org-disabled", slug="disabled", name="Disabled Org", is_active=False),
        ])
        db.flush()
        _, key_no_raw = _seed_key(db, tenant_id="org-no-raw", name="no-raw-analyst", role="analyst")
        _, key_disabled = _seed_key(db, tenant_id="org-disabled", name="disabled-analyst", role="analyst")
        db.commit()

    try:
        with TestClient(app) as client:
            blocked = client.get("/api/v1/investigations", headers={"X-API-Key": key_disabled})
            assert blocked.status_code == 403

            created = client.post(
                "/api/v1/investigations",
                files={"file": ("no_raw.eml", _sample_eml(), "message/rfc822")},
                headers={"X-API-Key": key_no_raw},
            )
            assert created.status_code == 200
            assert not list(tmp_path.rglob("*.eml"))
    finally:
        app.dependency_overrides.clear()
