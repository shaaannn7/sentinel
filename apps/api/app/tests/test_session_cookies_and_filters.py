"""Tests for HttpOnly session cookies, double-submit CSRF protection, and investigation filters/sorting."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import ACCESS_COOKIE_NAME, CSRF_COOKIE_NAME, REFRESH_COOKIE_NAME
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.db.tenant import ensure_default_organization
from app.main import app
from app.models.email_artifact import EmailArtifact, EmailHeader
from app.models.investigation import Investigation
from app.models.tenant import DEFAULT_TENANT_ID, Membership, User
from app.services.artifact_storage import LocalArtifactStorage
from app.services.identity import hash_password


def _setup_cookie_client(monkeypatch, tmp_path):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "JWT_SECRET", "test-jwt-secret-phase8-cookie-key-32bytes")
    monkeypatch.setattr(app.state.limiter, "enabled", False)

    with TestingSessionLocal() as db:
        ensure_default_organization(db)
        user = User(
            id="usr-p8-1",
            email="analyst-cookie@example.org",
            display_name="Cookie Analyst",
            password_hash=hash_password("CorrectHorseBatteryStaple1!"),
            is_active=True,
        )
        db.add(user)
        db.flush()
        db.add(Membership(organization_id=DEFAULT_TENANT_ID, user_id=user.id, role="analyst"))

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        inv_low = Investigation(
            id="inv-p8-low",
            tenant_id=DEFAULT_TENANT_ID,
            external_id="INV-LOW1",
            status="completed",
            subject="Newsletter summary",
            sender="news@trusted.org",
            verdict="benign",
            risk_score=10.0,
            confidence=0.95,
            confidence_level="HIGH",
            summary="Safe digest",
            created_at=now - timedelta(days=3),
            updated_at=now - timedelta(days=3),
        )
        inv_high = Investigation(
            id="inv-p8-high",
            tenant_id=DEFAULT_TENANT_ID,
            external_id="INV-HIGH1",
            status="completed",
            subject="Urgent Wire Transfer",
            sender="ceo-spoof@evil-lookalike.example",
            verdict="malicious",
            risk_score=85.0,
            confidence=0.98,
            confidence_level="HIGH",
            summary="High risk BEC",
            created_at=now - timedelta(hours=2),
            updated_at=now - timedelta(hours=2),
        )
        db.add_all([inv_low, inv_high])
        db.flush()

        art = EmailArtifact(
            id="art-p8-high",
            tenant_id=DEFAULT_TENANT_ID,
            investigation_id=inv_high.id,
            filename="wire.eml",
            file_path="",
            file_size=128,
            mime_type="message/rfc822",
            sha256="a" * 64,
        )
        db.add(art)
        db.flush()
        db.add(
            EmailHeader(
                tenant_id=DEFAULT_TENANT_ID,
                artifact_id=art.id,
                name="to",
                value="cfo-mailbox@company.example",
            )
        )
        db.commit()

    def _override_get_db():
        with TestingSessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = _override_get_db
    return TestClient(app)


def test_httponly_cookie_session_csrf_and_logout(monkeypatch, tmp_path):
    client = _setup_cookie_client(monkeypatch, tmp_path)
    try:
        with client:
            login_res = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "analyst-cookie@example.org",
                    "password": "CorrectHorseBatteryStaple1!",
                    "tenant_slug": "default",
                },
            )
            assert login_res.status_code == 200
            assert ACCESS_COOKIE_NAME in login_res.cookies
            assert REFRESH_COOKIE_NAME in login_res.cookies
            csrf_token = login_res.cookies.get(CSRF_COOKIE_NAME)
            assert csrf_token

            me_res = client.get("/api/v1/auth/me")
            assert me_res.status_code == 200
            assert me_res.json()["key_name"] == "analyst-cookie@example.org"

            blocked_logout = client.post("/api/v1/auth/logout")
            assert blocked_logout.status_code == 403

            refreshed = client.post(
                "/api/v1/auth/refresh",
                headers={"X-CSRF-Token": csrf_token},
                json={},
            )
            assert refreshed.status_code == 200
            new_csrf = refreshed.cookies.get(CSRF_COOKIE_NAME)
            assert new_csrf

            logout_res = client.post(
                "/api/v1/auth/logout",
                headers={"X-CSRF-Token": new_csrf},
                json={},
            )
            assert logout_res.status_code == 200
            assert logout_res.json()["status"] == "logged_out"

            after_me = client.get("/api/v1/auth/me")
            assert after_me.status_code == 401
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_investigation_queue_filters_and_sorting(monkeypatch, tmp_path):
    client = _setup_cookie_client(monkeypatch, tmp_path)
    try:
        with client:
            login_res = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "analyst-cookie@example.org",
                    "password": "CorrectHorseBatteryStaple1!",
                    "tenant_slug": "default",
                },
            )
            assert login_res.status_code == 200

            asc_res = client.get("/api/v1/investigations?sort_by=risk_score&sort_order=asc")
            assert asc_res.status_code == 200
            items = asc_res.json()["items"]
            assert len(items) == 2
            assert items[0]["id"] == "inv-p8-low"
            assert items[1]["id"] == "inv-p8-high"

            filtered = client.get("/api/v1/investigations?min_score=70&mailbox=cfo-mailbox")
            assert filtered.status_code == 200
            f_items = filtered.json()["items"]
            assert len(f_items) == 1
            assert f_items[0]["id"] == "inv-p8-high"

            cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
            date_res = client.get("/api/v1/investigations", params={"start_date": cutoff})
            assert date_res.status_code == 200
            assert [i["id"] for i in date_res.json()["items"]] == ["inv-p8-high"]
    finally:
        app.dependency_overrides.pop(get_db, None)
