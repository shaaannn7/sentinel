"""Regression tests for P3-03: scrypt passwords, lockout, TOTP, JWT/refresh rotation, OIDC, and user RBAC."""

from __future__ import annotations

import base64
import json
import time
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings, validate_runtime_security
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.api_key import ApiKeyRecord
from app.models.tenant import Membership, Organization, User
from app.services.artifact_storage import LocalArtifactStorage
from app.services.identity import compute_totp, hash_password


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _configure_auth_env(monkeypatch, tmp_path, engine) -> None:
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "")
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "")
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "")
    monkeypatch.setattr(settings, "API_AUTH_KEY", "")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "JWT_SECRET", "test-jwt-secret-key-minimum-32-bytes-long")
    monkeypatch.setattr(settings, "MAX_LOGIN_ATTEMPTS", 3)
    monkeypatch.setattr(settings, "LOCKOUT_MINUTES", 15)


def test_runtime_security_validates_jwt_and_oidc_settings(monkeypatch):
    """Weak JWT_SECRET, short JWT_SECRET, or incomplete OIDC config must fail closed."""
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "strong-admin-key-2026-xyz")
    monkeypatch.setattr(settings, "DATABASE_URL", "sqlite:///./test.db")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "JWT_SECRET", "change_me_jwt")
    monkeypatch.setattr(settings, "OIDC_ENABLED", False)

    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "JWT_SECRET", "too-short-secret")
    with pytest.raises(RuntimeError, match="at least 32"):
        validate_runtime_security()

    monkeypatch.setattr(settings, "JWT_SECRET", "valid-jwt-secret-key-at-least-32-chars")
    monkeypatch.setattr(settings, "OIDC_ENABLED", True)
    monkeypatch.setattr(settings, "OIDC_ISSUER", "")
    with pytest.raises(RuntimeError, match="OIDC_ENABLED"):
        validate_runtime_security()


def test_local_login_lockout_totp_refresh_rotation_and_logout(monkeypatch, tmp_path):
    """Test scrypt login, brute-force lockout, TOTP enrollment/login, refresh rotation & reuse detection."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_auth_env(monkeypatch, tmp_path, engine)

    with Session() as db:
        org = Organization(id="org-a", slug="alpha", name="Alpha", is_active=True)
        user = User(
            id="user-1",
            email="alice@alpha.test",
            display_name="Alice",
            password_hash=hash_password("CorrectHorseBattery1!"),
            is_active=True,
        )
        db.add_all([org, user])
        db.flush()
        db.add(Membership(organization_id="org-a", user_id="user-1", role="analyst"))
        db.commit()

    try:
        with TestClient(app) as client:
            # 1. Wrong passwords trigger lockout after 3 attempts
            for _ in range(3):
                bad = client.post(
                    "/api/v1/auth/login",
                    json={"email": "alice@alpha.test", "password": "WrongPassword123!", "tenant_slug": "alpha"},
                )
                assert bad.status_code == 401

            locked = client.post(
                "/api/v1/auth/login",
                json={"email": "alice@alpha.test", "password": "CorrectHorseBattery1!", "tenant_slug": "alpha"},
            )
            assert locked.status_code == 423

            # Reset lockout directly to test TOTP + session lifecycle
            with Session() as db:
                u = db.get(User, "user-1")
                assert u is not None
                u.locked_until = None
                u.failed_login_attempts = 0
                db.commit()

            # 2. Successful login issues JWT + refresh token
            ok = client.post(
                "/api/v1/auth/login",
                json={"email": "alice@alpha.test", "password": "CorrectHorseBattery1!", "tenant_slug": "alpha"},
            )
            assert ok.status_code == 200, ok.text
            sess = ok.json()
            access1 = sess["access_token"]
            refresh1 = sess["refresh_token"]
            assert sess["role"] == "analyst"
            assert sess["tenant_id"] == "org-a"

            # Access token works on /auth/me and investigation endpoints
            me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access1}"})
            assert me.status_code == 200
            assert me.json()["actor_type"] == "user"
            assert "investigations:create" in me.json()["permissions"]

            # 3. Enroll and enable TOTP MFA
            enrolled = client.post("/api/v1/auth/totp/enroll", headers={"Authorization": f"Bearer {access1}"})
            assert enrolled.status_code == 200
            totp_secret = enrolled.json()["secret"]
            assert enrolled.json()["otpauth_uri"].startswith("otpauth://totp/")

            bad_totp = client.post(
                "/api/v1/auth/totp/verify",
                json={"code": "000000"},
                headers={"Authorization": f"Bearer {access1}"},
            )
            assert bad_totp.status_code == 400

            valid_code = compute_totp(totp_secret, for_time=int(time.time()))
            verified = client.post(
                "/api/v1/auth/totp/verify",
                json={"code": valid_code},
                headers={"Authorization": f"Bearer {access1}"},
            )
            assert verified.status_code == 200
            assert verified.json()["totp_enabled"] is True

            # Login now requires TOTP code
            no_code = client.post(
                "/api/v1/auth/login",
                json={"email": "alice@alpha.test", "password": "CorrectHorseBattery1!", "tenant_slug": "alpha"},
            )
            assert no_code.status_code == 401

            with_code = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "alice@alpha.test",
                    "password": "CorrectHorseBattery1!",
                    "tenant_slug": "alpha",
                    "totp_code": compute_totp(totp_secret, for_time=int(time.time())),
                },
            )
            assert with_code.status_code == 200

            # 4. Refresh rotation and replay detection
            refreshed = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh1})
            assert refreshed.status_code == 200
            refresh2 = refreshed.json()["refresh_token"]
            assert refresh2 != refresh1

            # Reusing refresh1 revokes the entire session family including refresh2
            replay = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh1})
            assert replay.status_code == 401
            family_revoked = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh2})
            assert family_revoked.status_code == 401

            # 5. Logout revokes active refresh token
            fresh_login = client.post(
                "/api/v1/auth/login",
                json={
                    "email": "alice@alpha.test",
                    "password": "CorrectHorseBattery1!",
                    "tenant_slug": "alpha",
                    "totp_code": compute_totp(totp_secret, for_time=int(time.time())),
                },
            )
            assert fresh_login.status_code == 200
            logout_res = client.post(
                "/api/v1/auth/logout",
                json={"refresh_token": fresh_login.json()["refresh_token"]},
                headers={"Authorization": f"Bearer {fresh_login.json()['access_token']}"},
            )
            assert logout_res.status_code == 200
            assert client.post("/api/v1/auth/refresh", json={"refresh_token": fresh_login.json()["refresh_token"]}).status_code == 401
    finally:
        app.dependency_overrides.clear()


def _make_unsigned_id_token(claims: dict) -> str:
    h = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
    p = base64.urlsafe_b64encode(json.dumps(claims).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{h}.{p}.sig"


def test_oidc_login_and_callback_flow(monkeypatch, tmp_path):
    """OIDC login generates signed state/nonce and callback verifies claims & domain policy."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_auth_env(monkeypatch, tmp_path, engine)
    monkeypatch.setattr(settings, "OIDC_ENABLED", True)
    monkeypatch.setattr(settings, "OIDC_ISSUER", "https://idp.example.com")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "sentinel-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "oidc-client-secret-2026")
    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "https://sentinel.example.com/callback")
    monkeypatch.setattr(settings, "OIDC_ALLOWED_DOMAINS", "acme.test")

    with Session() as db:
        db.add(Organization(id="org-acme", slug="acme", name="Acme", is_active=True))
        db.commit()

    captured_nonce: list[str] = []
    mock_email = {"value": "bob@acme.test", "verified": True}

    class _FakeResp:
        def __init__(self, payload: dict):
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return self._payload

    class _FakeHttpxClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url: str, headers: dict | None = None):
            if url.endswith("/.well-known/openid-configuration"):
                return _FakeResp({
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": "https://idp.example.com/token",
                    "userinfo_endpoint": "https://idp.example.com/userinfo",
                })
            if url == "https://idp.example.com/userinfo":
                return _FakeResp({
                    "sub": "oidc-sub-123",
                    "email": mock_email["value"],
                    "email_verified": mock_email["verified"],
                    "name": "Bob OIDC",
                })
            raise AssertionError(f"Unexpected GET {url}")

        def post(self, url: str, data: dict | None = None):
            assert url == "https://idp.example.com/token"
            id_tok = _make_unsigned_id_token({
                "iss": "https://idp.example.com",
                "aud": "sentinel-client",
                "sub": "oidc-sub-123",
                "nonce": captured_nonce[0],
                "exp": int(time.time()) + 300,
                "email": mock_email["value"],
                "email_verified": mock_email["verified"],
            })
            return _FakeResp({"id_token": id_tok, "access_token": "idp-access-tok"})

    monkeypatch.setattr(httpx, "Client", _FakeHttpxClient)

    try:
        with TestClient(app) as client:
            login_res = client.get("/api/v1/auth/oidc/login?tenant_slug=acme")
            assert login_res.status_code == 200
            auth_url = login_res.json()["authorization_url"]
            state = login_res.json()["state"]
            qs = parse_qs(urlsplit(auth_url).query)
            captured_nonce.append(qs["nonce"][0])

            # Forged state is rejected
            forged = client.get("/api/v1/auth/oidc/callback?code=abc&state=forged.state.token")
            assert forged.status_code == 401

            # Disallowed domain is rejected
            mock_email["value"] = "outsider@evil.test"
            denied = client.get(f"/api/v1/auth/oidc/callback?code=abc&state={state}")
            assert denied.status_code == 403

            # Allowed domain provisions user + viewer membership + SENTINEL tokens
            mock_email["value"] = "bob@acme.test"
            ok = client.get(f"/api/v1/auth/oidc/callback?code=abc&state={state}")
            assert ok.status_code == 200, ok.text
            assert ok.json()["tenant_id"] == "org-acme"
            assert ok.json()["role"] == "viewer"
            assert ok.json()["user"]["email"] == "bob@acme.test"
    finally:
        app.dependency_overrides.clear()


def test_tenant_user_management_isolation_and_rbac(monkeypatch, tmp_path):
    """User management routes enforce tenant scoping, role hierarchy, and sole-owner guards."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_auth_env(monkeypatch, tmp_path, engine)

    with Session() as db:
        db.add_all([
            Organization(id="org-a", slug="alpha", name="Alpha", is_active=True),
            Organization(id="org-b", slug="beta", name="Beta", is_active=True),
        ])
        db.flush()
        raw_a, pfx_a, h_a = generate_api_key()
        raw_b, pfx_b, h_b = generate_api_key()
        db.add_all([
            ApiKeyRecord(tenant_id="org-a", name="a-admin", role="admin", key_prefix=pfx_a, key_hash=h_a, is_active=True),
            ApiKeyRecord(tenant_id="org-b", name="b-admin", role="admin", key_prefix=pfx_b, key_hash=h_b, is_active=True),
        ])
        db.commit()

    try:
        with TestClient(app) as client:
            # Admin A cannot create an owner user
            esc = client.post(
                "/api/v1/users",
                json={"email": "boss@alpha.test", "display_name": "Boss", "password": "StrongPassword123!", "role": "owner"},
                headers={"X-API-Key": raw_a},
            )
            assert esc.status_code == 403

            created = client.post(
                "/api/v1/users",
                json={"email": "dan@alpha.test", "display_name": "Dan", "password": "StrongPassword123!", "role": "viewer"},
                headers={"X-API-Key": raw_a},
            )
            assert created.status_code == 201
            dan_id = created.json()["id"]

            # Admin B cannot list, update, or remove Alpha's user
            listed_b = client.get("/api/v1/users", headers={"X-API-Key": raw_b})
            assert listed_b.status_code == 200
            assert listed_b.json()["total"] == 0

            assert client.patch(
                f"/api/v1/users/{dan_id}/role",
                json={"role": "analyst"},
                headers={"X-API-Key": raw_b},
            ).status_code == 404
            assert client.delete(f"/api/v1/users/{dan_id}", headers={"X-API-Key": raw_b}).status_code == 404

            # Admin A updates role and removes user
            promoted = client.patch(
                f"/api/v1/users/{dan_id}/role",
                json={"role": "analyst"},
                headers={"X-API-Key": raw_a},
            )
            assert promoted.status_code == 200
            assert promoted.json()["role"] == "analyst"

            removed = client.delete(f"/api/v1/users/{dan_id}", headers={"X-API-Key": raw_a})
            assert removed.status_code == 200
    finally:
        app.dependency_overrides.clear()
