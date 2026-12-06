"""Regression tests for P3-04: append-only audit logging, filtering, export, sanitization, and isolation."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.api_key import ApiKeyRecord
from app.models.tenant import AuditLog, Membership, Organization, User
from app.services.artifact_storage import LocalArtifactStorage
from app.services.audit import record_audit_log, sanitize_audit_details
from app.services.identity import compute_totp, hash_password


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
    monkeypatch.setattr(settings, "JWT_SECRET", "audit-test-jwt-secret-key-at-least-32-chars")
    monkeypatch.setattr(settings, "MAX_LOGIN_ATTEMPTS", 2)
    monkeypatch.setattr(settings, "LOCKOUT_MINUTES", 15)


def test_sanitize_audit_details_strips_secrets_and_raw_email_content():
    """Audit detail sanitizer strips passwords, tokens, API keys, and raw email headers/bodies."""
    cleaned = sanitize_audit_details({
        "verdict": "malicious",
        "risk_score": 72.5,
        "password": "SuperSecretPassword1!",
        "raw_email": "From: attacker@evil.test\r\nSubject: Phish\r\n\r\nSecret body",
        "email_body": "Secret body",
        "raw_headers": "Received: ...",
        "api_key": "snt_secret_key_value",
        "access_token": "jwt.token.here",
        "refresh_token": "refresh.secret.here",
        "totp_secret": "BASE32SECRET",
        "notes": "x" * 400,
    })
    assert cleaned["verdict"] == "malicious"
    assert cleaned["risk_score"] == 72.5
    assert len(cleaned["notes"]) == 256
    for forbidden in (
        "password",
        "raw_email",
        "email_body",
        "raw_headers",
        "api_key",
        "access_token",
        "refresh_token",
        "totp_secret",
    ):
        assert forbidden not in cleaned


def test_audit_log_capture_filtering_export_isolation_and_immutability(monkeypatch, tmp_path):
    """End-to-end test covering capture across sensitive actions, filters, export, isolation, and append-only guard."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_env(monkeypatch, tmp_path, engine)
    monkeypatch.setattr("app.brain.orchestrator.Brain.retrain", lambda: {})

    raw_admin_a, pfx_a, hash_a = generate_api_key()
    raw_analyst_a, pfx_ana_a, hash_ana_a = generate_api_key()
    raw_viewer_a, pfx_view_a, hash_view_a = generate_api_key()
    raw_admin_b, pfx_b, hash_b = generate_api_key()

    secret_body_marker = "CONFIDENTIAL_BODY_MARKER_DO_NOT_AUDIT"
    secret_password = "AuditUserPassword123!"

    with Session() as db:
        db.add_all([
            Organization(id="org-a", slug="alpha", name="Alpha", is_active=True),
            Organization(id="org-b", slug="beta", name="Beta", is_active=True),
        ])
        db.flush()
        db.add_all([
            ApiKeyRecord(tenant_id="org-a", name="a-admin", role="admin", key_prefix=pfx_a, key_hash=hash_a, is_active=True),
            ApiKeyRecord(tenant_id="org-a", name="a-analyst", role="analyst", key_prefix=pfx_ana_a, key_hash=hash_ana_a, is_active=True),
            ApiKeyRecord(tenant_id="org-a", name="a-viewer", role="viewer", key_prefix=pfx_view_a, key_hash=hash_view_a, is_active=True),
            ApiKeyRecord(tenant_id="org-b", name="b-admin", role="admin", key_prefix=pfx_b, key_hash=hash_b, is_active=True),
        ])
        user = User(
            id="user-alpha-1",
            email="sec@alpha.test",
            display_name="SecOps",
            password_hash=hash_password(secret_password),
            is_active=True,
        )
        db.add(user)
        db.flush()
        db.add(Membership(organization_id="org-a", user_id="user-alpha-1", role="admin"))
        db.commit()

    try:
        with TestClient(app) as client:
            # 1. Failed login -> lockout -> reset -> login -> TOTP -> logout
            assert client.post(
                "/api/v1/auth/login",
                json={"email": "sec@alpha.test", "password": "WrongPassword1!", "tenant_slug": "alpha"},
            ).status_code == 401
            assert client.post(
                "/api/v1/auth/login",
                json={"email": "sec@alpha.test", "password": "WrongPassword2!", "tenant_slug": "alpha"},
            ).status_code == 401
            assert client.post(
                "/api/v1/auth/login",
                json={"email": "sec@alpha.test", "password": secret_password, "tenant_slug": "alpha"},
            ).status_code == 423

            with Session() as db:
                u = db.get(User, "user-alpha-1")
                assert u is not None
                u.locked_until = None
                u.failed_login_attempts = 0
                db.commit()

            login_res = client.post(
                "/api/v1/auth/login",
                json={"email": "sec@alpha.test", "password": secret_password, "tenant_slug": "alpha"},
            )
            assert login_res.status_code == 200
            access_tok = login_res.json()["access_token"]
            refresh_tok = login_res.json()["refresh_token"]

            totp_enroll = client.post("/api/v1/auth/totp/enroll", headers={"Authorization": f"Bearer {access_tok}"})
            assert totp_enroll.status_code == 200
            totp_secret = totp_enroll.json()["secret"]
            assert client.post(
                "/api/v1/auth/totp/verify",
                json={"code": compute_totp(totp_secret, for_time=int(time.time()))},
                headers={"Authorization": f"Bearer {access_tok}"},
            ).status_code == 200
            assert client.post(
                "/api/v1/auth/logout",
                json={"refresh_token": refresh_tok},
                headers={"Authorization": f"Bearer {access_tok}"},
            ).status_code == 200

            # 2. Key create / rotate / revoke
            created_key = client.post(
                "/api/v1/auth/keys",
                json={"name": "=cmd|' /C calc'!A0", "role": "viewer"},
                headers={"X-API-Key": raw_admin_a},
            )
            assert created_key.status_code == 201
            kid = created_key.json()["id"]
            raw_new_key = created_key.json()["api_key"]
            rotated_key = client.post(f"/api/v1/auth/keys/{kid}/rotate", headers={"X-API-Key": raw_admin_a})
            assert rotated_key.status_code == 200
            rot_id = rotated_key.json()["id"]
            raw_rot_key = rotated_key.json()["api_key"]
            assert client.post(f"/api/v1/auth/keys/{rot_id}/revoke", headers={"X-API-Key": raw_admin_a}).status_code == 200

            # 3. User create / role update / delete
            created_u = client.post(
                "/api/v1/users",
                json={"email": "member@alpha.test", "display_name": "Member", "password": "MemberPassword123!", "role": "viewer"},
                headers={"X-API-Key": raw_admin_a},
            )
            assert created_u.status_code == 201
            member_id = created_u.json()["id"]
            assert client.patch(
                f"/api/v1/users/{member_id}/role",
                json={"role": "analyst"},
                headers={"X-API-Key": raw_admin_a},
            ).status_code == 200
            assert client.delete(f"/api/v1/users/{member_id}", headers={"X-API-Key": raw_admin_a}).status_code == 200

            # 4. Investigation upload + report export + brain retrain
            eml_bytes = (
                "From: sender@alpha.test\r\n"
                "To: victim@alpha.test\r\n"
                "Subject: Confidential Quarterly Notice\r\n"
                "MIME-Version: 1.0\r\n"
                "Content-Type: text/plain; charset=utf-8\r\n"
                "\r\n"
                f"Hello world {secret_body_marker}\r\n"
            ).encode("utf-8")
            inv_res = client.post(
                "/api/v1/investigations",
                files={"file": ("sample.eml", eml_bytes, "message/rfc822")},
                headers={"X-API-Key": raw_analyst_a, "X-Request-ID": "req-inv-audit-1"},
            )
            assert inv_res.status_code == 200
            inv_id = inv_res.json()["id"]
            assert client.get(
                f"/api/v1/investigations/{inv_id}/report?format=json",
                headers={"X-API-Key": raw_viewer_a},
            ).status_code == 200
            assert client.post(
                "/api/v1/brain/retrain",
                headers={"X-API-Key": raw_admin_a},
            ).status_code == 200

            # 5. RBAC enforcement on audit endpoints
            assert client.get("/api/v1/audit-logs", headers={"X-API-Key": raw_viewer_a}).status_code == 403
            assert client.get("/api/v1/audit-logs", headers={"X-API-Key": raw_analyst_a}).status_code == 403
            assert client.get("/api/v1/audit-logs/export", headers={"X-API-Key": raw_analyst_a}).status_code == 403

            # 6. Admin reads and filters audit logs; zero secrets or raw body leaked
            all_logs = client.get("/api/v1/audit-logs?limit=100", headers={"X-API-Key": raw_admin_a})
            assert all_logs.status_code == 200
            body = all_logs.json()
            actions = {item["action"] for item in body["items"]}
            expected_actions = {
                "auth.login.failed",
                "auth.login.locked",
                "auth.login.succeeded",
                "auth.totp.enrolled",
                "auth.totp.enabled",
                "auth.logout",
                "auth.key.created",
                "auth.key.rotated",
                "auth.key.revoked",
                "user.created",
                "user.role_updated",
                "user.removed",
                "investigation.created",
                "investigation.report_exported",
                "brain.retrain.queued",
            }
            assert expected_actions.issubset(actions)

            serialized = json.dumps(body)
            for sensitive in (
                secret_body_marker,
                secret_password,
                "MemberPassword123!",
                totp_secret,
                access_tok,
                refresh_tok,
                raw_admin_a,
                raw_new_key,
                raw_rot_key,
                "Confidential Quarterly Notice",
            ):
                assert sensitive not in serialized

            inv_logs = client.get(
                "/api/v1/audit-logs?action=investigation.created&resource_type=investigation",
                headers={"X-API-Key": raw_admin_a},
            )
            assert inv_logs.status_code == 200
            assert inv_logs.json()["total"] == 1
            assert inv_logs.json()["items"][0]["request_id"] == "req-inv-audit-1"

            # Pagination determinism
            p1 = client.get("/api/v1/audit-logs?skip=0&limit=5", headers={"X-API-Key": raw_admin_a}).json()
            p2 = client.get("/api/v1/audit-logs?skip=5&limit=5", headers={"X-API-Key": raw_admin_a}).json()
            ids1 = {item["id"] for item in p1["items"]}
            ids2 = {item["id"] for item in p2["items"]}
            assert len(ids1) == 5
            assert len(ids2) == 5
            assert ids1.isdisjoint(ids2)

            # Date filter check
            future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
            empty_future = client.get(
                "/api/v1/audit-logs",
                params={"start_date": future},
                headers={"X-API-Key": raw_admin_a},
            )
            assert empty_future.status_code == 200
            assert empty_future.json()["total"] == 0

            # Export JSONL + CSV
            jsonl_res = client.get("/api/v1/audit-logs/export?format=jsonl", headers={"X-API-Key": raw_admin_a})
            assert jsonl_res.status_code == 200
            jsonl_lines = [json.loads(line) for line in jsonl_res.text.strip().splitlines()]
            assert len(jsonl_lines) == body["total"]

            csv_res = client.get("/api/v1/audit-logs/export?format=csv", headers={"X-API-Key": raw_admin_a})
            assert csv_res.status_code == 200
            assert csv_res.text.splitlines()[0].startswith("id,tenant_id,created_at,")

            # Formula neutralization check when actor/resource_id begins with '='
            with Session() as db:
                record_audit_log(
                    db,
                    tenant_id="org-a",
                    action="=HYPERLINK()",
                    resource_type="test",
                    resource_id="=SUM(A1:A2)",
                )
                db.commit()
            csv_formula = client.get("/api/v1/audit-logs/export?format=csv", headers={"X-API-Key": raw_admin_a})
            assert "'=SUM(A1:A2)" in csv_formula.text
            assert "'=HYPERLINK()" in csv_formula.text

            # Cross-tenant isolation: Beta sees 0 Alpha audit entries
            beta_logs = client.get("/api/v1/audit-logs", headers={"X-API-Key": raw_admin_b})
            assert beta_logs.status_code == 200
            assert beta_logs.json()["total"] == 0

            # Append-only guard at ORM level + no update/delete HTTP methods
            assert client.delete("/api/v1/audit-logs", headers={"X-API-Key": raw_admin_a}).status_code == 405
            with Session() as db:
                row = db.query(AuditLog).filter(AuditLog.tenant_id == "org-a").first()
                assert row is not None
                row.action = "tampered"
                with pytest.raises(ValueError, match="append-only"):
                    db.commit()
                db.rollback()
    finally:
        app.dependency_overrides.clear()
