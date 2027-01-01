"""Regression tests for P5-01: 5a 'Report Phishing' intake, dedup, safe ack, RBAC, and isolation."""

from __future__ import annotations

import base64
from email.message import EmailMessage
from email.mime.message import MIMEMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import hashlib
import hmac
import os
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
from app.models.connector import IngestedMessage
from app.models.investigation import Investigation
from app.models.tenant import AuditLog, Organization
from app.services.artifact_storage import LocalArtifactStorage


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _configure_env(monkeypatch, tmp_path: Path, engine) -> str:
    master_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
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
    monkeypatch.setattr(settings, "STORE_RAW_EMAIL", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)
    monkeypatch.setattr(settings, "CONNECTORS_ENABLED", True)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", master_key)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", "")
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.alpha.test")
    return master_key


def _seed_key(db, *, tenant_id: str, name: str, role: str) -> str:
    raw, pfx, hashed = generate_api_key()
    db.add(ApiKeyRecord(tenant_id=tenant_id, name=name, role=role, key_prefix=pfx, key_hash=hashed, is_active=True))
    db.flush()
    return raw


def _build_attached_forward_eml(marker: str) -> bytes:
    inner = EmailMessage()
    inner["From"] = "security-notice@paypa1-example.test"
    inner["To"] = "employee@alpha.test"
    inner["Subject"] = f"Urgent password reset {marker}"
    inner["Message-ID"] = f"<phish-{marker}@paypa1-example.test>"
    inner["Authentication-Results"] = "mx.alpha.test; spf=fail dkim=fail dmarc=fail"
    inner.set_content(f"Verify password at https://paypa1-example.test/login?id={marker}")

    outer = MIMEMultipart()
    outer["From"] = "reporter@alpha.test"
    outer["To"] = "phish@alpha.test"
    outer["Subject"] = f"Fwd: Suspicious login mail {marker}"
    outer.attach(MIMEText("Reporting this suspicious mail.", "plain"))
    attached_part = MIMEMessage(inner)
    outer.attach(attached_part)
    return outer.as_bytes()


def test_connector_feature_flag_rbac_isolation_and_read_only(monkeypatch, tmp_path: Path):
    """Disabled feature flag fails closed (503); RBAC and cross-tenant isolation hold on connector APIs."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_env(monkeypatch, tmp_path, engine)

    with Session() as db:
        db.add_all([
            Organization(id="org-a", slug="alpha", name="Alpha", is_active=True),
            Organization(id="org-b", slug="beta", name="Beta", is_active=True),
        ])
        db.flush()
        key_a_admin = _seed_key(db, tenant_id="org-a", name="a-admin", role="admin")
        key_a_analyst = _seed_key(db, tenant_id="org-a", name="a-analyst", role="analyst")
        key_b_admin = _seed_key(db, tenant_id="org-b", name="b-admin", role="admin")
        db.commit()

    try:
        with TestClient(app) as client:
            monkeypatch.setattr(settings, "CONNECTORS_ENABLED", False)
            off = client.get("/api/v1/connectors", headers={"X-API-Key": key_a_admin})
            assert off.status_code == 503

            monkeypatch.setattr(settings, "CONNECTORS_ENABLED", True)

            # Analysts cannot manage connectors (403)
            denied = client.post(
                "/api/v1/connectors",
                json={"name": "Intake", "connector_type": "phishing_intake"},
                headers={"X-API-Key": key_a_analyst},
            )
            assert denied.status_code == 403

            # Non-read-only connector explicitly refused
            rw_refused = client.post(
                "/api/v1/connectors",
                json={"name": "Bad", "connector_type": "phishing_intake", "read_only": False},
                headers={"X-API-Key": key_a_admin},
            )
            assert rw_refused.status_code == 400

            created = client.post(
                "/api/v1/connectors",
                json={
                    "name": "Alpha Phish Box",
                    "connector_type": "phishing_intake",
                    "read_only": True,
                    "config": {"intake_address": "phish@alpha.test"},
                    "credentials": {"intake_token": "alpha-secret-token-9999"},
                },
                headers={"X-API-Key": key_a_admin},
            )
            assert created.status_code == 201, created.text
            body = created.json()
            assert body["read_only"] is True
            assert body["credentials_masked"]["intake_token"] == "****9999"
            assert "alpha-secret-token-9999" not in created.text
            conn_id = body["id"]

            # Cross-tenant isolation returns 404 / empty list
            assert client.get(f"/api/v1/connectors/{conn_id}", headers={"X-API-Key": key_b_admin}).status_code == 404
            assert client.get("/api/v1/connectors", headers={"X-API-Key": key_b_admin}).json()["total"] == 0

            # Test connection sets healthy status cleanly
            tested = client.post(f"/api/v1/connectors/{conn_id}/test", headers={"X-API-Key": key_a_admin})
            assert tested.status_code == 200
            assert tested.json()["ok"] is True
            assert tested.json()["health_status"] == "healthy"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_report_phishing_attached_inline_dedup_hmac_and_safe_ack(monkeypatch, tmp_path: Path):
    """5a extracts message/rfc822 & inline forwards, dedups by Message-ID/hash, verifies HMAC, and never reflects untrusted content."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    _configure_env(monkeypatch, tmp_path, engine)

    with Session() as db:
        db.add(Organization(id="org-phish", slug="phish", name="PhishOrg", is_active=True))
        db.flush()
        key_admin = _seed_key(db, tenant_id="org-phish", name="p-admin", role="admin")
        db.commit()

    try:
        with TestClient(app) as client:
            secret = "hmac-shared-secret-2026-abc"
            conn = client.post(
                "/api/v1/connectors",
                json={
                    "name": "SOC Forward Intake",
                    "connector_type": "phishing_intake",
                    "credentials": {"webhook_secret": secret, "intake_token": "tok-phish-5555"},
                },
                headers={"X-API-Key": key_admin},
            )
            assert conn.status_code == 201
            conn_id = conn.json()["id"]

            # 1) Attached message/rfc822 via HMAC signature without API key
            attached_bytes = _build_attached_forward_eml("case-attached")
            bad_sig = client.post(
                "/api/v1/ingestion/report-phishing",
                content=attached_bytes,
                headers={
                    "Content-Type": "message/rfc822",
                    "X-Sentinel-Connector-Id": conn_id,
                    "X-Sentinel-Signature": "sha256=deadbeef",
                },
            )
            assert bad_sig.status_code == 401

            good_sig = "sha256=" + hmac.new(secret.encode("utf-8"), attached_bytes, hashlib.sha256).hexdigest()
            res1 = client.post(
                "/api/v1/ingestion/report-phishing",
                content=attached_bytes,
                headers={
                    "Content-Type": "message/rfc822",
                    "X-Sentinel-Connector-Id": conn_id,
                    "X-Sentinel-Signature": good_sig,
                },
            )
            assert res1.status_code == 200, res1.text
            d1 = res1.json()
            assert d1["duplicate"] is False
            assert d1["source_type"] == "attached_rfc822"
            assert d1["internet_message_id"] == "<phish-case-attached@paypa1-example.test>"
            assert d1["acknowledgment"]["recipient"] == "reporter@alpha.test"

            inv_detail = client.get(f"/api/v1/investigations/{d1['investigation_id']}", headers={"X-API-Key": key_admin}).json()
            assert inv_detail["sender"] == "security-notice@paypa1-example.test"
            assert inv_detail["verdict"] == "phishing"

            # 2) Same Message-ID wrapped in a different outer forward -> deduplicated cleanly!
            outer2 = MIMEMultipart()
            outer2["From"] = "another-reporter@alpha.test"
            outer2["To"] = "phish@alpha.test"
            outer2["Subject"] = "Fwd again"
            inner2 = EmailMessage()
            inner2["From"] = "security-notice@paypa1-example.test"
            inner2["To"] = "employee@alpha.test"
            inner2["Subject"] = "Different whitespace or outer wrapper"
            inner2["Message-ID"] = "<phish-case-attached@paypa1-example.test>"
            inner2.set_content("Verify https://paypa1-example.test/login?id=case-attached")
            outer2.attach(MIMEMessage(inner2))
            dup_res = client.post(
                "/api/v1/ingestion/report-phishing",
                files={"file": ("fwd.eml", outer2.as_bytes(), "message/rfc822")},
                headers={"X-API-Key": key_admin, "X-Sentinel-Connector-Id": conn_id},
            )
            assert dup_res.status_code == 200
            assert dup_res.json()["duplicate"] is True
            assert dup_res.json()["investigation_id"] == d1["investigation_id"]

            # 3) Inline forward containing hostile XSS / CRLF payload -> extracted and ack stays injection-safe
            inline_bytes = (
                "From: victim@alpha.test\r\n"
                "To: phish@alpha.test\r\n"
                "Subject: Fwd: <script>alert(1)</script>\r\n"
                "MIME-Version: 1.0\r\n"
                "Content-Type: text/plain; charset=utf-8\r\n"
                "\r\n"
                "FYI see below\n\n"
                "---------- Forwarded message ---------\n"
                "From: attacker@paypa1-example.test\n"
                "To: victim@alpha.test\n"
                "Subject: <img src=x onerror=alert(9)> Verify account\n"
                "\n"
                "Reset password here: https://evil-untrusted.example/steal\n"
            ).encode("utf-8")
            res_inline = client.post(
                "/api/v1/ingestion/report-phishing",
                content=inline_bytes,
                headers={
                    "Content-Type": "message/rfc822",
                    "X-Sentinel-Connector-Id": conn_id,
                    "X-Sentinel-Intake-Token": "tok-phish-5555",
                },
            )
            assert res_inline.status_code == 200, res_inline.text
            d_in = res_inline.json()
            assert d_in["source_type"] == "inline_forward"
            assert d_in["duplicate"] is False
            ack_text = f"{d_in['acknowledgment']['subject']} {d_in['acknowledgment']['body']}"
            assert "<script>" not in ack_text
            assert "onerror=" not in ack_text
            assert "evil-untrusted.example" not in ack_text

            # 4) Rotate tenant keys cleanly and verify connector intake token still works
            rot = client.post("/api/v1/connectors/rotate-keys", headers={"X-API-Key": key_admin})
            assert rot.status_code == 200
            assert rot.json()["key_version"] == 2
            assert rot.json()["rotated_connectors"] == 1

            res_dup_sha = client.post(
                "/api/v1/ingestion/report-phishing",
                content=inline_bytes,
                headers={
                    "Content-Type": "message/rfc822",
                    "X-Sentinel-Connector-Id": conn_id,
                    "X-Sentinel-Intake-Token": "tok-phish-5555",
                },
            )
            assert res_dup_sha.status_code == 200
            assert res_dup_sha.json()["duplicate"] is True

        with Session() as db:
            assert db.query(Investigation).filter(Investigation.tenant_id == "org-phish").count() == 2
            assert db.query(IngestedMessage).filter(IngestedMessage.tenant_id == "org-phish").count() == 2
            assert (
                db.query(AuditLog)
                .filter(AuditLog.tenant_id == "org-phish", AuditLog.action == "connector.keys_rotated")
                .count()
                == 1
            )
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
