"""Regression tests for P6-04: Analyst Feedback Loop and automatic post-analysis outbound dispatch."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading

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
from app.models.outbound import OutboundDeliveryLog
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


def _configure_env(monkeypatch, tmp_path: Path, engine) -> None:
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
    monkeypatch.setattr(settings, "OUTBOUND_INTEGRATIONS_ENABLED", True)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", master_key)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", "")
    monkeypatch.setattr(settings, "CONNECTOR_ALLOW_INSECURE_LOCAL_HTTP", True)
    monkeypatch.setattr(settings, "PROVIDER_RETRY_ATTEMPTS", 1)
    monkeypatch.setattr(settings, "PROVIDER_RETRY_BASE_SECONDS", 0.01)


def _seed_key(db, *, tenant_id: str, name: str, role: str) -> str:
    raw, pfx, hashed = generate_api_key()
    db.add(ApiKeyRecord(tenant_id=tenant_id, name=name, role=role, key_prefix=pfx, key_hash=hashed, is_active=True))
    db.flush()
    return raw


@contextmanager
def _fake_webhook_receiver():
    received: list[dict] = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            with lock:
                received.append({"path": self.path, "json": json.loads(raw)})
            payload = json.dumps({"ok": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", received
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _sample_phishing_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "security-alert@paypa1-example.test"
    msg["To"] = "target@alpha.test"
    msg["Subject"] = "Urgent account suspension: verify immediately"
    msg["Message-ID"] = "<feedback-phish-1@paypa1-example.test>"
    msg["Authentication-Results"] = "mx.alpha.test; spf=fail dkim=fail dmarc=fail"
    msg.set_content(
        "Your password expired. Login immediately at https://paypa1-example.test/login?id=99 "
        "with your SSN and billing details.\nRAW_FEEDBACK_EMAIL_BODY_SECRET"
    )
    return msg.as_bytes()


def test_analyst_feedback_loop_and_auto_outbound_dispatch(tmp_path: Path, monkeypatch):
    """Verify ground-truth analyst feedback persistence, provenance, RBAC/isolation, and post-upload auto-dispatch."""
    engine, Session = _make_test_db()
    _configure_env(monkeypatch, tmp_path, engine)
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.alpha.test")

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with Session() as db:
            db.add(Organization(id="org-f1", slug="f1", name="F1", is_active=True))
            db.add(Organization(id="org-f2", slug="f2", name="F2", is_active=True))
            db.flush()
            f1_admin = _seed_key(db, tenant_id="org-f1", name="f1-admin", role="admin")
            f1_analyst = _seed_key(db, tenant_id="org-f1", name="f1-analyst", role="analyst")
            f1_viewer = _seed_key(db, tenant_id="org-f1", name="f1-viewer", role="viewer")
            f2_analyst = _seed_key(db, tenant_id="org-f2", name="f2-analyst", role="analyst")
            db.commit()

        with _fake_webhook_receiver() as (base_url, received):
            with TestClient(app) as client:
                # Register Slack integration matching >= 40 score so upload triggers automatic notification
                r_int = client.post(
                    "/api/v1/integrations",
                    headers={"X-API-Key": f1_admin},
                    json={
                        "name": "Auto Alert Slack",
                        "integration_type": "slack",
                        "rules": {"min_risk_score": 40.0},
                        "credentials": {"webhook_url": f"{base_url}/slack-auto"},
                    },
                )
                assert r_int.status_code == 201

                # Upload suspicious/malicious .eml inline -> triggers analysis + automatic Slack delivery
                r_up = client.post(
                    "/api/v1/investigations",
                    headers={"X-API-Key": f1_analyst},
                    files={"file": ("phish.eml", _sample_phishing_eml(), "message/rfc822")},
                )
                assert r_up.status_code == 200
                inv_data = r_up.json()
                inv_id = inv_data["id"]
                assert inv_data["risk_score"] >= 40.0
                assert len(received) == 1
                assert "RAW_FEEDBACK_EMAIL_BODY_SECRET" not in json.dumps(received[0]["json"])

                # Viewer denied feedback POST (403)
                r_v_deny = client.post(
                    f"/api/v1/investigations/{inv_id}/feedback",
                    headers={"X-API-Key": f1_viewer},
                    json={"label": "correct"},
                )
                assert r_v_deny.status_code == 403

                # Cross-tenant feedback denied with 404
                r_iso = client.post(
                    f"/api/v1/investigations/{inv_id}/feedback",
                    headers={"X-API-Key": f2_analyst},
                    json={"label": "false_positive"},
                )
                assert r_iso.status_code == 404

                # Analyst records initial false_positive feedback with reason
                r_fb1 = client.post(
                    f"/api/v1/investigations/{inv_id}/feedback",
                    headers={"X-API-Key": f1_analyst},
                    json={
                        "label": "false_positive",
                        "reason": "Internal phishing simulation domain allowed by SOC",
                    },
                )
                assert r_fb1.status_code == 201
                fb1 = r_fb1.json()
                assert fb1["label"] == "false_positive"
                assert fb1["verdict_at_feedback"] == inv_data["verdict"]
                assert fb1["risk_score_at_feedback"] == round(inv_data["risk_score"], 1)
                assert fb1["score_version"] == inv_data["score_version"]
                assert fb1["model_version"]  # populated from BrainClassifier / AIAudit provenance

                # Same analyst updates label to correct -> idempotent upsert (200)
                r_fb2 = client.post(
                    f"/api/v1/investigations/{inv_id}/feedback",
                    headers={"X-API-Key": f1_analyst},
                    json={"label": "correct", "reason": "Confirmed external credential harvester"},
                )
                assert r_fb2.status_code == 200
                assert r_fb2.json()["label"] == "correct"

                # Viewer can read investigation feedback & tenant feedback feed
                r_inv_fb = client.get(
                    f"/api/v1/investigations/{inv_id}/feedback",
                    headers={"X-API-Key": f1_viewer},
                )
                assert r_inv_fb.status_code == 200
                inv_fb = r_inv_fb.json()
                assert inv_fb["total"] == 1
                assert inv_fb["summary"] == {"correct": 1, "false_positive": 0, "false_negative": 0}

                r_list_fb = client.get(
                    "/api/v1/feedback",
                    params={"label": "correct", "score_version": inv_data["score_version"]},
                    headers={"X-API-Key": f1_viewer},
                )
                assert r_list_fb.status_code == 200
                assert r_list_fb.json()["total"] == 1

                # Tenant F2 sees 0 feedback items
                r_f2_fb = client.get("/api/v1/feedback", headers={"X-API-Key": f2_analyst})
                assert r_f2_fb.status_code == 200
                assert r_f2_fb.json()["total"] == 0

        with Session() as db:
            logs_count = db.query(OutboundDeliveryLog).filter(OutboundDeliveryLog.investigation_id == inv_id).count()
            assert logs_count == 1
            audit_count = (
                db.query(AuditLog)
                .filter(
                    AuditLog.tenant_id == "org-f1",
                    AuditLog.action == "investigation.feedback_recorded",
                    AuditLog.resource_id == inv_id,
                )
                .count()
            )
            assert audit_count == 2
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
