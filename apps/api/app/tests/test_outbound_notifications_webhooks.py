"""Regression tests for P6-01: Slack, Microsoft Teams, HMAC webhooks, defanging, routing, and retries."""

from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.analysis import Evidence
from app.models.api_key import ApiKeyRecord
from app.models.connector import IngestedMessage, MailConnector
from app.models.email_artifact import EmailArtifact, EmailHeader, Indicator
from app.models.investigation import Investigation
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
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)
    monkeypatch.setattr(settings, "CONNECTORS_ENABLED", False)
    monkeypatch.setattr(settings, "OUTBOUND_INTEGRATIONS_ENABLED", True)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", master_key)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", "")
    monkeypatch.setattr(settings, "CONNECTOR_ALLOW_INSECURE_LOCAL_HTTP", True)
    monkeypatch.setattr(settings, "PROVIDER_RETRY_ATTEMPTS", 2)
    monkeypatch.setattr(settings, "PROVIDER_RETRY_BASE_SECONDS", 0.01)
    monkeypatch.setattr(settings, "UI_BASE_URL", "https://sentinel.example.local")


def _seed_key(db, *, tenant_id: str, name: str, role: str) -> str:
    raw, pfx, hashed = generate_api_key()
    db.add(ApiKeyRecord(tenant_id=tenant_id, name=name, role=role, key_prefix=pfx, key_hash=hashed, is_active=True))
    db.flush()
    return raw


@contextmanager
def _fake_outbound_receiver():
    state: dict = {
        "slack": [],
        "teams": [],
        "webhook": [],
        "webhook_fail_once": True,
    }
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length)
            headers = {k.lower(): v for k, v in self.headers.items()}

            with lock:
                if self.path == "/slack":
                    state["slack"].append({"headers": headers, "raw": raw_body, "json": json.loads(raw_body)})
                    self._reply(200, {"ok": True})
                    return
                if self.path == "/teams":
                    state["teams"].append({"headers": headers, "raw": raw_body, "json": json.loads(raw_body)})
                    self._reply(200, {"status": "accepted"})
                    return
                if self.path == "/webhook":
                    state["webhook"].append({"headers": headers, "raw": raw_body, "json": json.loads(raw_body)})
                    if state["webhook_fail_once"]:
                        state["webhook_fail_once"] = False
                        self._reply(503, {"error": "temporary overload"})
                        return
                    self._reply(202, {"accepted": True})
                    return
                self._reply(404, {"error": "unknown endpoint"})

        def _reply(self, code: int, body: dict):
            payload = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _seed_sample_investigation(
    db,
    *,
    tenant_id: str,
    verdict: str = "malicious",
    risk_score: float = 128.0,
    connector_id: str | None = None,
    mailbox: str = "vip@alpha.test",
) -> Investigation:
    inv_id = str(uuid.uuid4())
    inv = Investigation(
        id=inv_id,
        tenant_id=tenant_id,
        external_id=f"INV-{inv_id[:6].upper()}",
        status="completed",
        subject="Action required: verify https://evil-phish.test/reset from dropper@evil-phish.test",
        sender="attacker@evil-phish.test",
        verdict=verdict,
        risk_score=risk_score,
        confidence=92.0,
        confidence_level="HIGH",
        score_version="2026.10",
    )
    db.add(inv)
    db.flush()

    art = EmailArtifact(
        id=str(uuid.uuid4()),
        tenant_id=tenant_id,
        investigation_id=inv.id,
        filename="phish.eml",
        file_path=f"{tenant_id}/phish.eml",
        file_size=512,
        sha256=hashlib.sha256(inv.id.encode()).hexdigest(),
        plain_body="RAW_SECRET_BODY_DO_NOT_LEAK https://secret-body-only.test/steal",
        html_body="<p>RAW_SECRET_HTML_DO_NOT_LEAK</p>",
    )
    db.add(art)
    db.flush()
    db.add(
        EmailHeader(
            tenant_id=tenant_id,
            artifact_id=art.id,
            name="To",
            value=mailbox,
        )
    )
    for idx in range(1, 5):
        db.add(
            Evidence(
                id=f"EV-{inv_id[:6]}-{idx}",
                tenant_id=tenant_id,
                investigation_id=inv.id,
                type="url_phish",
                source="deterministic",
                value=f"http://dropper-{idx}.example.org/payload?x={idx}",
                description=f"Evidence #{idx}: visit http://dropper-{idx}.example.org or 203.0.113.{idx}",
            )
        )
    db.add(
        Indicator(
            tenant_id=tenant_id,
            investigation_id=inv.id,
            type="URL",
            raw_value="https://evil-phish.test/reset",
            normalized_value="https://evil-phish.test/reset",
            threat_verdict="malicious",
            reputation_score=95.0,
        )
    )
    if connector_id is not None:
        db.add(
            IngestedMessage(
                tenant_id=tenant_id,
                connector_id=connector_id,
                investigation_id=inv.id,
                external_message_id=f"ext-{inv_id}",
                internet_message_id=f"<{inv_id}@alpha.test>",
                content_sha256=hashlib.sha256(f"msg-{inv_id}".encode()).hexdigest(),
                source_type="m365",
            )
        )
    db.flush()
    return inv


def test_slack_teams_webhooks_defanging_hmac_retries_and_isolation(tmp_path: Path, monkeypatch):
    """End-to-end P6-01 verification: feature gate, SSRF block, defanging, routing, HMAC & retries, tenant isolation."""
    engine, Session = _make_test_db()
    _configure_env(monkeypatch, tmp_path, engine)

    def _override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    try:
        with Session() as db:
            db.add(Organization(id="org-alpha", slug="alpha", name="Alpha", is_active=True))
            db.add(Organization(id="org-beta", slug="beta", name="Beta", is_active=True))
            db.flush()
            alpha_admin = _seed_key(db, tenant_id="org-alpha", name="a-admin", role="admin")
            alpha_analyst = _seed_key(db, tenant_id="org-alpha", name="a-analyst", role="analyst")
            beta_admin = _seed_key(db, tenant_id="org-beta", name="b-admin", role="admin")

            conn = MailConnector(
                id="conn-m365-alpha",
                tenant_id="org-alpha",
                name="M365 VIP",
                connector_type="m365",
                enabled=True,
                read_only=True,
                config={"mailbox": "vip@alpha.test"},
            )
            db.add(conn)
            db.flush()

            malicious_inv = _seed_sample_investigation(
                db,
                tenant_id="org-alpha",
                verdict="malicious",
                risk_score=128.0,  # verify clamping to 100.0
                connector_id=conn.id,
                mailbox="vip@alpha.test",
            )
            benign_inv = _seed_sample_investigation(
                db,
                tenant_id="org-alpha",
                verdict="benign",
                risk_score=5.0,
                connector_id=None,
                mailbox="general@alpha.test",
            )
            db.commit()
            mal_id = malicious_inv.id
            ben_id = benign_inv.id

        with _fake_outbound_receiver() as (base_url, state):
            with TestClient(app) as client:
                # 1. Fail-closed feature flag check
                monkeypatch.setattr(settings, "OUTBOUND_INTEGRATIONS_ENABLED", False)
                r_off = client.get("/api/v1/integrations", headers={"X-API-Key": alpha_admin})
                assert r_off.status_code == 503
                monkeypatch.setattr(settings, "OUTBOUND_INTEGRATIONS_ENABLED", True)

                # 2. RBAC enforcement (analyst cannot read/manage integrations)
                r_rbac = client.get("/api/v1/integrations", headers={"X-API-Key": alpha_analyst})
                assert r_rbac.status_code == 403

                # 3. SSRF endpoint blocked
                r_ssrf = client.post(
                    "/api/v1/integrations",
                    headers={"X-API-Key": alpha_admin},
                    json={
                        "name": "Bad SSRF",
                        "integration_type": "webhook",
                        "config": {"url": "http://169.254.169.254/latest/meta-data"},
                        "credentials": {"signing_secret": "s12345678"},
                    },
                )
                assert r_ssrf.status_code == 400

                # 4. Create Slack, Teams, and HMAC Webhook integrations with routing rules
                slack_secret_url = f"{base_url}/slack"
                teams_secret_url = f"{base_url}/teams"
                signing_secret = "whsec_super_secret_hmac_9999"

                r_slack = client.post(
                    "/api/v1/integrations",
                    headers={"X-API-Key": alpha_admin},
                    json={
                        "name": "SOC Slack",
                        "integration_type": "slack",
                        "rules": {
                            "verdicts": ["malicious"],
                            "min_risk_score": 70.0,
                            "connector_ids": ["conn-m365-alpha"],
                            "mailboxes": ["vip@alpha.test"],
                        },
                        "credentials": {"webhook_url": slack_secret_url},
                    },
                )
                assert r_slack.status_code == 201
                slack_id = r_slack.json()["id"]
                assert slack_secret_url not in r_slack.text
                assert r_slack.json()["credentials_masked"]["webhook_url"].startswith("****")

                r_teams = client.post(
                    "/api/v1/integrations",
                    headers={"X-API-Key": alpha_admin},
                    json={
                        "name": "SOC Teams",
                        "integration_type": "teams",
                        "rules": {"verdicts": ["malicious", "suspicious"], "min_risk_score": 50.0},
                        "credentials": {"webhook_url": teams_secret_url},
                    },
                )
                assert r_teams.status_code == 201

                r_wh = client.post(
                    "/api/v1/integrations",
                    headers={"X-API-Key": alpha_admin},
                    json={
                        "name": "SOAR Webhook",
                        "integration_type": "webhook",
                        "rules": {"verdicts": ["malicious"]},
                        "config": {"url": f"{base_url}/webhook", "max_retries": 2},
                        "credentials": {"signing_secret": signing_secret},
                    },
                )
                assert r_wh.status_code == 201
                wh_id = r_wh.json()["id"]
                assert signing_secret not in r_wh.text
                assert r_wh.json()["credentials_masked"] == {"signing_secret": "****9999"}

                # 5. Tenant isolation check (beta cannot view or delete alpha integration)
                r_iso = client.get(f"/api/v1/integrations/{slack_id}", headers={"X-API-Key": beta_admin})
                assert r_iso.status_code == 404

                # 6. Test connectivity endpoint for Slack
                r_test = client.post(
                    f"/api/v1/integrations/{slack_id}/test",
                    headers={"X-API-Key": alpha_admin},
                )
                assert r_test.status_code == 200
                assert r_test.json()["status"] == "delivered"
                assert len(state["slack"]) == 1

                # 7. Benign investigation skips all 3 rule-filtered integrations
                r_ben = client.post(
                    f"/api/v1/investigations/{ben_id}/dispatch",
                    headers={"X-API-Key": alpha_admin},
                )
                assert r_ben.status_code == 200
                assert r_ben.json()["dispatched"] == 0

                # 8. Malicious investigation triggers Slack, Teams, and HMAC Webhook (with 503 retry -> 202)
                r_mal = client.post(
                    f"/api/v1/investigations/{mal_id}/dispatch",
                    headers={"X-API-Key": alpha_admin},
                )
                assert r_mal.status_code == 200
                body_mal = r_mal.json()
                assert body_mal["dispatched"] == 3
                assert body_mal["delivered"] == 3
                assert body_mal["failed"] == 0

                # Verify Slack payload: no raw body, top 3 evidence max, bounded score 100.0, defanged URLs
                assert len(state["slack"]) == 2
                slack_text = state["slack"][1]["raw"].decode("utf-8")
                assert "100.0/100" in slack_text
                assert "RAW_SECRET_BODY_DO_NOT_LEAK" not in slack_text
                assert "RAW_SECRET_HTML_DO_NOT_LEAK" not in slack_text
                assert "Evidence #3" in slack_text
                assert "Evidence #4" not in slack_text
                assert "https://evil-phish.test" not in slack_text
                assert "http://dropper-" not in slack_text
                assert "hxxps://evil-phish[.]test/reset" in slack_text
                assert "hxxp://dropper-1[.]example[.]org" in slack_text
                assert "203[.]0[.]113[.]1" in slack_text
                assert f"https://sentinel.example.local/investigations/{mal_id}" in slack_text

                # Verify Teams Adaptive Card payload
                assert len(state["teams"]) == 1
                teams_json = state["teams"][0]["json"]
                assert teams_json["type"] == "message"
                card = teams_json["attachments"][0]["content"]
                assert card["actions"][0]["url"] == f"https://sentinel.example.local/investigations/{mal_id}"
                teams_raw = state["teams"][0]["raw"].decode("utf-8")
                assert "RAW_SECRET_BODY_DO_NOT_LEAK" not in teams_raw
                assert "Evidence #4" not in teams_raw
                assert "hxxps://evil-phish[.]test/reset" in teams_raw

                # Verify signed Webhook payload, retry attempt count, schema_version, and HMAC signature
                assert len(state["webhook"]) == 2  # first 503 + second 202
                wh_req = state["webhook"][1]
                wh_headers = wh_req["headers"]
                wh_json = wh_req["json"]
                assert wh_headers["x-sentinel-schema-version"] == "1.0"
                assert wh_headers["x-sentinel-event"] == "investigation.manual_dispatch"
                assert wh_json["schema_version"] == "1.0"
                assert wh_json["investigation"]["risk_score"] == 100.0
                assert len(wh_json["investigation"]["evidence_top3"]) == 3
                assert "RAW_SECRET_BODY_DO_NOT_LEAK" not in wh_req["raw"].decode("utf-8")

                sig_parts = dict(
                    item.split("=", 1) for item in wh_headers["x-sentinel-signature"].split(",")
                )
                expected_hmac = hmac.new(
                    signing_secret.encode("utf-8"),
                    f"{sig_parts['t']}.".encode("utf-8") + wh_req["raw"],
                    hashlib.sha256,
                ).hexdigest()
                assert hmac.compare_digest(expected_hmac, sig_parts["v1"])

                # Verify delivery logs show retry attempt_count == 2
                r_logs = client.get(
                    f"/api/v1/integrations/{wh_id}/deliveries",
                    headers={"X-API-Key": alpha_admin},
                )
                assert r_logs.status_code == 200
                logs_data = r_logs.json()
                assert logs_data["total"] == 1
                assert logs_data["items"][0]["status"] == "delivered"
                assert logs_data["items"][0]["attempt_count"] == 2
                assert logs_data["items"][0]["http_status"] == 202
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
