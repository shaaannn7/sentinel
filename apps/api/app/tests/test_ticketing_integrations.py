"""Regression tests for P6-02: Jira and ServiceNow create/update ticketing, field mapping, and defanging."""

from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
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
from app.models.email_artifact import EmailArtifact, Indicator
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
    monkeypatch.setattr(settings, "PROVIDER_RETRY_ATTEMPTS", 1)
    monkeypatch.setattr(settings, "PROVIDER_RETRY_BASE_SECONDS", 0.01)
    monkeypatch.setattr(settings, "UI_BASE_URL", "https://sentinel.example.local")


def _seed_key(db, *, tenant_id: str, name: str, role: str) -> str:
    raw, pfx, hashed = generate_api_key()
    db.add(ApiKeyRecord(tenant_id=tenant_id, name=name, role=role, key_prefix=pfx, key_hash=hashed, is_active=True))
    db.flush()
    return raw


@contextmanager
def _fake_ticketing_servers():
    state: dict = {
        "jira_creates": [],
        "jira_updates": [],
        "snow_creates": [],
        "snow_updates": [],
    }
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            auth = self.headers.get("Authorization", "")
            with lock:
                if self.path == "/jira/rest/api/3/issue":
                    state["jira_creates"].append({"auth": auth, "body": body})
                    self._reply(201, {"id": "10042", "key": "SEC-42"})
                    return
                if self.path == "/snow/api/now/table/incident":
                    state["snow_creates"].append({"auth": auth, "body": body})
                    self._reply(201, {"result": {"sys_id": "snow_sys_9001", "number": "INC0009001"}})
                    return
                self._reply(404, {"error": "not found"})

        def do_PUT(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            auth = self.headers.get("Authorization", "")
            with lock:
                if self.path == "/jira/rest/api/3/issue/SEC-42":
                    state["jira_updates"].append({"auth": auth, "body": body})
                    self._reply(204, {})
                    return
                self._reply(404, {"error": "not found"})

        def do_PATCH(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            auth = self.headers.get("Authorization", "")
            with lock:
                if self.path == "/snow/api/now/table/incident/snow_sys_9001":
                    state["snow_updates"].append({"auth": auth, "body": body})
                    self._reply(200, {"result": {"sys_id": "snow_sys_9001", "number": "INC0009001"}})
                    return
                self._reply(404, {"error": "not found"})

        def _reply(self, code: int, body: dict):
            raw = b"" if code == 204 else json.dumps(body).encode("utf-8")
            self.send_response(code)
            if raw:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_jira_and_servicenow_create_idempotent_update_and_field_mapping(tmp_path: Path, monkeypatch):
    """Verify Jira and ServiceNow create tickets, persist external_reference, update idempotently, and map custom fields."""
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
            db.add(Organization(id="org-sec", slug="sec", name="SecOps", is_active=True))
            db.flush()
            admin_key = _seed_key(db, tenant_id="org-sec", name="sec-admin", role="admin")

            inv_id = str(uuid.uuid4())
            inv = Investigation(
                id=inv_id,
                tenant_id="org-sec",
                external_id="INV-TKT-001",
                status="completed",
                subject="Urgent wire transfer https://fake-bank-login.test/verify",
                sender="cfo-spoof@fake-bank-login.test",
                verdict="malicious",
                risk_score=91.5,
                confidence=94.0,
                confidence_level="HIGH",
                score_version="2026.10",
            )
            db.add(inv)
            db.flush()
            db.add(
                EmailArtifact(
                    id=str(uuid.uuid4()),
                    tenant_id="org-sec",
                    investigation_id=inv.id,
                    filename="wire.eml",
                    file_path="org-sec/wire.eml",
                    file_size=400,
                    sha256=hashlib.sha256(inv.id.encode()).hexdigest(),
                    plain_body="SENSITIVE_TICKET_BODY_MUST_NOT_LEAK",
                )
            )
            db.add(
                Evidence(
                    id="EV-TKT-1",
                    tenant_id="org-sec",
                    investigation_id=inv.id,
                    type="brand_spoof",
                    source="deterministic",
                    value="https://fake-bank-login.test/verify",
                    description="Lookalike bank URL https://fake-bank-login.test/verify",
                )
            )
            db.add(
                Indicator(
                    tenant_id="org-sec",
                    investigation_id=inv.id,
                    type="URL",
                    raw_value="https://fake-bank-login.test/verify",
                    normalized_value="https://fake-bank-login.test/verify",
                    threat_verdict="malicious",
                    reputation_score=92.0,
                )
            )
            db.commit()

        with _fake_ticketing_servers() as (base_url, state):
            with TestClient(app) as client:
                r_bad_jira = client.post(
                    "/api/v1/integrations",
                    headers={"X-API-Key": admin_key},
                    json={
                        "name": "Missing project key",
                        "integration_type": "jira",
                        "config": {"base_url": f"{base_url}/jira"},
                        "credentials": {"api_token": "tok"},
                    },
                )
                assert r_bad_jira.status_code == 400

                r_jira = client.post(
                    "/api/v1/integrations",
                    headers={"X-API-Key": admin_key},
                    json={
                        "name": "SOC Jira",
                        "integration_type": "jira",
                        "rules": {"verdicts": ["malicious"], "min_risk_score": 70.0},
                        "config": {
                            "base_url": f"{base_url}/jira",
                            "project_key": "SEC",
                            "issue_type": "Security",
                            "field_mapping": {
                                "verdict": "customfield_10042",
                                "risk_score": "customfield_10043",
                                "investigation_url": "customfield_10044",
                                "priority_map": {"malicious": "Critical"},
                                "static_fields": {"u_team": "IR"},
                            },
                        },
                        "credentials": {"email": "bot@sec.test", "api_token": "jira-secret-1234"},
                    },
                )
                assert r_jira.status_code == 201
                jira_id = r_jira.json()["id"]
                assert "jira-secret-1234" not in r_jira.text
                assert r_jira.json()["credentials_masked"]["api_token"] == "****1234"

                r_snow = client.post(
                    "/api/v1/integrations",
                    headers={"X-API-Key": admin_key},
                    json={
                        "name": "Enterprise ServiceNow",
                        "integration_type": "servicenow",
                        "rules": {"verdicts": ["malicious"]},
                        "config": {
                            "base_url": f"{base_url}/snow",
                            "table": "incident",
                            "field_mapping": {
                                "verdict": "u_sentinel_verdict",
                                "risk_score": "u_risk_score",
                                "investigation_url": "u_investigation_link",
                                "urgency_map": {"malicious": "1"},
                                "static_fields": {"assignment_group": "SOC-T1"},
                            },
                        },
                        "credentials": {"username": "sentinel_snow", "password": "snow-secret-5678"},
                    },
                )
                assert r_snow.status_code == 201
                snow_id = r_snow.json()["id"]
                assert "snow-secret-5678" not in r_snow.text

                # First dispatch -> creates Jira SEC-42 and ServiceNow snow_sys_9001
                r_first = client.post(
                    f"/api/v1/investigations/{inv_id}/dispatch",
                    headers={"X-API-Key": admin_key},
                )
                assert r_first.status_code == 200
                assert r_first.json()["dispatched"] == 2
                assert r_first.json()["delivered"] == 2
                refs = {d["integration_id"]: d["external_reference"] for d in r_first.json()["deliveries"]}
                assert refs[jira_id] == "SEC-42"
                assert refs[snow_id] == "snow_sys_9001"

                assert len(state["jira_creates"]) == 1
                jira_fields = state["jira_creates"][0]["body"]["fields"]
                assert jira_fields["project"] == {"key": "SEC"}
                assert jira_fields["priority"] == {"name": "Critical"}
                assert jira_fields["customfield_10042"] == "MALICIOUS"
                assert jira_fields["customfield_10043"] == 91.5
                assert jira_fields["customfield_10044"] == f"https://sentinel.example.local/investigations/{inv_id}"
                assert jira_fields["u_team"] == "IR"
                jira_dump = json.dumps(jira_fields)
                assert "SENSITIVE_TICKET_BODY_MUST_NOT_LEAK" not in jira_dump
                assert "https://fake-bank-login.test" not in jira_dump
                assert "hxxps://fake-bank-login[.]test/verify" in jira_dump

                assert len(state["snow_creates"]) == 1
                snow_body = state["snow_creates"][0]["body"]
                assert snow_body["urgency"] == "1"
                assert snow_body["u_sentinel_verdict"] == "MALICIOUS"
                assert snow_body["u_risk_score"] == 91.5
                assert snow_body["u_investigation_link"] == f"https://sentinel.example.local/investigations/{inv_id}"
                assert snow_body["assignment_group"] == "SOC-T1"
                assert "SENSITIVE_TICKET_BODY_MUST_NOT_LEAK" not in snow_body["description"]
                assert "hxxps://fake-bank-login[.]test/verify" in snow_body["description"]

                # Second dispatch -> idempotent PUT/PATCH updates to existing SEC-42 and snow_sys_9001
                r_second = client.post(
                    f"/api/v1/investigations/{inv_id}/dispatch",
                    headers={"X-API-Key": admin_key},
                )
                assert r_second.status_code == 200
                assert r_second.json()["delivered"] == 2
                assert len(state["jira_creates"]) == 1
                assert len(state["jira_updates"]) == 1
                assert "project" not in state["jira_updates"][0]["body"]["fields"]
                assert len(state["snow_creates"]) == 1
                assert len(state["snow_updates"]) == 1
                refs_second = {d["integration_id"]: d["external_reference"] for d in r_second.json()["deliveries"]}
                assert refs_second[jira_id] == "SEC-42"
                assert refs_second[snow_id] == "snow_sys_9001"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
