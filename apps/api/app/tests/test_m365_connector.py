"""Regression tests for P5-02: Microsoft 365 Graph API delta polling, token refresh, 429 handling, and webhooks."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
from urllib.parse import urlparse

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
from app.models.investigation import Investigation
from app.models.tenant import Organization
from app.services.artifact_storage import LocalArtifactStorage
from app.services.connectors.m365_graph import (
    M365ConnectorError,
    _validate_same_graph_origin,
    clear_m365_token_cache,
)


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _sample_eml(msg_id: str, subject: str) -> bytes:
    msg = EmailMessage()
    msg["From"] = "urgent-notice@paypa1-example.test"
    msg["To"] = "phish@alpha.test"
    msg["Subject"] = subject
    msg["Message-ID"] = f"<{msg_id}@paypa1-example.test>"
    msg["Authentication-Results"] = "mx.alpha.test; spf=fail dkim=fail dmarc=fail"
    msg.set_content(f"Verify your login at https://paypa1-example.test/login?ref={msg_id}")
    return msg.as_bytes()


@contextmanager
def _fake_m365_server():
    """Local scrubbed HTTP fake Entra + Graph API server for offline testing."""
    state: dict = {
        "token_calls": 0,
        "valid_token": "tok-v1",
        "force_401_once": False,
        "throttle_next_value": False,
        "delta_calls": 0,
        "delta_batches": [
            [{"id": "graph-msg-1", "internetMessageId": "<m365-1@paypa1-example.test>"}],
            [{"id": "graph-msg-2", "internetMessageId": "<m365-2@paypa1-example.test>"}],
        ],
        "messages": {
            "graph-msg-1": _sample_eml("m365-1", "M365 Phish One"),
            "graph-msg-2": _sample_eml("m365-2", "M365 Phish Two"),
        },
        "subscriptions": {},
        "sub_seq": 0,
        "requests_seen": [],
    }
    base_url_holder = {"url": ""}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            parsed = urlparse(self.path)
            state["requests_seen"].append(("POST", parsed.path))

            if parsed.path.endswith("/oauth2/v2.0/token"):
                state["token_calls"] += 1
                state["valid_token"] = f"tok-v{state['token_calls']}"
                payload = json.dumps({
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "access_token": state["valid_token"],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return

            if parsed.path == "/v1.0/subscriptions":
                body = json.loads(raw.decode("utf-8"))
                state["sub_seq"] += 1
                sid = f"sub-m365-{state['sub_seq']}"
                state["subscriptions"][sid] = body
                resp_body = json.dumps({
                    "id": sid,
                    "expirationDateTime": body["expirationDateTime"],
                }).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(resp_body)
                return

            self.send_response(404)
            self.end_headers()

        def do_PATCH(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            parsed = urlparse(self.path)
            state["requests_seen"].append(("PATCH", parsed.path))
            sid = parsed.path.rsplit("/", 1)[-1]
            if sid in state["subscriptions"]:
                body = json.loads(raw.decode("utf-8"))
                state["subscriptions"][sid]["expirationDateTime"] = body["expirationDateTime"]
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"id": sid, "expirationDateTime": body["expirationDateTime"]}).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self):
            parsed = urlparse(self.path)
            state["requests_seen"].append(("GET", parsed.path))
            auth = self.headers.get("Authorization") or ""
            if state["force_401_once"]:
                state["force_401_once"] = False
                self.send_response(401)
                self.end_headers()
                return
            if auth != f"Bearer {state['valid_token']}":
                self.send_response(401)
                self.end_headers()
                return

            if parsed.path.endswith("/mailFolders/reported-phishing"):
                payload = json.dumps({"id": "reported-phishing", "displayName": "Reported Phishing", "totalItemCount": 1}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return

            if parsed.path.endswith("/messages/delta"):
                idx = state["delta_calls"]
                state["delta_calls"] += 1
                batch = state["delta_batches"][idx] if idx < len(state["delta_batches"]) else []
                token_cursor = f"{base_url_holder['url']}/v1.0/users/phish@alpha.test/mailFolders/reported-phishing/messages/delta?deltatoken=t{idx + 1}"
                payload = json.dumps({"value": batch, "@odata.deltaLink": token_cursor}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return

            if parsed.path.endswith("/$value"):
                if state["throttle_next_value"]:
                    state["throttle_next_value"] = False
                    self.send_response(429)
                    self.send_header("Retry-After", "0.05")
                    self.end_headers()
                    return
                msg_id = parsed.path.split("/")[-2]
                raw_eml = state["messages"].get(msg_id)
                if raw_eml is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(raw_eml)
                return

            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    base_url_holder["url"] = base_url
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield base_url, state
    finally:
        server.shutdown()
        server.server_close()


def test_m365_delta_token_refresh_throttling_and_webhooks(monkeypatch, tmp_path: Path):
    import socket

    real_getaddrinfo = socket.getaddrinfo
    monkeypatch.setattr(
        "app.services.threat_intel.socket.getaddrinfo",
        lambda host, *args, **kwargs: (
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
            if str(host).lower() == "sentinel.example.com"
            else real_getaddrinfo(host, *args, **kwargs)
        ),
    )
    """M365 connector runs read-only folder probes, delta polling, 401/429 handling, and webhook intake."""
    clear_m365_token_cache()
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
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
    monkeypatch.setattr(settings, "CONNECTOR_ALLOW_INSECURE_LOCAL_HTTP", True)

    with Session() as db:
        db.add(Organization(id="org-m365", slug="m365org", name="M365 Org", is_active=True))
        db.flush()
        raw_key, pfx, h = generate_api_key()
        db.add(ApiKeyRecord(tenant_id="org-m365", name="admin", role="admin", key_prefix=pfx, key_hash=h, is_active=True))
        db.commit()

    try:
        with _fake_m365_server() as (base_url, srv_state):
            # Refuse off-origin Graph delta links
            try:
                _validate_same_graph_origin("https://evil.example/steal-token", base_url)
                raise AssertionError("Expected off-origin link rejection")
            except M365ConnectorError:
                pass

            with TestClient(app) as client:
                created = client.post(
                    "/api/v1/connectors",
                    json={
                        "name": "M365 Reported Phishing Folder",
                        "connector_type": "m365",
                        "read_only": True,
                        "config": {
                            "azure_tenant_id": "contoso-tenant-id",
                            "mailbox": "phish@alpha.test",
                            "folder": "reported-phishing",
                            "authority_base_url": base_url,
                            "graph_base_url": base_url,
                        },
                        "credentials": {
                            "client_id": "app-client-id",
                            "client_secret": "super-m365-secret-9876",
                        },
                    },
                    headers={"X-API-Key": raw_key},
                )
                assert created.status_code == 201, created.text
                conn_id = created.json()["id"]
                assert created.json()["credentials_masked"]["client_secret"] == "****9876"

                # Test read-only connection probe
                tested = client.post(f"/api/v1/connectors/{conn_id}/test", headers={"X-API-Key": raw_key})
                assert tested.status_code == 200
                assert tested.json()["ok"] is True
                assert "Reported Phishing" in tested.json()["detail"]

                # First delta poll with 429 retry-after simulated on MIME download
                srv_state["throttle_next_value"] = True
                sync1 = client.post(f"/api/v1/connectors/{conn_id}/sync", headers={"X-API-Key": raw_key})
                assert sync1.status_code == 200, sync1.text
                s1 = sync1.json()
                assert s1["fetched"] == 1
                assert s1["ingested"] == 1
                assert s1["duplicates"] == 0
                assert "deltatoken=t1" in s1["sync_cursor"]

                # Create subscription + validate Graph webhook handshake safely (XSS rejected)
                sub = client.post(
                    f"/api/v1/connectors/{conn_id}/subscription",
                    json={"notification_url": "https://sentinel.example.com/api/v1/ingestion/m365/webhook", "ttl_minutes": 120},
                    headers={"X-API-Key": raw_key},
                )
                assert sub.status_code == 200, sub.text
                sub_id = sub.json()["subscription_id"]
                client_state = srv_state["subscriptions"][sub_id]["clientState"]

                # Renew subscription updates existing id cleanly via PATCH
                sub_renew = client.post(
                    f"/api/v1/connectors/{conn_id}/subscription",
                    json={"notification_url": "https://sentinel.example.com/api/v1/ingestion/m365/webhook", "ttl_minutes": 240},
                    headers={"X-API-Key": raw_key},
                )
                assert sub_renew.status_code == 200
                assert sub_renew.json()["subscription_id"] == sub_id

                bad_val = client.post("/api/v1/ingestion/m365/webhook?validationToken=<script>alert(1)</script>")
                assert bad_val.status_code == 400

                good_val = client.post("/api/v1/ingestion/m365/webhook?validationToken=abc-123_XYZ")
                assert good_val.status_code == 200
                assert good_val.text == "abc-123_XYZ"

                # Invalid clientState -> 401
                bad_hook = client.post(
                    "/api/v1/ingestion/m365/webhook",
                    json={"value": [{"subscriptionId": sub_id, "clientState": "wrong-state"}]},
                )
                assert bad_hook.status_code == 401

                # Valid webhook notification triggers token refresh (on forced 401) + incremental delta batch 2
                srv_state["force_401_once"] = True
                good_hook = client.post(
                    "/api/v1/ingestion/m365/webhook",
                    json={"value": [{"subscriptionId": sub_id, "clientState": client_state}]},
                )
                assert good_hook.status_code == 200, good_hook.text
                hook_data = good_hook.json()
                assert hook_data["status"] == "accepted"
                assert hook_data["synced"][0]["ingested"] == 1
                assert srv_state["token_calls"] >= 2

                # Assert zero mutating DELETE requests sent to Graph server
                assert not any(method == "DELETE" for method, _ in srv_state["requests_seen"])

        with Session() as db:
            assert db.query(Investigation).filter(Investigation.tenant_id == "org-m365").count() == 2
    finally:
        clear_m365_token_cache()
        app.dependency_overrides.clear()
        engine.dispose()
