"""Regression tests for P5-03: Google Workspace Gmail API DWD JWT, OAuth, historyId, and quota handling."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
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
from app.services.connectors.gmail import clear_gmail_token_cache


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
    msg["From"] = "security-notice@paypa1-example.test"
    msg["To"] = "phish@workspace.example"
    msg["Subject"] = subject
    msg["Message-ID"] = f"<{msg_id}@paypa1-example.test>"
    msg["Authentication-Results"] = "mx.google.com; spf=fail dkim=fail dmarc=fail"
    msg.set_content(f"Verify your credentials at https://paypa1-example.test/login?ref={msg_id}")
    return msg.as_bytes()


def _b64u_decode(val: str) -> bytes:
    return base64.urlsafe_b64decode(val + ("=" * ((4 - len(val) % 4) % 4)))


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@contextmanager
def _fake_gmail_server(public_key: rsa.RSAPublicKey):
    """Local scrubbed HTTP fake Google OAuth + Gmail REST server."""
    state: dict = {
        "token_grants": [],
        "valid_token": "gmail-tok-1",
        "current_history_id": "1001",
        "force_quota_403_once": False,
        "force_expired_history_404_once": False,
        "history_events": {
            "1001": {
                "historyId": "1002",
                "history": [
                    {
                        "messagesAdded": [
                            {"message": {"id": "gm-msg-2", "labelIds": ["Label_Phish"]}}
                        ]
                    }
                ],
            }
        },
        "messages": {
            "gm-msg-1": _sample_eml("gm-1", "Gmail Initial Phish"),
            "gm-msg-2": _sample_eml("gm-2", "Gmail History Added Phish"),
        },
        "requests_seen": [],
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8") if length else ""
            parsed = urlparse(self.path)
            state["requests_seen"].append(("POST", parsed.path))
            if parsed.path != "/token":
                self.send_response(404)
                self.end_headers()
                return

            form = {k: v[0] for k, v in parse_qs(raw).items()}
            grant_type = form.get("grant_type")
            state["token_grants"].append(grant_type)

            if grant_type == "urn:ietf:params:oauth:grant-type:jwt-bearer":
                assertion = form.get("assertion", "")
                parts = assertion.split(".")
                if len(parts) != 3:
                    self.send_response(400)
                    self.end_headers()
                    return
                signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
                public_key.verify(_b64u_decode(parts[2]), signing_input, padding.PKCS1v15(), hashes.SHA256())
                claims = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
                if claims.get("scope") != "https://www.googleapis.com/auth/gmail.readonly":
                    self.send_response(403)
                    self.end_headers()
                    return
            elif grant_type == "refresh_token":
                if form.get("refresh_token") != "valid-gmail-refresh-token":
                    self.send_response(401)
                    self.end_headers()
                    return
            else:
                self.send_response(400)
                self.end_headers()
                return

            state["valid_token"] = f"gmail-tok-{len(state['token_grants'])}"
            resp_data = json.dumps({"access_token": state["valid_token"], "expires_in": 3600}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(resp_data)

        def do_GET(self):
            parsed = urlparse(self.path)
            state["requests_seen"].append(("GET", parsed.path))
            if (self.headers.get("Authorization") or "") != f"Bearer {state['valid_token']}":
                self.send_response(401)
                self.end_headers()
                return

            if parsed.path.endswith("/profile"):
                body = json.dumps({"emailAddress": "phish@workspace.example", "historyId": state["current_history_id"]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path.endswith("/messages"):
                body = json.dumps({"messages": [{"id": "gm-msg-1", "threadId": "th-1"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path.endswith("/history"):
                if state["force_expired_history_404_once"]:
                    state["force_expired_history_404_once"] = False
                    self.send_response(404)
                    self.end_headers()
                    return
                q = parse_qs(parsed.query)
                start_id = (q.get("startHistoryId") or [""])[0]
                payload = state["history_events"].get(start_id, {"historyId": state["current_history_id"], "history": []})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode("utf-8"))
                return

            if "/messages/" in parsed.path:
                if state["force_quota_403_once"]:
                    state["force_quota_403_once"] = False
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Retry-After", "0.05")
                    self.end_headers()
                    self.wfile.write(b'{"error":{"message":"rateLimitExceeded"}}')
                    return
                msg_id = parsed.path.rsplit("/", 1)[-1]
                eml = state["messages"].get(msg_id)
                if eml is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps({
                    "id": msg_id,
                    "historyId": state["current_history_id"],
                    "raw": _b64u_encode(eml),
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield base_url, state
    finally:
        server.shutdown()
        server.server_close()


def test_gmail_service_account_dwd_history_sync_oauth_and_quota(monkeypatch, tmp_path: Path):
    """Gmail connector verifies RS256 DWD JWTs, OAuth refresh tokens, historyId cursors, and quota retries."""
    clear_gmail_token_cache()
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_priv = rsa_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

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
        db.add(Organization(id="org-gm", slug="gmorg", name="Gmail Org", is_active=True))
        db.flush()
        raw_key, pfx, h = generate_api_key()
        db.add(ApiKeyRecord(tenant_id="org-gm", name="gm-admin", role="admin", key_prefix=pfx, key_hash=h, is_active=True))
        db.commit()

    try:
        with _fake_gmail_server(rsa_priv.public_key()) as (base_url, srv_state):
            with TestClient(app) as client:
                created = client.post(
                    "/api/v1/connectors",
                    json={
                        "name": "Workspace Domain Delegation",
                        "connector_type": "gmail",
                        "read_only": True,
                        "config": {
                            "mailbox": "phish@workspace.example",
                            "label_ids": ["Label_Phish"],
                            "token_url": f"{base_url}/token",
                            "gmail_base_url": base_url,
                        },
                        "credentials": {
                            "service_account_json": {
                                "client_email": "sentinel@workspace.iam.gserviceaccount.com",
                                "private_key": pem_priv,
                            }
                        },
                    },
                    headers={"X-API-Key": raw_key},
                )
                assert created.status_code == 201, created.text
                conn_id = created.json()["id"]
                assert "BEGIN PRIVATE KEY" not in created.text
                assert created.json()["credentials_masked"]["service_account_json"]["client_email"] == "sentinel@workspace.iam.gserviceaccount.com"

                # Test read-only profile check via signed RS256 assertion
                tested = client.post(f"/api/v1/connectors/{conn_id}/test", headers={"X-API-Key": raw_key})
                assert tested.status_code == 200
                assert tested.json()["ok"] is True
                assert "phish@workspace.example" in tested.json()["detail"]

                # Initial seed sync + 403 rateLimitExceeded backoff retry
                srv_state["force_quota_403_once"] = True
                sync1 = client.post(f"/api/v1/connectors/{conn_id}/sync", headers={"X-API-Key": raw_key})
                assert sync1.status_code == 200, sync1.text
                assert sync1.json()["ingested"] == 1
                assert sync1.json()["sync_cursor"] == "1001"

                # Incremental history sync fetches gm-msg-2 and advances cursor to 1002
                srv_state["current_history_id"] = "1002"
                sync2 = client.post(f"/api/v1/connectors/{conn_id}/sync", headers={"X-API-Key": raw_key})
                assert sync2.status_code == 200, sync2.text
                assert sync2.json()["ingested"] == 1
                assert sync2.json()["sync_cursor"] == "1002"

                # Switch connector credentials cleanly to per-user OAuth refresh token + test 404 expired historyId recovery
                upd = client.patch(
                    f"/api/v1/connectors/{conn_id}",
                    json={
                        "credentials": {
                            "client_id": "oauth-cid",
                            "client_secret": "oauth-sec-9999",
                            "refresh_token": "valid-gmail-refresh-token",
                        }
                    },
                    headers={"X-API-Key": raw_key},
                )
                assert upd.status_code == 200
                clear_gmail_token_cache()
                srv_state["force_expired_history_404_once"] = True
                sync3 = client.post(f"/api/v1/connectors/{conn_id}/sync", headers={"X-API-Key": raw_key})
                assert sync3.status_code == 200
                assert sync3.json()["duplicates"] == 1  # recovered cleanly from /messages and deduplicated!

                assert "urn:ietf:params:oauth:grant-type:jwt-bearer" in srv_state["token_grants"]
                assert "refresh_token" in srv_state["token_grants"]
                assert not any(m in ("DELETE", "PATCH") for m, _ in srv_state["requests_seen"])

        with Session() as db:
            assert db.query(Investigation).filter(Investigation.tenant_id == "org-gm").count() == 2
    finally:
        clear_gmail_token_cache()
        app.dependency_overrides.clear()
        engine.dispose()
