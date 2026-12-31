"""Structured JSON logging, correlation IDs, and secret leakage regression tests (P9-00)."""

from __future__ import annotations

import io
import json
import logging

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.core.logging import (
    JSONFormatter,
    RequestIDFilter,
    SanitizingFilter,
    redact_log_text,
    reset_job_id,
    reset_request_id,
    reset_tenant_id,
    set_job_id,
    set_request_id,
    set_tenant_id,
)
from app.db.base import Base
from app.db.session import get_db
from app.db.tenant import ensure_default_organization
from app.main import app
from app.models.tenant import DEFAULT_TENANT_ID, Membership, User
from app.services.identity import hash_password


def test_redact_log_text_and_json_formatter_correlation():
    req_tok = set_request_id("req-log-p9")
    tenant_tok = set_tenant_id("tenant-p9-alpha")
    job_tok = set_job_id("job-p9-42")
    try:
        formatter = JSONFormatter()
        record = logging.LogRecord(
            name="sentinel.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=42,
            msg=(
                "auth header=Bearer abc.def.ghi api_key=snt_1234abcd_SECRETVALUE "
                "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sigvalue "
                "url=https://admin:SuperSecretPass!@imap.example.org/INBOX "
                "plain_body=CanarySecretBodyText"
            ),
            args=(),
            exc_info=None,
        )
        assert RequestIDFilter().filter(record)
        assert SanitizingFilter().filter(record)
        payload = json.loads(formatter.format(record))

        assert payload["request_id"] == "req-log-p9"
        assert payload["tenant_id"] == "tenant-p9-alpha"
        assert payload["job_id"] == "job-p9-42"
        rendered = json.dumps(payload)
        assert "abc.def.ghi" not in rendered
        assert "SECRETVALUE" not in rendered
        assert "eyJhbGciOiJIUzI1NiJ9" not in rendered
        assert "SuperSecretPass!" not in rendered
        assert "CanarySecretBodyText" not in rendered
        assert "[REDACTED_API_KEY]" in rendered
        assert "[REDACTED_JWT]" in rendered
    finally:
        reset_job_id(job_tok)
        reset_tenant_id(tenant_tok)
        reset_request_id(req_tok)


def test_redact_text_handles_dict_args():
    cleaned = redact_log_text('{"client_secret": "OAuthSecret999", "signing_secret": "WhSec888"}')
    assert "OAuthSecret999" not in cleaned
    assert "WhSec888" not in cleaned


def test_end_to_end_api_logs_contain_zero_secret_leakage(monkeypatch, tmp_path):
    import socket

    real_getaddrinfo = socket.getaddrinfo
    monkeypatch.setattr(
        "app.services.threat_intel.socket.getaddrinfo",
        lambda host, *args, **kwargs: (
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
            if str(host).lower() in {"hooks.example.org", "imap.example.org"}
            else real_getaddrinfo(host, *args, **kwargs)
        ),
    )
    """Drive real API calls with canary secrets and scan every emitted JSON log line."""
    secret_password = "CanaryLoginPassword!9942"
    secret_connector = "CanaryImapSecretPassword!7711"
    secret_webhook = "CanaryWebhookSigningSecret!6633"
    canary_body = "CONFIDENTIAL_CANARY_EMAIL_BODY_TOKEN_5521"

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    monkeypatch.setattr("app.main.engine", engine)
    from app.services.artifact_storage import LocalArtifactStorage
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "CONNECTORS_ENABLED", True)
    monkeypatch.setattr(settings, "OUTBOUND_INTEGRATIONS_ENABLED", True)
    monkeypatch.setattr(settings, "JWT_SECRET", "p9-logging-test-jwt-secret-32-chars-ok")
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    monkeypatch.setattr(app.state.limiter, "enabled", False)

    with TestingSessionLocal() as db:
        ensure_default_organization(db)
        user = User(
            id="usr-log-scan",
            email="log-admin@example.org",
            display_name="Log Admin",
            password_hash=hash_password(secret_password),
            is_active=True,
        )
        db.add(user)
        db.flush()
        db.add(Membership(organization_id=DEFAULT_TENANT_ID, user_id=user.id, role="owner"))
        db.commit()

    def _override_get_db():
        with TestingSessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = _override_get_db

    stream = io.StringIO()
    capture_handler = logging.StreamHandler(stream)
    capture_handler.addFilter(RequestIDFilter())
    capture_handler.addFilter(SanitizingFilter())
    capture_handler.setFormatter(JSONFormatter())
    root = logging.getLogger()
    root.addHandler(capture_handler)

    issued_key = ""
    access_jwt = ""
    try:
        with TestClient(app) as client:
            login = client.post(
                "/api/v1/auth/login",
                headers={"X-Request-ID": "req-scan-login"},
                json={"email": "log-admin@example.org", "password": secret_password, "tenant_slug": "default"},
            )
            assert login.status_code == 200
            access_jwt = login.json()["access_token"]
            hdrs = {"Authorization": f"Bearer {access_jwt}", "X-Request-ID": "req-scan-ops"}

            key_res = client.post("/api/v1/auth/keys", headers=hdrs, json={"name": "scan-key", "role": "analyst"})
            assert key_res.status_code == 201
            issued_key = key_res.json()["api_key"]

            conn_res = client.post(
                "/api/v1/connectors",
                headers=hdrs,
                json={
                    "name": "Canary IMAP",
                    "connector_type": "imap",
                    "config": {"host": "imap.example.org", "port": 993, "use_tls": True},
                    "credentials": {"username": "sec@example.org", "password": secret_connector},
                },
            )
            assert conn_res.status_code == 201

            wh_res = client.post(
                "/api/v1/integrations",
                headers=hdrs,
                json={
                    "name": "Canary Hook",
                    "integration_type": "webhook",
                    "config": {"url": "https://hooks.example.org/events"},
                    "credentials": {"signing_secret": secret_webhook},
                },
            )
            assert wh_res.status_code == 201

            eml_bytes = (
                f"From: sender@example.org\r\nSubject: Scan Test\r\n\r\n{canary_body}"
            ).encode("utf-8")
            inv_res = client.post(
                "/api/v1/investigations",
                headers=hdrs,
                files={"file": ("scan.eml", eml_bytes, "message/rfc822")},
            )
            assert inv_res.status_code == 200
    finally:
        root.removeHandler(capture_handler)
        app.dependency_overrides.pop(get_db, None)

    raw_logs = stream.getvalue()
    assert raw_logs.strip(), "Expected captured structured JSON logs"
    parsed_entries = [json.loads(line) for line in raw_logs.splitlines() if line.strip()]
    assert any(entry.get("request_id") == "req-scan-ops" and entry.get("tenant_id") == DEFAULT_TENANT_ID for entry in parsed_entries)

    for forbidden in (secret_password, secret_connector, secret_webhook, canary_body, issued_key, access_jwt):
        assert forbidden not in raw_logs
