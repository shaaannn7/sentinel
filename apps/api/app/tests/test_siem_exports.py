"""Regression tests for P6-03: STIX 2.1, ArcSight CEF escaping, JSONL SIEM exports, and tenant isolation."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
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
    monkeypatch.setattr(settings, "OUTBOUND_INTEGRATIONS_ENABLED", False)  # passive SIEM exports still work!
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", master_key)
    monkeypatch.setattr(settings, "UI_BASE_URL", "https://sentinel.example.local")


def _seed_key(db, *, tenant_id: str, name: str, role: str) -> str:
    raw, pfx, hashed = generate_api_key()
    db.add(ApiKeyRecord(tenant_id=tenant_id, name=name, role=role, key_prefix=pfx, key_hash=hashed, is_active=True))
    db.flush()
    return raw


def test_stix_cef_jsonl_exports_escaping_and_isolation(tmp_path: Path, monkeypatch):
    """Verify STIX 2.1 structure, hostile CEF header/extension escaping, JSONL format, and cross-tenant isolation."""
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
        t_old = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
        t_new = datetime(2026, 12, 7, 1, 0, tzinfo=timezone.utc)

        with Session() as db:
            db.add(Organization(id="org-one", slug="one", name="Org One", is_active=True))
            db.add(Organization(id="org-two", slug="two", name="Org Two", is_active=True))
            db.flush()
            one_viewer = _seed_key(db, tenant_id="org-one", name="one-viewer", role="viewer")
            two_viewer = _seed_key(db, tenant_id="org-two", name="two-viewer", role="viewer")

            inv_id = str(uuid.uuid4())
            inv = Investigation(
                id=inv_id,
                tenant_id="org-one",
                external_id="INV-SIEM-1",
                status="completed",
                subject="Invoice|forged=true\\attempt\r\nCEF:0|FAKE|EVIL|1.0|99|PWN|10|msg=injected https://evil-siem.test/drop",
                sender="phish@evil-siem.test",
                verdict="malicious",
                risk_score=88.5,
                confidence=90.0,
                confidence_level="HIGH",
                score_version="2026.10",
                created_at=t_new,
                updated_at=t_new,
            )
            db.add(inv)
            db.flush()
            db.add(
                EmailArtifact(
                    id=str(uuid.uuid4()),
                    tenant_id="org-one",
                    investigation_id=inv.id,
                    filename="evil.eml",
                    file_path="org-one/evil.eml",
                    file_size=333,
                    sha256=hashlib.sha256(b"siem-raw").hexdigest(),
                    plain_body="RAW_EMAIL_BODY_MUST_NEVER_BE_EXPORTED",
                )
            )
            db.add(
                Evidence(
                    id="EV-SIEM-1",
                    tenant_id="org-one",
                    investigation_id=inv.id,
                    type="header_spoof",
                    source="deterministic",
                    value="https://evil-siem.test/drop",
                    description="Hostile phishing domain evil-siem.test detected",
                )
            )
            for ind_type, val in [
                ("URL", "https://evil-siem.test/drop?a='quoted'"),
                ("DOMAIN", "evil-siem.test"),
                ("IP", "198.51.100.42"),
                ("EMAIL", "phish@evil-siem.test"),
                ("HASH", "a" * 64),
            ]:
                db.add(
                    Indicator(
                        tenant_id="org-one",
                        investigation_id=inv.id,
                        type=ind_type,
                        raw_value=val,
                        normalized_value=val,
                        threat_verdict="malicious",
                        reputation_score=91.0,
                    )
                )

            inv_old = Investigation(
                id=str(uuid.uuid4()),
                tenant_id="org-one",
                external_id="INV-SIEM-OLD",
                status="completed",
                subject="Old benign bulletin",
                sender="news@trusted.test",
                verdict="benign",
                risk_score=5.0,
                confidence=95.0,
                confidence_level="HIGH",
                score_version="2026.10",
                created_at=t_old,
                updated_at=t_old,
            )
            db.add(inv_old)
            db.commit()

        with TestClient(app) as client:
            # 1. Cross-tenant isolation check
            r_iso = client.get(
                f"/api/v1/investigations/{inv_id}/export?format=stix",
                headers={"X-API-Key": two_viewer},
            )
            assert r_iso.status_code == 404

            # 2. STIX 2.1 bundle validation
            r_stix = client.get(
                f"/api/v1/investigations/{inv_id}/export?format=stix",
                headers={"X-API-Key": one_viewer},
            )
            assert r_stix.status_code == 200
            assert "application/stix+json" in r_stix.headers["content-type"]
            bundle = r_stix.json()
            assert bundle["type"] == "bundle"
            assert bundle["spec_version"] == "2.1"
            assert "RAW_EMAIL_BODY_MUST_NEVER_BE_EXPORTED" not in r_stix.text

            types = [obj["type"] for obj in bundle["objects"]]
            assert "identity" in types
            assert "report" in types
            assert types.count("indicator") == 5
            patterns = {obj["pattern"] for obj in bundle["objects"] if obj["type"] == "indicator"}
            assert any(p.startswith("[url:value = '") and "\\'" in p for p in patterns)
            assert "[domain-name:value = 'evil-siem.test']" in patterns
            assert "[ipv4-addr:value = '198.51.100.42']" in patterns
            assert "[email-addr:value = 'phish@evil-siem.test']" in patterns
            assert f"[file:hashes.'SHA-256' = '{'a' * 64}']" in patterns
            report_obj = next(obj for obj in bundle["objects"] if obj["type"] == "report")
            assert len(report_obj["object_refs"]) == 6  # identity + 5 indicators

            # 3. ArcSight CEF delimiter/newline escaping check
            r_cef = client.get(
                f"/api/v1/investigations/{inv_id}/export?format=cef",
                headers={"X-API-Key": one_viewer},
            )
            assert r_cef.status_code == 200
            cef_lines = [line for line in r_cef.text.splitlines() if line.strip()]
            assert len(cef_lines) == 6  # 1 investigation + 5 indicators
            assert all(line.startswith("CEF:0|SENTINEL|EmailSecurity|1.0|") for line in cef_lines)
            assert not any("CEF:0|FAKE|" in line and "\\|" not in line for line in cef_lines)
            assert "\\|" in cef_lines[0]
            assert "\\=" in cef_lines[0]
            assert "RAW_EMAIL_BODY_MUST_NEVER_BE_EXPORTED" not in r_cef.text

            # 4. Splunk/Sentinel JSONL + incremental `since` filter
            since_iso = (t_old + timedelta(hours=1)).isoformat()
            r_jsonl = client.get(
                "/api/v1/siem/events",
                params={"format": "jsonl", "since": since_iso, "limit": 50},
                headers={"X-API-Key": one_viewer},
            )
            assert r_jsonl.status_code == 200
            assert "application/x-ndjson" in r_jsonl.headers["content-type"]
            jsonl_rows = [json.loads(line) for line in r_jsonl.text.splitlines() if line.strip()]
            assert len(jsonl_rows) == 6  # filtered out inv_old cleanly!
            assert jsonl_rows[0]["record_type"] == "investigation"
            assert jsonl_rows[0]["external_id"] == "INV-SIEM-1"
            assert jsonl_rows[0]["risk_score"] == 88.5
            assert "RAW_EMAIL_BODY_MUST_NEVER_BE_EXPORTED" not in r_jsonl.text
            assert all(row["tenant_id"] == "org-one" for row in jsonl_rows)
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
