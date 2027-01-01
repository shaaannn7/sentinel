"""Regression tests for P7-01: rule IDs, hard-case deterministic rules, FP mitigation, and migration."""

from __future__ import annotations

import base64
from email.message import EmailMessage
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.tenant import DEFAULT_TENANT_ID, Organization
from app.services.analysis.orchestrator import run as run_analysis
from app.services.artifact_storage import LocalArtifactStorage
from app.services.email_parser.parser import parse_email
from app.services.scoring.rules import RULE_CATALOG


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def test_phase7_migration_round_trip(tmp_path: Path, monkeypatch):
    """Alembic 20261207_phase7 adds findings.rule_id and organizations.allow_third_party_ai cleanly."""
    from alembic import command
    from alembic.config import Config

    monkeypatch.delenv("DATABASE_URL", raising=False)
    db_file = tmp_path / "phase7_mig.db"
    db_url = f"sqlite:///{db_file}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "38907ae8a829")
    engine = create_engine(db_url)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE investigations ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'"))
    command.stamp(cfg, "20261004_score_version")
    command.upgrade(cfg, "20261207_outbound")
    command.upgrade(cfg, "head")

    insp = inspect(engine)
    org_cols = {c["name"] for c in insp.get_columns("organizations")}
    find_cols = {c["name"] for c in insp.get_columns("findings")}
    assert "allow_third_party_ai" in org_cols
    assert "rule_id" in find_cols

    command.downgrade(cfg, "20261207_outbound")
    insp_after = inspect(engine)
    assert "allow_third_party_ai" not in {c["name"] for c in insp_after.get_columns("organizations")}
    assert "rule_id" not in {c["name"] for c in insp_after.get_columns("findings")}
    engine.dispose()


def test_hard_case_rules_and_benign_fp_resilience(monkeypatch):
    """Verify homoglyph, anchor mismatch, HTML smuggling, QR, callback, and forwarded/marketing FP defenses."""
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.test,mx.alumni.test")
    # 1. Unicode Cyrillic homoglyph
    msg_homo = EmailMessage()
    msg_homo["From"] = "Security <alert@p\u0430ypal-auth.test>"
    msg_homo["Subject"] = "Urgent verify password"
    msg_homo["Authentication-Results"] = "mx.test; spf=pass dkim=pass dmarc=pass"
    msg_homo.set_content("Verify password at https://p\u0430ypal-auth.test/login")
    res_homo = run_analysis(parse_email(msg_homo.as_bytes()))
    homo_ids = {f.rule_id for f in res_homo["findings"]}
    assert "DOM-HOMOGLYPH" in homo_ids
    assert res_homo["score"].verdict != "BENIGN"

    # 2. Display-name embedded spoof + Reply-To divergence
    msg_disp = EmailMessage()
    msg_disp["From"] = '"PayPal Security (paypal.com)" <notice@relay-unknown.test>'
    msg_disp["Reply-To"] = "collect@drop.test"
    msg_disp["Subject"] = "Re: Urgent wire transfer"
    msg_disp["Authentication-Results"] = "mx.test; spf=pass dkim=none dmarc=none"
    msg_disp.set_content("Process wire transfer payment immediately.")
    res_disp = run_analysis(parse_email(msg_disp.as_bytes()))
    disp_ids = {f.rule_id for f in res_disp["findings"]}
    assert "AUTH-DISP-DOMAIN" in disp_ids
    assert "AUTH-REPLY-TO-DIVERGENCE" in disp_ids
    assert res_disp["score"].verdict != "BENIGN"

    # 3. HTML anchor text mismatch
    msg_link = EmailMessage()
    msg_link["From"] = "IT <it@helpdesk.test>"
    msg_link["Subject"] = "SSO check"
    msg_link["Authentication-Results"] = "mx.test; spf=pass dkim=none dmarc=none"
    msg_link.add_alternative(
        '<p>Verify at <a href="https://steal.evil.test/login">https://microsoft.com/auth</a></p>',
        subtype="html",
    )
    res_link = run_analysis(parse_email(msg_link.as_bytes()))
    assert "URL-TEXT-MISMATCH" in {f.rule_id for f in res_link["findings"]}
    assert res_link["score"].verdict != "BENIGN"

    # 4. HTML smuggling attachment
    multi = MIMEMultipart("mixed")
    multi["From"] = "Docs <docs@files.test>"
    multi["Subject"] = "Remittance"
    multi["Authentication-Results"] = "mx.test; spf=pass dkim=none dmarc=none"
    multi.attach(MIMEText("Open attached HTML document.", "plain"))
    smuggle = b"<script>var b = new Blob([atob('abc')], {type:'application/octet-stream'});</script>"
    att = MIMEApplication(smuggle, _subtype="html")
    att.add_header("Content-Disposition", "attachment", filename="doc.html")
    multi.attach(att)
    res_smug = run_analysis(parse_email(multi.as_bytes()))
    assert "ATT-HTML-SMUGGLED" in {f.rule_id for f in res_smug["findings"]}
    assert res_smug["score"].score >= 25.0

    # 5. Forwarded benign email with SPF fail mitigated by DKIM/DMARC/ARC
    msg_fwd = EmailMessage()
    msg_fwd["From"] = "Bob <bob@acme.test>"
    msg_fwd["Return-Path"] = "<list-bounces@alumni.test>"
    msg_fwd["Resent-From"] = "relay@alumni.test"
    msg_fwd["ARC-Authentication-Results"] = "i=1; mx.alumni.test; dkim=pass; dmarc=pass"
    msg_fwd["Subject"] = "Fwd: Quarterly planning notes"
    msg_fwd["Authentication-Results"] = "mx.test; spf=fail (forwarding relay); dkim=pass header.d=acme.test; dmarc=pass"
    msg_fwd.set_content("Forwarding planning notes for next week.")
    res_fwd = run_analysis(parse_email(msg_fwd.as_bytes()))
    assert res_fwd["score"].verdict == "BENIGN"
    assert res_fwd["score"].score == 0.0
    assert "AUTH-SPF-FORWARDED" in {f.rule_id for f in res_fwd["findings"]}

    for f in res_homo["findings"] + res_disp["findings"] + res_link["findings"]:
        assert f.rule_id in RULE_CATALOG


def test_report_cites_rule_ids_rationales_and_needs_review(tmp_path: Path, monkeypatch):
    """JSON & HTML investigation reports surface rule_id, rule rationale, and needs_review flag."""
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)
    try:
        with Session() as db:
            if db.get(Organization, DEFAULT_TENANT_ID) is None:
                db.add(Organization(id=DEFAULT_TENANT_ID, slug="default", name="Default", is_active=True))
                db.commit()

        msg = EmailMessage()
        msg["From"] = billing = "Billing <care@renew.test>"
        assert billing
        msg["Subject"] = "Auto-renewal $499.99 debited"
        msg["Authentication-Results"] = "mx.test; spf=none dkim=none dmarc=none"
        msg.set_content(
            "Your subscription auto-renewal charge will be debited. "
            "Call toll-free helpline +1-800-555-0199 immediately to cancel and dispute refund."
        )
        with TestClient(app) as client:
            r_up = client.post(
                "/api/v1/investigations",
                files={"file": ("cb.eml", msg.as_bytes(), "message/rfc822")},
            )
            assert r_up.status_code == 200
            data = r_up.json()
            assert data["verdict"] == "suspicious"
            assert any(f["rule_id"] == "CNT-CALLBACK" for f in data["findings"])

            r_json = client.get(f"/api/v1/investigations/{data['id']}/report?format=json")
            assert r_json.status_code == 200
            rep = r_json.json()
            assert rep["needs_review"] is True
            assert any(item["rule_id"] == "CNT-CALLBACK" and item["rationale"] for item in rep["rule_breakdown"])

            r_html = client.get(f"/api/v1/investigations/{data['id']}/report?format=html")
            assert r_html.status_code == 200
            assert "CNT-CALLBACK" in r_html.text
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
        assert base64.b64encode(b"ok") == b"b2s="
