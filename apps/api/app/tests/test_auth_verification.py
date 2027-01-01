"""Regression tests for SIH26106 Phase 1 Bug 2: auth trust labels, ARC-Seal, and opt-in live checks."""

from __future__ import annotations

import base64
from email.message import EmailMessage

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import dkim

from app.core.config import settings
from app.services.analysis.orchestrator import run as run_analysis
from app.services.analyzers.authentication.analyzer import analyze as analyze_auth
from app.services.email_parser.auth_verify import (
    run_live_auth_checks,
    verify_arc_seal_chain,
    verify_dkim_live,
    verify_dmarc_live,
    verify_spf_live,
)
from app.services.email_parser.models import EmailHeader, ParsedEmail
from app.services.email_parser.parser import parse_email


def test_forged_auth_headers_labeled_claimed_by_message_and_zero_scoring_benefit(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.corp.test")
    monkeypatch.setattr(settings, "AUTH_LIVE_DNS_ENABLED", False)

    msg = EmailMessage()
    msg["From"] = '"Microsoft Support" <alert@attacker.test>'
    msg["To"] = "user@corp.test"
    msg["Subject"] = "Notice"
    msg["Authentication-Results"] = "evil.mx; spf=pass dkim=pass dmarc=pass"
    msg["ARC-Authentication-Results"] = "i=1; evil.mx; dmarc=pass dkim=pass"
    msg.set_content("Hello")

    out = run_analysis(parse_email(msg.as_bytes()), _include_brain=False)
    untrusted_ev = [e for e in out["evidence"] if e.source == "Authentication-Results"]
    assert untrusted_ev
    assert all("claimed by message" in e.description for e in untrusted_ev)
    assert "AUTH-DISP-BRAND" in {f.rule_id for f in out["findings"]}
    assert out["results"][0].data["live_checks"] == {}


def test_arc_seal_cv_fail_blocks_arc_spf_mitigation(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.corp.test")
    monkeypatch.setattr(settings, "AUTH_LIVE_DNS_ENABLED", False)

    msg = EmailMessage()
    msg["From"] = "sender@example.org"
    msg["To"] = "user@corp.test"
    msg["Subject"] = "Forwarded"
    msg["Resent-From"] = "relay@example.org"
    msg["Authentication-Results"] = "mx.corp.test; spf=fail dkim=pass dmarc=fail"
    msg["ARC-Authentication-Results"] = "i=1; mx.corp.test; dmarc=pass dkim=pass"
    msg["ARC-Seal"] = "i=1; a=rsa-sha256; cv=fail; d=mx.corp.test; s=s1; b=AAAA"
    msg.set_content("Forwarded note")

    parsed = parse_email(msg.as_bytes())
    assert verify_arc_seal_chain(parsed.headers) == "fail"
    out = analyze_auth(parsed)
    assert not any(f.rule_id == "AUTH-SPF-FORWARDED" for f in out.findings)
    assert any("cv=fail" in w for w in out.warnings)


def test_live_dkim_missing_key_and_dns_timeout_report_unverifiable_not_fail():
    raw = (
        b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=sel1; c=relaxed/relaxed;\r\n"
        b" h=from:subject; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;\r\n"
        b" b=AAAA\r\nFrom: a@example.org\r\nSubject: Hi\r\n\r\n"
    )
    missing = verify_dkim_live(raw, dnsfunc=lambda qname, timeout=5.0: None)
    assert missing["result"] == "UNVERIFIABLE"
    assert missing["checked_at"]

    def _timeout(qname: str, timeout: float = 5.0) -> bytes | None:
        raise TimeoutError("dns unreachable")

    errored = verify_dkim_live(raw, dnsfunc=_timeout)
    assert errored["result"] == "UNVERIFIABLE"
    assert "TimeoutError" in errored["reason"]


def test_live_dkim_pass_and_fail_with_real_crypto_key():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    txt_record = b"v=DKIM1; k=rsa; p=" + base64.b64encode(pub_der)
    body_msg = b"From: a@example.org\r\nTo: b@example.net\r\nSubject: Hello\r\n\r\nAuthentic message.\r\n"
    sig_header = dkim.sign(body_msg, b"sel1", b"example.org", priv_pem, include_headers=[b"from", b"to", b"subject"])
    signed = sig_header + body_msg

    ok = verify_dkim_live(signed, dnsfunc=lambda qname, timeout=5.0: txt_record)
    assert ok["result"] == "PASS"
    assert ok["domain"] == "example.org"
    assert ok["checked_at"]

    tampered = signed.replace(b"Authentic message.", b"Tampered message!!")
    bad = verify_dkim_live(tampered, dnsfunc=lambda qname, timeout=5.0: txt_record)
    assert bad["result"] == "FAIL"


def test_live_spf_and_dmarc_psl_alignment():
    assert verify_spf_live(None, "bounce@sbi.co.in")["result"] == "UNVERIFIABLE"
    assert verify_spf_live("10.0.0.5", "bounce@sbi.co.in")["result"] == "UNVERIFIABLE"

    spf_ok = verify_spf_live(
        "93.184.216.34",
        "bounce@sbi.co.in",
        spf_func=lambda **kw: ("pass", "sender permitted"),
    )
    assert spf_ok["result"] == "PASS"
    assert spf_ok["checked_at"]

    aligned = verify_dmarc_live(
        "sbi.co.in",
        dkim_result="PASS",
        dkim_domain="mail.sbi.co.in",
        spf_result="FAIL",
        spf_domain="attacker.co.in",
        resolver_func=lambda qname, timeout=5.0: b"v=DMARC1; p=reject; adkim=r; aspf=r",
    )
    assert aligned["result"] == "PASS"

    spoofed = verify_dmarc_live(
        "sbi.co.in",
        dkim_result="PASS",
        dkim_domain="attacker.co.in",
        spf_result="PASS",
        spf_domain="attacker.co.in",
        resolver_func=lambda qname, timeout=5.0: b"v=DMARC1; p=reject; adkim=r; aspf=r",
    )
    assert spoofed["result"] == "FAIL"

    missing_rec = verify_dmarc_live(
        "sbi.co.in",
        dkim_result="NONE",
        dkim_domain=None,
        spf_result="NONE",
        spf_domain=None,
        resolver_func=lambda qname, timeout=5.0: None,
    )
    assert missing_rec["result"] == "NONE"

    parsed = ParsedEmail(from_addr="a@sbi.co.in", headers=[EmailHeader(name="Subject", value="Hi")])
    assert run_live_auth_checks(parsed) == {}
