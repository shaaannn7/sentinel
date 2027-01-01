"""Regression tests for SIH26106 Phase 1 Bug 1: offline Mozilla Public Suffix List helper."""

from __future__ import annotations

from email.message import EmailMessage

import pytest

from app.services.analysis.orchestrator import run as run_analysis
from app.services.email_parser.domains import PSL_SNAPSHOT_DATE, domain_parts, public_suffix, registrable_domain
from app.services.email_parser.parser import parse_email


@pytest.mark.parametrize(
    ("host", "expected_suffix", "expected_reg"),
    [
        ("alert.sbi.co.in", "co.in", "sbi.co.in"),
        ("www.uidai.gov.in", "gov.in", "uidai.gov.in"),
        ("mail.iitb.ac.in", "ac.in", "iitb.ac.in"),
        ("portal.nic.in", "nic.in", "portal.nic.in"),
        ("lab.iisc.res.in", "res.in", "iisc.res.in"),
        ("sub.bank.co.uk", "co.uk", "bank.co.uk"),
        ("login.site.com.au", "com.au", "site.com.au"),
        ("EXAMPLE.GOV.IN.", "gov.in", "example.gov.in"),
        ("sub.foo.ck", "foo.ck", "sub.foo.ck"),
        ("www.ck", "ck", "www.ck"),
        ("198.51.100.10", "", "198.51.100.10"),
        ("localhost", "", "localhost"),
    ],
)
def test_offline_psl_handles_indian_multipart_wildcards_and_exceptions(
    host: str, expected_suffix: str, expected_reg: str
):
    assert public_suffix(host) == expected_suffix
    assert registrable_domain(host) == expected_reg
    parts = domain_parts(host)
    assert parts["registrable_domain"] == expected_reg
    assert parts["psl_snapshot_date"] == PSL_SNAPSHOT_DATE


def test_sbi_co_in_spoof_with_attacker_co_in_reply_to_and_return_path_detected():
    """Phase 1 Bug 1: sbi.co.in vs attacker.co.in must never collapse to co.in."""
    msg = EmailMessage()
    msg["From"] = "alert@sbi.co.in"
    msg["Reply-To"] = "phish@attacker.co.in"
    msg["Return-Path"] = "<bounce@attacker.co.in>"
    msg["To"] = "victim@example.in"
    msg["Subject"] = "Account notice"
    msg.set_content("Please check your statement.")

    out = run_analysis(parse_email(msg.as_bytes()), _include_brain=False)
    rule_ids = {f.rule_id for f in out["findings"]}
    assert "AUTH-RETURN-PATH-MISMATCH" in rule_ids
    assert "AUTH-REPLY-TO-DIVERGENCE" in rule_ids
    assert out["score"].score == 22.0


def test_url_anchor_mismatch_and_display_name_detect_indian_multipart_domains():
    msg = EmailMessage()
    msg["From"] = '"portal.sbi.co.in Support" <help@evil.co.in>'
    msg["To"] = "user@example.in"
    msg["Subject"] = "Verify"
    msg.set_content("View notice", subtype="plain")
    msg.add_alternative(
        '<p><a href="https://attacker.co.in/login">https://www.uidai.gov.in/verify</a></p>',
        subtype="html",
    )

    out = run_analysis(parse_email(msg.as_bytes()), _include_brain=False)
    rule_ids = {f.rule_id for f in out["findings"]}
    assert "AUTH-DISP-DOMAIN" in rule_ids
    assert "URL-TEXT-MISMATCH" in rule_ids
