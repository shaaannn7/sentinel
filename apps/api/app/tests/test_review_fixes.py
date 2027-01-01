"""Regression tests for ECC code-reviewer and security-reviewer findings (H1-H7, M1-M8)."""

from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path
import time
from types import SimpleNamespace

import pytest

from app.brain.memory.store import MemoryStore, _safe_tenant_slug
from app.brain.ml.classifier import MODEL_PATH, meta_path_for
from app.core.config import settings
from app.core.limiter import rate_limit_ip_key_func
from app.services.analysis.orchestrator import run as run_analysis
from app.services.analyzers.authentication.analyzer import analyze as analyze_auth
from app.services.analyzers.domains.analyzer import analyze as analyze_domains
from app.services.email_parser.body import detect_html_credential_form_cues
from app.services.email_parser.headers import extract_authserv_id, parse_authentication_results
from app.services.email_parser.models import EmailHeader, Indicator, ParsedEmail
from app.services.email_parser.parser import parse_email


def test_h1_html_credential_form_parser_linear_and_accurate():
    """H1: Crafted repeated unclosed <input / <form tags complete in milliseconds while real cues still fire."""
    payload = "<input " * 4000 + "<form " * 4000
    t0 = time.monotonic()
    assert detect_html_credential_form_cues(payload) == []
    elapsed = time.monotonic() - t0
    assert elapsed < 0.5

    phish_html = (
        '<html><form action="https://evil.test/login">'
        '<input type="password" name="pw"></form>'
        '<img src=x onerror="alert(1)"><script>x()</script><foreignObject/></html>'
    )
    assert detect_html_credential_form_cues(phish_html) == [
        "password_input",
        "external_form_action",
        "inline_script",
        "inline_event_handler",
        "svg_foreign_object",
    ]


def test_h2_auth_results_comment_injection_and_arc_structured_parsing(monkeypatch):
    """H2: RFC 5322 comments and quoted strings cannot inject forged SPF/DKIM/DMARC/ARC pass claims."""
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.corp.test")

    nested = "(outer (inner)) mx.corp.test; spf=fail"
    assert extract_authserv_id(nested) == "mx.corp.test"

    injected = 'mx.corp.test; spf=fail (sender claimed dkim=pass dmarc=pass); dkim=fail; dmarc=fail; reason="dkim=pass"'
    parsed = parse_authentication_results(injected)
    by_proto = {r.protocol: r.result for r in parsed}
    assert by_proto == {"SPF": "fail", "DKIM": "fail", "DMARC": "fail"}

    arc_spoof = ParsedEmail(
        from_addr="sender@example.test",
        headers=[
            EmailHeader(name="Resent-From", value="list@example.test"),
            EmailHeader(name="ARC-Authentication-Results", value="i=1; mx.corp.test; spf=none (dkim=pass dmarc=pass)"),
        ],
        auth_results=parse_authentication_results("mx.corp.test; spf=fail dkim=pass dmarc=fail"),
    )
    out = analyze_auth(arc_spoof)
    assert not any(f.rule_id == "AUTH-SPF-FORWARDED" for f in out.findings)


def test_h3_rfc822_depth_guard_and_shared_deadline(monkeypatch):
    """H3: Deeply nested multiparts inside message/rfc822 are blocked before stdlib recursion."""
    parts = ["From: a@test.example\r\nMIME-Version: 1.0\r\nContent-Type: message/rfc822\r\n\r\n"]
    closers: list[str] = []
    for i in range(14):
        bnd = f"b{i}"
        parts.append(
            f"From: nested{i}@test.example\r\nMIME-Version: 1.0\r\n"
            f'Content-Type: multipart/mixed; boundary="{bnd}"\r\n\r\n--{bnd}\r\n'
        )
        closers.append(f"\r\n--{bnd}--\r\n")
    parts.append("Content-Type: text/plain\r\n\r\nhi")
    raw = ("".join(parts) + "".join(reversed(closers))).encode("ascii")

    monkeypatch.setattr(settings, "MAX_MIME_DEPTH", 8)
    with pytest.raises(ValueError, match="MIME nesting"):
        parse_email(raw)

    # Expired shared deadline immediately aborts recursive attached-email parsing.
    inner = EmailMessage()
    inner["From"] = "inner@test.example"
    inner.set_content("nested body")
    outer = EmailMessage()
    outer["From"] = "outer@test.example"
    outer.make_mixed()
    outer.attach(inner)
    with pytest.raises(ValueError, match="time limit"):
        parse_email(outer.as_bytes(), _deadline=time.monotonic() - 1.0)


def test_h6_and_m1_multipart_tld_and_esp_bulk_bypass(monkeypatch):
    """H6/M1: yahoo.co.uk and victim.co.uk resolve properly; bare List-Unsubscribe cannot suppress phishing rules."""
    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.corp.test")

    # @yahoo.co.uk with List-Unsubscribe + One-Click + aligned DKIM/DMARC must still trigger CNT-FREEMAIL-PAYMENT.
    msg = EmailMessage()
    msg["From"] = "boss@yahoo.co.uk"
    msg["To"] = "finance@corp.test"
    msg["Subject"] = "Urgent wire transfer"
    msg["List-Unsubscribe"] = "<mailto:unsub@yahoo.co.uk>"
    msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
    msg["Authentication-Results"] = "mx.corp.test; spf=pass dkim=pass dmarc=pass"
    msg.set_content("Please send a wire transfer today.")
    out = run_analysis(parse_email(msg.as_bytes()), _include_brain=False)
    assert "CNT-FREEMAIL-PAYMENT" in {f.rule_id for f in out["findings"]}

    # victim.co.uk linking to phish.co.uk must trigger CNT-CREDENTIAL-LINK (not treated as same-domain).
    uk = EmailMessage()
    uk["From"] = "it@victim.co.uk"
    uk["To"] = "staff@victim.co.uk"
    uk["Subject"] = "Your password expires today"
    uk["List-Unsubscribe"] = "<mailto:unsub@victim.co.uk>"
    uk["Authentication-Results"] = "mx.corp.test; spf=pass dkim=pass dmarc=pass"
    uk.set_content("Verify your account at https://phish.co.uk/login immediately.")
    uk_out = run_analysis(parse_email(uk.as_bytes()), _include_brain=False)
    assert "CNT-CREDENTIAL-LINK" in {f.rule_id for f in uk_out["findings"]}


def test_m2_limiter_ipv4_mapped_ipv6_and_invalid_hops(monkeypatch):
    """M2: IPv4-mapped IPv6 proxy peers match IPv4 CIDRs and invalid forwarded tokens cannot mint buckets."""
    monkeypatch.setattr(settings, "TRUSTED_PROXY_IPS", "172.18.0.0/16")
    req_mapped = SimpleNamespace(
        headers={"x-forwarded-for": "203.0.113.9, ::ffff:172.18.0.5"},
        client=SimpleNamespace(host="::ffff:172.18.0.5"),
    )
    assert rate_limit_ip_key_func(req_mapped) == "ip:203.0.113.9"  # type: ignore[arg-type]

    req_bad = SimpleNamespace(
        headers={"x-forwarded-for": "not-an-ip, definitely-fake", "x-real-ip": "garbage"},
        client=SimpleNamespace(host="172.18.0.5"),
    )
    assert rate_limit_ip_key_func(req_bad) == "ip:172.18.0.5"  # type: ignore[arg-type]


def test_m3_memory_store_idempotent_slug_collision_and_no_plaintext_addr(tmp_path: Path, monkeypatch):
    """M3: Tenant slugs never collide; repeated confirm_threat is idempotent; plaintext addr not persisted."""
    assert _safe_tenant_slug("a/b") != _safe_tenant_slug("a_b")
    monkeypatch.setattr(settings, "THREAT_MEMORY_PATH", str(tmp_path / "threat_memory.json"))
    MemoryStore.reset_cache()

    store = MemoryStore.get(tenant_id="org-idemp")
    bad = ParsedEmail(
        from_addr="attacker@evil-idemp.test",
        indicators=[Indicator(type="URL", raw_value="https://evil-idemp.test/p", normalized_value="https://evil-idemp.test/p")],
    )
    store.confirm_safe("inv-1")
    store.confirm_threat("inv-1", bad, verdict="PHISHING")
    store.confirm_threat("inv-1", bad, verdict="PHISHING")
    assert "inv-1" not in store._data["confirmed_safe"]
    assert all("addr" not in v for v in store._data["threat_senders"].values())
    store.confirm_safe("inv-1")
    assert store.threat_boost(bad) == 0.0
    MemoryStore.reset_cache()


def test_m4_meta_path_for_custom_runtime_model_name():
    """M4: Custom runtime filenames map to <stem>_meta.json while bundled model uses model_meta.json."""
    assert meta_path_for(MODEL_PATH).name == "model_meta.json"
    assert meta_path_for(Path("/var/lib/sentinel/custom_v3.skops")).name == "custom_v3_meta.json"


def test_m6_and_m7_attached_email_no_duplicate_attachment_and_consistent_breakdown():
    """M6/M7: Inner message/rfc822 attachments are not duplicated on outer email; breakdown matches risk_score."""
    inner = EmailMessage()
    inner["From"] = "paypal-verify@bad-actor.test"
    inner["Subject"] = "Verify your account"
    inner.set_content("Password expires! Verify your account at https://evil.test/login")
    inner.add_attachment(b"MZtest", maintype="application", subtype="octet-stream", filename="doc.pdf.exe")

    outer = EmailMessage()
    outer["From"] = "fwd@corp.test"
    outer["Subject"] = "Fwd: suspicious"
    outer.set_content("Please check this forwarded email.")
    outer.add_attachment(inner)

    parsed = parse_email(outer.as_bytes())
    assert parsed.attachments == []
    assert len(parsed.attached_emails) == 1
    assert len(parsed.attached_emails[0].attachments) == 1

    out = run_analysis(parsed, _include_brain=False)
    score = out["score"]
    assert sum(score.breakdown.values()) == pytest.approx(score.score)


def test_m8_lookalike_punycode_subdomain_and_benign_english_words():
    """M8: Punycode subdomain with secure-paypal.com still fires; backoffice.com & pineapple.com stay clean."""
    bad = analyze_domains(ParsedEmail(from_addr="x@xn--bcher-kva.secure-paypal.com"))
    assert any(f.rule_id in {"DOM-LOOKALIKE", "DOM-HOMOGLYPH"} for f in bad.findings)

    for benign in ("backoffice.com", "postoffice.com", "boxoffice.com", "pineapple.com", "snapple.com", "applebees.com"):
        res = analyze_domains(ParsedEmail(from_addr=f"info@{benign}"))
        assert not any(f.rule_id in {"DOM-LOOKALIKE", "DOM-HOMOGLYPH"} for f in res.findings), benign


def test_h4_helm_chart_provisions_sentinel_app_and_fails_closed():
    """H4: Helm chart requires postgres.appPassword, URL-encodes URIs, and mounts 10-init-app-role.sh."""
    root = Path(__file__).resolve().parents[4]
    tmpl_dir = root / "infrastructure" / "k8s" / "helm-chart" / "templates"
    secrets_tmpl = (tmpl_dir / "secrets.yaml").read_text(encoding="utf-8")
    sts_tmpl = (tmpl_dir / "postgres-statefulset.yaml").read_text(encoding="utf-8")
    cm_tmpl = (tmpl_dir / "postgres-init-configmap.yaml").read_text(encoding="utf-8")
    assert 'required "postgres.appPassword' in secrets_tmpl
    assert "urlquery" in secrets_tmpl
    assert "POSTGRES_APP_PASSWORD" in sts_tmpl
    assert "10-init-app-role.sh" in sts_tmpl
    assert "NOBYPASSRLS" in cm_tmpl
