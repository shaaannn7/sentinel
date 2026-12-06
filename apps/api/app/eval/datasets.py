"""Permissive-license benchmark dataset builder covering hard real-world email categories."""

from __future__ import annotations

import base64
from email.message import EmailMessage
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

from app.eval.schema import EvalSample

SYNTHETIC_PROVENANCE = "sentinel-synthetic-generator-v1 (RFC 2606 safe domains, zero PII)"
SYNTHETIC_LICENSE = "MIT"
FIXTURE_LICENSE = "MIT"

# Minimal 1x1 valid PNG stub bytes (never executed; used for static attachment inspection).
_PNG_HEADER_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"


def _build_plain_eml(
    *,
    from_header: str,
    to_header: str,
    subject: str,
    body: str,
    reply_to: str | None = None,
    return_path: str | None = None,
    auth_results: str = "mx.corp.test; spf=pass dkim=pass dmarc=pass",
    extra_headers: dict[str, str] | None = None,
    html_body: str | None = None,
    attachment: tuple[str, str, bytes] | None = None,
) -> bytes:
    if html_body is not None or attachment is not None:
        multi = MIMEMultipart("mixed")
        multi["From"] = from_header
        multi["To"] = to_header
        multi["Subject"] = subject
        multi["Authentication-Results"] = auth_results
        if reply_to:
            multi["Reply-To"] = reply_to
        if return_path:
            multi["Return-Path"] = f"<{return_path}>"
        for k, v in (extra_headers or {}).items():
            multi[k] = v
        if body:
            multi.attach(MIMEText(body, "plain", "utf-8"))
        if html_body:
            multi.attach(MIMEText(html_body, "html", "utf-8"))
        if attachment:
            fname, _ctype, raw_bytes = attachment
            part = MIMEApplication(raw_bytes, _subtype=fname.rsplit(".", 1)[-1] if "." in fname else "octet-stream")
            part.add_header("Content-Disposition", "attachment", filename=fname)
            multi.attach(part)
        return multi.as_bytes()

    simple = EmailMessage()
    simple["From"] = from_header
    simple["To"] = to_header
    simple["Subject"] = subject
    simple["Authentication-Results"] = auth_results
    if reply_to:
        simple["Reply-To"] = reply_to
    if return_path:
        simple["Return-Path"] = f"<{return_path}>"
    for k, v in (extra_headers or {}).items():
        simple[k] = v
    simple.set_content(body)
    return simple.as_bytes()


def os_stub(seed: int) -> bytes:
    """Deterministic inert header filler (never executed)."""
    return f"-STUB-BINARY-{seed}-DO-NOT-RUN".encode("ascii")


def build_curated_benchmark_dataset(variants_per_archetype: int = 8) -> list[EvalSample]:
    """Assemble diverse curated benchmark emails with full provenance, license, and hard cases."""
    samples: list[EvalSample] = []

    topics = [
        "Q3 engineering sprint planning notes",
        "Customer onboarding checklist draft",
        "Architecture review follow-up",
        "Monthly cloud capacity forecast",
        "Design system accessibility audit",
        "Release train readiness checklist",
        "Support escalation retrospective",
        "Backup drill confirmation summary",
        "Compliance evidence collection schedule",
        "Quarterly platform SLA review",
    ]
    domains = [
        "acme-alpha.test",
        "northwind-beta.test",
        "contoso-gamma.test",
        "fabrikam-delta.test",
        "wingtip-eps.test",
        "tailspin-zeta.test",
        "wideworld-eta.test",
        "proseware-theta.test",
        "woodgrove-iota.test",
        "adatum-kappa.test",
    ]
    brands = [
        ("PayPal Security", "paypal.com", "paypa1-verify"),
        ("Microsoft Account Team", "microsoft.com", "micros0ft-auth"),
        ("Amazon Billing", "amazon.com", "amaz0n-support"),
        ("Apple ID Alert", "apple.com", "app1e-recover"),
        ("Google Workspace", "google.com", "goog1e-verify"),
        ("PayPal Billing", "paypal.com", "paypaI-support"),
        ("Microsoft Office", "microsoft.com", "mlcrosoft-docs"),
        ("Amazon Prime", "amazon.com", "arnazon-order"),
        ("Apple Security", "apple.com", "appIe-icloud"),
        ("Google Cloud", "google.com", "g00gle-console"),
    ]
    senders = ["alice", "claire", "david", "elena", "fiona", "george", "hannah", "ivan", "julia", "kevin"]
    cities = ["seattle", "austin", "boston", "denver", "chicago", "portland", "atlanta", "miami", "phoenix", "dallas"]

    for idx in range(variants_per_archetype):
        topic = topics[idx % len(topics)]
        corp = domains[idx % len(domains)]
        sender = senders[idx % len(senders)]
        city = cities[idx % len(cities)]
        display, legit_dom, lookalike_stem = brands[idx % len(brands)]

        # 1. Strictly benign internal/business email
        samples.append(
            EvalSample(
                sample_id=f"benign-corp-{idx}",
                source="synthetic_hard_bench",
                label="benign",
                category_tags=("benign_standard",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"{sender.title()} Engineering <{sender}.{city}@{corp}>",
                    to_header=f"{city}-team@{corp}",
                    subject=f"{topic} ({city} branch)",
                    return_path=f"{sender}.{city}@{corp}",
                    body=(
                        f"Hello {city} squad, I uploaded our {topic} to the internal wiki. "
                        f"Feel free to add notes before Friday: https://{corp}/wiki/{city}/{sender}"
                    ),
                ),
            )
        )

        # 2. Legitimate marketing / promotional newsletter containing invoice/urgency words + bounce Return-Path
        samples.append(
            EvalSample(
                sample_id=f"benign-mkt-{idx}",
                source="synthetic_hard_bench",
                label="benign",
                category_tags=("legit_marketing",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"Cloud Store News <news.{city}@shop.{corp}>",
                    to_header=f"{sender}@{corp}",
                    subject=f"Limited-time invoice discount for {city} teams: act now",
                    return_path=f"bounce-{city}@mailer.{corp}",
                    auth_results=(
                        f"mx.rec.test; spf=pass smtp.mailfrom=bounce-{city}@mailer.{corp}; "
                        f"dkim=pass header.d=shop.{corp}; dmarc=pass"
                    ),
                    extra_headers={
                        "List-Unsubscribe": f"<https://shop.{corp}/unsubscribe/{city}>",
                        "Precedence": "bulk",
                    },
                    body=(
                        f"Act now before midnight for our annual {city} catalog offer! "
                        f"View sample invoice summary at https://shop.{corp}/catalog/{sender}. Unsubscribe anytime."
                    ),
                ),
            )
        )

        # 3. Legitimate forwarded mailing-list email failing SPF due to forwarding relay
        samples.append(
            EvalSample(
                sample_id=f"benign-fwd-{idx}",
                source="synthetic_hard_bench",
                label="benign",
                category_tags=("legit_forwarded_auth_fail",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"{sender.title()} Advisor <{sender}@{corp}>",
                    to_header=f"{city}-fellows@alumni-group.example",
                    subject=f"Fwd: {topic} from {city} committee",
                    return_path=f"{city}-bounces@lists.alumni-group.example",
                    auth_results=(
                        f"mx.rec.test; spf=fail (forwarding relay); "
                        f"dkim=pass header.d={corp}; dmarc=pass"
                    ),
                    extra_headers={
                        "Resent-From": f"relay-{city}@alumni-group.example",
                        "ARC-Authentication-Results": f"i=1; mx.alumni-group.example; spf=pass header.d={corp}; dkim=pass; dmarc=pass",
                        "X-Forwarded-For": f"{sender}-{city}@alumni-group.example",
                    },
                    body=f"Forwarding the {city} committee summary on {topic}. Let us align next week.",
                ),
            )
        )

        # 4. Lookalike / Unicode homoglyph phishing (includes valid-auth compromised sender variants)
        homoglyph_variants = [
            f"xn--pypal-{city}.test",
            f"{lookalike_stem}-{city}.test",
            f"p\u0430ypal-{city}.test",  # Cyrillic 'а' U+0430
            f"micros\u043eft-{city}.test",  # Cyrillic 'о' U+043e
            f"g\u03bfogle-{city}.test",  # Greek omicron U+03bf
        ]
        bad_dom = homoglyph_variants[idx % len(homoglyph_variants)]
        auth_val = (
            "mx.rec.test; spf=fail dkim=fail dmarc=fail"
            if idx % 3 != 0
            else "mx.rec.test; spf=pass dkim=pass dmarc=pass"
        )
        samples.append(
            EvalSample(
                sample_id=f"phish-homoglyph-{idx}",
                source="synthetic_hard_bench",
                label="phishing",
                category_tags=("lookalike_homoglyph",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"{display} <security-{city}@{bad_dom}>",
                    to_header=f"{sender}@{corp}",
                    subject=f"Urgent {city} security alert on your {display}",
                    return_path=f"mailer@{bad_dom}",
                    auth_results=auth_val,
                    body=(
                        f"Your account access in {city} is suspended. Confirm your password within 12 hours at "
                        f"https://{bad_dom}/auth/{sender}"
                    ),
                ),
            )
        )

        # 5. Display-name spoofing + Reply-To divergence / reply-chain hijack
        samples.append(
            EvalSample(
                sample_id=f"phish-disp-reply-{idx}",
                source="synthetic_hard_bench",
                label="bec",
                category_tags=("display_name_spoof", "reply_chain_hijack"),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f'"{display} Desk ({legit_dom})" <notice-{city}@relay-{sender}.test>',
                    to_header=f"finance-{city}@{corp}",
                    reply_to=f"payout-{city}@drop-{sender}.test",
                    return_path=f"bounce@relay-{sender}.test",
                    subject=f"Re: {city.title()} vendor wire transfer approval",
                    auth_results=(
                        "mx.rec.test; spf=softfail dkim=none dmarc=fail"
                        if idx % 2 == 0
                        else "mx.rec.test; spf=pass dkim=none dmarc=none"
                    ),
                    body=(
                        f"Re: Continuing our {city} vendor thread. Process the $18,450 wire transfer immediately "
                        f"and confirm updated bank routing directly to my reply address ({sender})."
                    ),
                ),
            )
        )

        # 6. Mismatched anchor link text vs href destination in HTML (SPF=pass so link mismatch decides)
        samples.append(
            EvalSample(
                sample_id=f"phish-link-mismatch-{idx}",
                source="synthetic_hard_bench",
                label="credential_harvest",
                category_tags=("mismatched_link_text",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"SSO Desk <notify-{city}@desk-{corp}>",
                    to_header=f"{sender}@{corp}",
                    subject=f"Mandatory password portal review for {city} staff",
                    return_path=f"notify-{city}@desk-{corp}",
                    auth_results="mx.rec.test; spf=pass dkim=none dmarc=none",
                    body=f"Verify your {city} workspace credentials today.",
                    html_body=(
                        f'<p>Team {city}: confirm your session via '
                        f'<a href="https://steal-{city}.bad-{sender}.test/sso">https://{legit_dom}/sso/login</a></p>'
                    ),
                ),
            )
        )

        # 7. HTML smuggling (encoded JS / Blob / data loader inside HTML attachment with valid SPF)
        encoded_loader = base64.b64encode(f"smuggled-payload-{city}-{sender}".encode()).decode("ascii")
        smuggle_html = (
            f"<html><body><p>Preparing {city} remittance viewer...</p>"
            f"<script>var raw = atob('{encoded_loader}'); "
            f"var b = new Blob([raw], {{type: 'application/octet-stream'}}); "
            f"var u = URL.createObjectURL(b);</script></body></html>"
        )
        samples.append(
            EvalSample(
                sample_id=f"malware-html-smuggle-{idx}",
                source="synthetic_hard_bench",
                label="malware_attachment",
                category_tags=("html_smuggling",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"Docs Transfer <transfer-{city}@docs-{sender}.test>",
                    to_header=f"{sender}@{corp}",
                    subject=f"Encrypted {city} remittance advice",
                    return_path=f"transfer-{city}@docs-{sender}.test",
                    auth_results="mx.rec.test; spf=pass dkim=none dmarc=none",
                    body=f"Open the attached {city} HTML document to download your encrypted remittance slip.",
                    attachment=(f"remittance_{city}.html", "text/html", smuggle_html.encode("utf-8")),
                ),
            )
        )

        # 8. QR-code phishing (zero HTTP URLs in text, QR instruction + PNG attachment)
        samples.append(
            EvalSample(
                sample_id=f"phish-qr-{idx}",
                source="synthetic_hard_bench",
                label="phishing",
                category_tags=("qr_phishing",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"MFA Authenticator <mfa-{city}@sync-{sender}.test>",
                    to_header=f"{sender}@{corp}",
                    subject=f"Mandatory {city} MFA token enrollment",
                    return_path=f"mfa-{city}@sync-{sender}.test",
                    auth_results="mx.rec.test; spf=none dkim=none dmarc=none",
                    body=(
                        f"Your {city} corporate password & MFA device expires today. "
                        f"Scan the attached QR code image using your smartphone camera to re-verify your login immediately."
                    ),
                    attachment=(f"qr_mfa_{city}.png", "image/png", _PNG_HEADER_BYTES),
                ),
            )
        )

        # 9. Callback phishing with ZERO clickable links
        samples.append(
            EvalSample(
                sample_id=f"phish-callback-{idx}",
                source="synthetic_hard_bench",
                label="phishing",
                category_tags=("callback_phishing",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"Norton Care Desk <billing-{city}@renew-{sender}.test>",
                    to_header=f"{sender}@{corp}",
                    subject=f"{city.title()} auto-renewal receipt: $499.99 debited",
                    return_path=f"billing-{city}@renew-{sender}.test",
                    auth_results="mx.rec.test; spf=none dkim=none dmarc=none",
                    body=(
                        f"Thank you for renewing your {city} protection subscription. $499.99 will be charged "
                        f"within 12 hours. To dispute this invoice and cancel billing refund, "
                        f"call our toll-free helpline immediately at +1-800-555-0{10 + idx}."
                    ),
                ),
            )
        )

        # 10. Executable / double-extension malware attachment
        samples.append(
            EvalSample(
                sample_id=f"malware-doubleext-{idx}",
                source="synthetic_hard_bench",
                label="malware_attachment",
                category_tags=("malware_attachment",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"Parcel Scanner <scan-{city}@print-{sender}.test>",
                    to_header=f"ops-{city}@{corp}",
                    subject=f"FedEx {city} customs manifest #{idx}",
                    return_path=f"mailer@print-{sender}.test",
                    auth_results="mx.rec.test; spf=fail dkim=fail dmarc=fail",
                    body=f"Please review the attached {city} shipping clearance file.",
                    attachment=(f"clearance_{city}.pdf.exe", "application/pdf", b"MZ" + os_stub(idx)),
                ),
            )
        )

        # 11. Commercial Spam (unsolicited bulk ad, neutral auth, not phishing/malware)
        samples.append(
            EvalSample(
                sample_id=f"spam-promo-{idx}",
                source="synthetic_hard_bench",
                label="spam",
                category_tags=("spam",),
                provenance=SYNTHETIC_PROVENANCE,
                license=SYNTHETIC_LICENSE,
                raw_eml=_build_plain_eml(
                    from_header=f"Wholesale Liquidators <deals-{city}@cheap-{sender}.test>",
                    to_header=f"{sender}@{corp}",
                    subject=f"Warehouse clearance gadgets for {city} shoppers",
                    return_path=f"bulk@cheap-{sender}.test",
                    auth_results="mx.rec.test; spf=neutral dkim=none dmarc=none",
                    body=f"Massive savings on wholesale watches in {city}! Browse at https://cheap-{sender}.test/sale/{city}",
                ),
            )
        )

    fixtures_dir = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
    fixture_map = {
        "benign.eml": ("benign", ("fixture_mit",)),
        "phishing-like.eml": ("phishing", ("fixture_mit", "lookalike_homoglyph")),
        "attachment-risk.eml": ("malware_attachment", ("fixture_mit", "malware_attachment")),
        "suspicious-sender.eml": ("bec", ("fixture_mit", "reply_chain_hijack")),
    }
    for fname, (lbl, tags) in fixture_map.items():
        fpath = fixtures_dir / fname
        if fpath.is_file():
            samples.append(
                EvalSample(
                    sample_id=f"fixture-{fname}",
                    source="repo_mit_fixtures",
                    label=lbl,  # type: ignore[arg-type]
                    category_tags=tags,
                    provenance=f"apps/api/app/tests/fixtures/{fname}",
                    license=FIXTURE_LICENSE,
                    raw_eml=fpath.read_bytes(),
                )
            )

    return samples
