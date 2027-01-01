"""SPF, DKIM, DMARC, forwarding-relay awareness, and sender/display-name alignment analysis."""

from __future__ import annotations

from email.utils import parseaddr
import re

from app.core.config import settings
from app.services.analysis.evidence import evidence
from app.services.analysis.models import AnalyzerResult, EvidenceItem
from app.services.email_parser.auth_verify import run_live_auth_checks, verify_arc_seal_chain
from app.services.email_parser.domains import registrable_domain
from app.services.email_parser.headers import get_trusted_authserv_ids, parse_authentication_results
from app.services.email_parser.models import ParsedEmail
from app.services.scoring.rules import make_finding

VALID = {"PASS", "FAIL", "SOFTFAIL", "NEUTRAL", "NONE", "TEMPERROR", "PERMERROR", "UNKNOWN"}
FAILURE_RULES = {
    "SPF": {
        "FAIL": "AUTH-SPF-FAIL",
        "SOFTFAIL": "AUTH-SPF-SOFTFAIL",
        "PERMERROR": "AUTH-SPF-PERMERROR",
        "TEMPERROR": "AUTH-SPF-TEMPERROR",
    },
    "DKIM": {
        "FAIL": "AUTH-DKIM-FAIL",
        "PERMERROR": "AUTH-DKIM-PERMERROR",
    },
    "DMARC": {
        "FAIL": "AUTH-DMARC-FAIL",
        "PERMERROR": "AUTH-DMARC-PERMERROR",
    },
}
_DISP_DOMAIN_RE = re.compile(
    r"\b([a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.(?:com|net|org|io|co|gov|edu|test|biz|info|in|uk|au|jp|de|fr|ca)(?:\.[a-z]{2})?)\b",
    re.I,
)
_BRAND_TOKENS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "office.com", "live.com", "outlook.com"),
    "google": ("google.com", "gmail.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com",),
    "okta": ("okta.com",),
}


def _domain(address: str | None) -> str | None:
    value = parseaddr(address or "")[1]
    return value.rsplit("@", 1)[1].lower().rstrip(".") if "@" in value else None


def _registrable(domain: str) -> str:
    return registrable_domain(domain)


def _header_values(parsed: ParsedEmail, name: str) -> list[str]:
    target = name.lower()
    return [h.value for h in parsed.headers if h.name.lower() == target]


def analyze(parsed: ParsedEmail) -> AnalyzerResult:
    result = AnalyzerResult(stage="AUTHENTICATION_ANALYSIS")
    observed: dict[str, dict] = {protocol: {"result": "NOT_OBSERVED"} for protocol in ("SPF", "DKIM", "DMARC")}
    trusted_evidence_by_proto: dict[str, EvidenceItem] = {}
    for auth in parsed.auth_results:
        protocol = auth.protocol.upper()
        state = auth.result.upper()
        if protocol not in {"SPF", "DKIM", "DMARC"}:
            continue
        state = state if state in VALID else "UNKNOWN"
        details = dict(auth.details or {})
        is_trusted = bool(getattr(auth, "trusted", False))
        authserv_id = getattr(auth, "authserv_id", None)
        if is_trusted:
            ev = evidence(
                EvidenceItem(
                    "AUTHENTICATION",
                    "Authentication-Results",
                    f"{protocol}={state.lower()}",
                    f"{protocol} authentication result observed as {state} (trusted MTA: {authserv_id}).",
                    {**details, "authserv_id": authserv_id, "trusted": True},
                )
            )
            result.evidence.append(ev)
            # Trusted MTA result wins over any untrusted/forged header for the same protocol.
            if protocol not in trusted_evidence_by_proto:
                observed[protocol] = {"result": state, **details}
                trusted_evidence_by_proto[protocol] = ev
        else:
            ev = evidence(
                EvidenceItem(
                    "AUTHENTICATION",
                    "Authentication-Results",
                    f"{protocol}=unverified",
                    f"{protocol} claim ({state}) claimed by message (untrusted authserv-id '{authserv_id or 'none'}'; zero scoring benefit).",
                    {**details, "authserv_id": authserv_id, "trusted": False, "raw_result": state.lower(), "label": "claimed by message"},
                )
            )
            result.evidence.append(ev)
            if protocol not in trusted_evidence_by_proto:
                observed[protocol] = {"result": "UNVERIFIED", "authserv_id": authserv_id}

    raw_from_hdr = (_header_values(parsed, "From") or [parsed.from_addr or ""])[0]
    display_name, parsed_from_email = parseaddr(raw_from_hdr)
    from_domain = _domain(parsed_from_email or parsed.from_addr)
    return_domain = _domain(parsed.return_path)
    reply_domain = _domain(parsed.reply_to)
    dkim_domain = (
        observed.get("DKIM", {}).get("d")
        or observed.get("DKIM", {}).get("header.d")
        or observed.get("DKIM", {}).get("domain")
    )
    spf_identity = observed.get("SPF", {}).get("smtp.mailfrom") or observed.get("SPF", {}).get("smtp.helo")
    sending_ip = observed.get("SPF", {}).get("client-ip")

    dkim_passed = observed["DKIM"]["result"] == "PASS"
    dmarc_passed = observed["DMARC"]["result"] == "PASS"
    trusted_authserv_ids = get_trusted_authserv_ids()
    arc_seal_cv = verify_arc_seal_chain(parsed.headers)
    arc_passed = False
    if arc_seal_cv in (None, "pass"):
        for arc_raw in _header_values(parsed, "ARC-Authentication-Results"):
            arc_results = parse_authentication_results(
                arc_raw,
                trusted_authserv_ids=trusted_authserv_ids,
                skip_arc_index=True,
            )
            if any(
                item.trusted and item.protocol in {"DMARC", "DKIM"} and item.result == "pass"
                for item in arc_results
            ):
                arc_passed = True
                break
    elif arc_seal_cv == "fail":
        result.warnings.append("ARC-Seal chain validation reported cv=fail; ARC mitigation withheld")

    live_checks: dict[str, dict] = {}
    if settings.AUTH_LIVE_DNS_ENABLED:
        live_checks = run_live_auth_checks(parsed, boundary_ip=sending_ip)
        for proto, info in live_checks.items():
            live_ev = evidence(
                EvidenceItem(
                    "AUTHENTICATION",
                    "Live DNS Auth Verification",
                    f"{proto}={info['result'].lower()}",
                    f"Live {proto} check ({info['checked_at']}): {info['result']} — {info['reason']} {info['note']}",
                    dict(info),
                )
            )
            result.evidence.append(live_ev)
    has_forward_hdr = bool(_header_values(parsed, "Resent-From") or _header_values(parsed, "X-Forwarded-For"))
    has_list_unsubscribe = bool(_header_values(parsed, "List-Unsubscribe"))

    forwarded_mitigated = has_forward_hdr and dkim_passed and (dmarc_passed or arc_passed)
    esp_aligned = dkim_passed and dmarc_passed and has_list_unsubscribe

    for protocol in ("SPF", "DKIM", "DMARC"):
        ev_match = trusted_evidence_by_proto.get(protocol)
        if ev_match is None:
            continue
        state = observed.get(protocol, {}).get("result", "UNKNOWN")
        rule_id = FAILURE_RULES.get(protocol, {}).get(state)
        if not rule_id:
            continue
        if protocol == "SPF" and forwarded_mitigated:
            result.findings.append(
                make_finding(
                    "AUTH-SPF-FORWARDED",
                    [ev_match],
                    "authentication",
                    description_override="SPF failed across an apparent forwarding/list relay while DKIM and DMARC/ARC aligned.",
                )
            )
            continue
        result.findings.append(make_finding(rule_id, [ev_match], "authentication"))

    for protocol in ("SPF", "DKIM", "DMARC"):
        if observed[protocol]["result"] == "NOT_OBSERVED":
            result.warnings.append(f"{protocol} result not observed")
        elif observed[protocol]["result"] == "UNVERIFIED":
            result.warnings.append(f"{protocol} result unverified (untrusted authserv-id)")

    alignment: dict[str, bool] = {}
    if from_domain and return_domain:
        alignment["return_path"] = _registrable(from_domain) == _registrable(return_domain)
        ev_from = evidence(EvidenceItem("AUTHENTICATION", "From", from_domain, f"Displayed From domain: {from_domain}."))
        ev_return = evidence(
            EvidenceItem("AUTHENTICATION", "Return-Path", return_domain, f"Return-Path domain: {return_domain}.")
        )
        result.evidence.extend([ev_from, ev_return])
        if not alignment["return_path"] and not forwarded_mitigated and not esp_aligned:
            result.findings.append(make_finding("AUTH-RETURN-PATH-MISMATCH", [ev_from, ev_return], "authentication"))

    if from_domain and reply_domain and _registrable(from_domain) != _registrable(reply_domain):
        ev_from = evidence(EvidenceItem("AUTHENTICATION", "From", from_domain, f"Displayed From domain: {from_domain}."))
        ev_reply = evidence(
            EvidenceItem("AUTHENTICATION", "Reply-To", reply_domain, f"Reply-To domain: {reply_domain}.")
        )
        result.evidence.extend([ev_from, ev_reply])
        result.findings.append(make_finding("AUTH-REPLY-TO-DIVERGENCE", [ev_from, ev_reply], "authentication"))

    # Display-name spoofing: embedded foreign domain or protected brand impersonation
    clean_display = display_name.strip().lower()
    if clean_display and from_domain:
        embedded_domains = [m.lower() for m in _DISP_DOMAIN_RE.findall(clean_display)]
        foreign_embedded = [d for d in embedded_domains if _registrable(d) != _registrable(from_domain)]
        if foreign_embedded:
            ev_disp = evidence(
                EvidenceItem(
                    "AUTHENTICATION",
                    "From Display-Name",
                    raw_from_hdr,
                    f"Display name embeds foreign domain {foreign_embedded[0]} while actual From domain is {from_domain}.",
                )
            )
            result.evidence.append(ev_disp)
            result.findings.append(make_finding("AUTH-DISP-DOMAIN", [ev_disp], "authentication", confidence="HIGH"))
        else:
            for brand_key, allowed_doms in _BRAND_TOKENS.items():
                if brand_key in clean_display and _registrable(from_domain) not in allowed_doms and not dmarc_passed:
                    ev_disp = evidence(
                        EvidenceItem(
                            "AUTHENTICATION",
                            "From Display-Name",
                            raw_from_hdr,
                            f"Display name impersonates brand '{brand_key}' from unaligned domain {from_domain}.",
                        )
                    )
                    result.evidence.append(ev_disp)
                    result.findings.append(make_finding("AUTH-DISP-BRAND", [ev_disp], "authentication"))
                    break

    if from_domain and dkim_domain:
        alignment["dkim"] = _registrable(from_domain) == _registrable(str(dkim_domain))
    result.data = {
        "observed": observed,
        "from_domain": from_domain,
        "return_path_domain": return_domain,
        "reply_to_domain": reply_domain,
        "dkim_domain": dkim_domain,
        "spf_identity": spf_identity,
        "sending_ip": sending_ip,
        "alignment": alignment,
        "forwarded_mitigated": forwarded_mitigated,
        "esp_aligned": esp_aligned,
        "arc_seal_cv": arc_seal_cv,
        "live_checks": live_checks,
    }
    return result
