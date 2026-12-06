"""Domain structure, Unicode confusable/homoglyph detection, and lookalike brand analysis."""

from __future__ import annotations

from difflib import SequenceMatcher
import ipaddress
from urllib.parse import urlsplit

from app.services.analysis.evidence import evidence
from app.services.analysis.models import AnalyzerResult, EvidenceItem
from app.services.email_parser.models import ParsedEmail
from app.services.scoring.rules import make_finding

PROTECTED_DOMAINS = {
    "paypal.com",
    "microsoft.com",
    "google.com",
    "apple.com",
    "amazon.com",
    "office.com",
    "okta.com",
}
COMMON_MULTI_TLDS = {"co.uk", "com.au", "co.jp", "co.in", "org.uk"}

# Common Cyrillic & Greek visual confusables + ASCII leet substitutions
_CONFUSABLE_CHAR_MAP = str.maketrans({
    "\u0430": "a",  # Cyrillic а
    "\u0435": "e",  # Cyrillic е
    "\u043e": "o",  # Cyrillic о
    "\u0440": "p",  # Cyrillic р
    "\u0441": "c",  # Cyrillic с
    "\u0445": "x",  # Cyrillic х
    "\u0443": "y",  # Cyrillic у
    "\u0456": "i",  # Cyrillic і
    "\u0455": "s",  # Cyrillic ѕ
    "\u03b1": "a",  # Greek α
    "\u03b5": "e",  # Greek ε
    "\u03bf": "o",  # Greek ο
    "\u03c1": "p",  # Greek ρ
    "\u03bd": "v",  # Greek ν
    "\u03b9": "i",  # Greek ι
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
})


def _to_skeleton(label: str) -> str:
    decoded = label
    if decoded.startswith("xn--"):
        try:
            decoded = decoded.encode("ascii").decode("idna")
        except Exception:
            decoded = decoded[4:]
        if decoded.startswith("xn--"):
            decoded = decoded[4:]
    sk = decoded.translate(_CONFUSABLE_CHAR_MAP).lower()
    return sk.replace("rn", "m").replace("vv", "w").replace("ii", "u")


def domain_parts(hostname: str) -> dict:
    host = hostname.lower().rstrip(".")
    labels = host.split(".")
    suffix = ".".join(labels[-2:]) if len(labels) >= 2 else ""
    if suffix in COMMON_MULTI_TLDS and len(labels) >= 3:
        registrable = ".".join(labels[-3:])
        subdomain = ".".join(labels[:-3])
        tld = suffix
    else:
        registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
        subdomain = ".".join(labels[:-2])
        tld = labels[-1] if labels else ""
    return {
        "hostname": host,
        "registrable_domain": registrable,
        "subdomain": subdomain,
        "tld": tld,
        "label_count": len(labels),
        "length": len(host),
        "punycode": any(x.startswith("xn--") for x in labels),
        "non_ascii": any(ord(ch) > 127 for ch in host),
    }


def _match_protected_brand(host: str, protected: set[str]) -> tuple[str | None, float, bool]:
    """Compare raw & visual-skeleton segments of host against protected brand stems."""
    parts = domain_parts(host)
    reg = parts["registrable_domain"]
    raw_stem = reg.split(".", 1)[0]
    norm_stem = raw_stem[4:] if raw_stem.startswith("xn--") else raw_stem
    first_token = norm_stem.split("-", 1)[0]
    candidates = {
        first_token,
        norm_stem,
        _to_skeleton(first_token),
        _to_skeleton(norm_stem),
        _to_skeleton(raw_stem).split("-", 1)[0],
    }
    has_non_ascii_or_idn = parts["non_ascii"] or parts["punycode"]

    best_target: str | None = None
    best_score = 0.0
    for known in protected:
        if reg == known:
            continue
        known_label = known.split(".", 1)[0].replace("-", "")
        for cand in candidates:
            if not cand:
                continue
            alt = cand.replace("i", "l") if "i" in cand else cand
            for probe in (cand, alt):
                score = SequenceMatcher(None, probe, known_label).ratio()
                if abs(len(probe) - len(known_label)) <= 2 and score >= 0.78 and score > best_score:
                    best_target, best_score = known, score
    return best_target, best_score, has_non_ascii_or_idn


def analyze(parsed: ParsedEmail, protected_domains: set[str] | None = None) -> AnalyzerResult:
    result = AnalyzerResult(stage="DOMAIN_ANALYSIS")
    protected = protected_domains or PROTECTED_DOMAINS
    hosts: list[str] = []
    for ind in parsed.indicators:
        if ind.type in {"DOMAIN", "EMAIL"}:
            val = ind.normalized_value or ""
            hosts.append(val.rsplit("@", 1)[1] if "@" in val else val)
    if parsed.from_addr and "@" in parsed.from_addr:
        hosts.append(parsed.from_addr.rsplit("@", 1)[1])
    for item in parsed.indicators:
        if item.type != "URL":
            continue
        raw_val = item.normalized_value or ""
        candidate = raw_val if "://" in raw_val else f"http://{raw_val}"
        try:
            host = urlsplit(candidate).hostname or ""
        except ValueError:
            continue
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
        except ValueError:
            hosts.append(host)

    seen: set[str] = set()
    emitted_rules: set[tuple[str, str]] = set()
    for host in hosts:
        parts = domain_parts(host)
        norm_host = parts["hostname"]
        if not norm_host or norm_host in seen:
            continue
        seen.add(norm_host)
        ev = evidence(EvidenceItem("DOMAIN", "email indicator", norm_host, f"Observed domain {norm_host}.", parts))
        result.evidence.append(ev)

        target, similarity, has_unicode_or_idn = _match_protected_brand(norm_host, protected)
        if parts["non_ascii"] or (parts["punycode"] and target):
            key = ("DOM-HOMOGLYPH", norm_host)
            if key not in emitted_rules:
                desc = (
                    f"Domain {norm_host} contains non-ASCII Unicode confusable or IDN punycode characters"
                    + (f" resembling protected brand {target} ({similarity:.0%})." if target else ".")
                )
                result.findings.append(
                    make_finding("DOM-HOMOGLYPH", [ev], "domains", description_override=desc, confidence="HIGH")
                )
                emitted_rules.add(key)
        elif target:
            key = ("DOM-LOOKALIKE", target)
            if key not in emitted_rules:
                desc = (
                    f"Observed domain {norm_host} visually resembles protected domain {target} "
                    f"(similarity {similarity:.0%})."
                )
                result.findings.append(make_finding("DOM-LOOKALIKE", [ev], "domains", description_override=desc))
                emitted_rules.add(key)

    result.data = {"domains": [domain_parts(h) for h in seen]}
    return result
