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
_OFFICIAL_BRAND_DOMAINS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com", "paypal.co.uk", "paypal.in", "paypal.de", "paypal.fr", "paypal.com.au", "paypal.ca"}),
    "microsoft": frozenset({"microsoft.com", "microsoft.co.uk", "microsoft.de", "microsoft.ca", "microsoft.com.au", "office.com", "office365.com", "outlook.com", "live.com"}),
    "google": frozenset({"google.com", "google.co.in", "google.co.uk", "google.de", "google.fr", "google.ca", "google.co.jp", "google.com.au", "google.es", "google.it", "gmail.com"}),
    "apple": frozenset({"apple.com", "apple.co.uk", "apple.de", "apple.fr", "apple.ca", "apple.com.au", "apple.co.jp", "icloud.com"}),
    "amazon": frozenset({"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es", "amazon.it", "amazon.ca", "amazon.co.jp", "amazon.com.au"}),
    "office": frozenset({"office.com", "office365.com"}),
    "okta": frozenset({"okta.com"}),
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


_BRAND_COMPOUND_WORDS = (
    "login", "signin", "verify", "secure", "auth", "account", "support", "update",
    "billing", "wallet", "portal", "reset", "alert", "help", "pay", "bank",
    "security", "service", "mail", "pass", "confirm", "invoice", "check", "online",
)


def _match_protected_brand(host: str, protected: set[str]) -> tuple[str | None, float, bool]:
    """Compare host against protected brands, requiring a concrete deception trick."""
    parts = domain_parts(host)
    reg = parts["registrable_domain"]
    raw_stem = reg.split(".", 1)[0]
    norm_stem = raw_stem[4:] if raw_stem.startswith("xn--") else raw_stem
    first_token = norm_stem.split("-", 1)[0]
    tokens = [t for t in norm_stem.split("-") if t]
    has_non_ascii_or_idn = parts["non_ascii"] or parts["punycode"]

    best_target: str | None = None
    best_score = 0.0
    for known in protected:
        known_label = known.split(".", 1)[0].replace("-", "")
        official_set = _OFFICIAL_BRAND_DOMAINS.get(known_label, frozenset({known}))
        if reg == known or reg in official_set:
            continue

        # Trick 1: Non-ASCII / Unicode confusable or IDN punycode label resembling brand
        trick1_matched = False
        if has_non_ascii_or_idn:
            for cand in (norm_stem, first_token, _to_skeleton(norm_stem), _to_skeleton(first_token)):
                if not cand:
                    continue
                score = SequenceMatcher(None, cand, known_label).ratio()
                if abs(len(cand) - len(known_label)) <= 2 and score >= 0.78:
                    trick1_matched = True
                    if score > best_score:
                        best_target, best_score = known, score
            if trick1_matched:
                continue

        # Trick 2: Exact visual/leet substitution (0->o, 1->l, rn->m, vv->w, ii->u)
        matched_trick_score = 0.0
        for tok in (norm_stem, first_token, *tokens):
            if not tok:
                continue
            skel = _to_skeleton(tok)
            # Trick 3 (hyphenated): Brand stem embedded as a token in a compound label (e.g. paypal-verify, secure-paypal)
            if len(tokens) > 1 and (tok == known_label or skel == known_label):
                matched_trick_score = max(matched_trick_score, 0.92)
                continue
            if tok == known_label:
                continue
            if skel == known_label:
                matched_trick_score = 1.0
                break
            # Trick 3 (unhyphenated): Brand stem paired with auth/lure word (e.g. paypalverify)
            if len(tok) > len(known_label):
                for candidate_tok in (tok, skel):
                    if candidate_tok.startswith(known_label) and candidate_tok[len(known_label):] in _BRAND_COMPOUND_WORDS:
                        matched_trick_score = max(matched_trick_score, 0.92)
                        break
                    if candidate_tok.endswith(known_label) and candidate_tok[:-len(known_label)] in _BRAND_COMPOUND_WORDS:
                        matched_trick_score = max(matched_trick_score, 0.92)
                        break
            # Trick 4: Anagram / character transposition (same multiset of chars, e.g. aplep)
            if len(tok) == len(known_label) and sorted(tok) == sorted(known_label) and tok != known_label:
                matched_trick_score = max(matched_trick_score, 0.85)
                continue

        if matched_trick_score > best_score:
            best_target, best_score = known, matched_trick_score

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
