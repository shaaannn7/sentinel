"""Offline Mozilla Public Suffix List (PSL) domain parsing helper.

Uses a bundled snapshot of https://publicsuffix.org/list/public_suffix_list.dat (MPL-2.0)
so domain alignment and spoof detection never depend on network access.
"""

from __future__ import annotations

from functools import lru_cache
import ipaddress
from pathlib import Path
from typing import Any

PSL_SNAPSHOT_DATE = "2026-10-07"
_PSL_PATH = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"


@lru_cache(maxsize=1)
def _load_psl_rules() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Load exact, wildcard (*.x), and exception (!x) rules from the bundled PSL snapshot."""
    exact: set[str] = set()
    wildcards: set[str] = set()
    exceptions: set[str] = set()
    with _PSL_PATH.open("r", encoding="utf-8") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower().rstrip(".")
            if not rule:
                continue
            if rule.startswith("!"):
                exceptions.add(rule[1:])
            elif rule.startswith("*."):
                wildcards.add(rule[2:])
            else:
                exact.add(rule)
    return frozenset(exact), frozenset(wildcards), frozenset(exceptions)


def _normalize_host(hostname: str) -> str:
    host = (hostname or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _match_rule_labels(labels: list[str]) -> int:
    """Return number of trailing labels belonging to the public suffix per PSL precedence."""
    if len(labels) <= 1:
        return len(labels)
    exact, wildcards, exceptions = _load_psl_rules()

    best_exception = 0
    best_exact = 0
    best_wildcard = 0
    for idx in range(len(labels)):
        candidate = ".".join(labels[idx:])
        length = len(labels) - idx
        if candidate in exceptions and length > best_exception:
            best_exception = length
        if candidate in exact and length > best_exact:
            best_exact = length
        if idx > 0:
            tail = ".".join(labels[idx:])
            if tail in wildcards and (length + 1) > best_wildcard:
                best_wildcard = length + 1

    # Exception rules take highest priority and exclude their leftmost label from the suffix.
    if best_exception > 0:
        return max(1, best_exception - 1)
    best = max(best_exact, best_wildcard)
    return best if best > 0 else 1


def public_suffix(hostname: str) -> str:
    """Return the public suffix (eTLD) for hostname using the bundled offline PSL snapshot."""
    host = _normalize_host(hostname)
    if not host or _is_ip_literal(host):
        return ""
    labels = [part for part in host.split(".") if part]
    if len(labels) <= 1:
        return ""
    suffix_len = _match_rule_labels(labels)
    return ".".join(labels[-suffix_len:])


def registrable_domain(hostname: str) -> str:
    """Return the registrable domain (eTLD+1) for hostname using the bundled offline PSL snapshot."""
    host = _normalize_host(hostname)
    if not host or _is_ip_literal(host):
        return host
    labels = [part for part in host.split(".") if part]
    if len(labels) <= 1:
        return host
    suffix_len = _match_rule_labels(labels)
    if len(labels) <= suffix_len:
        return host
    return ".".join(labels[-(suffix_len + 1) :])


def domain_parts(hostname: str) -> dict[str, Any]:
    """Split hostname into structured PSL-aware components."""
    host = _normalize_host(hostname)
    if not host or _is_ip_literal(host):
        return {
            "hostname": host,
            "registrable_domain": host,
            "subdomain": "",
            "tld": "",
            "label_count": 0 if not host else 1,
            "length": len(host),
            "punycode": False,
            "non_ascii": False,
            "psl_snapshot_date": PSL_SNAPSHOT_DATE,
        }
    labels = [part for part in host.split(".") if part]
    suffix_len = _match_rule_labels(labels)
    tld = ".".join(labels[-suffix_len:]) if labels else ""
    if len(labels) > suffix_len:
        reg_labels = labels[-(suffix_len + 1) :]
        registrable = ".".join(reg_labels)
        subdomain = ".".join(labels[: -(suffix_len + 1)])
    else:
        registrable = host
        subdomain = ""
    return {
        "hostname": host,
        "registrable_domain": registrable,
        "subdomain": subdomain,
        "tld": tld,
        "label_count": len(labels),
        "length": len(host),
        "punycode": any(lbl.startswith("xn--") for lbl in labels),
        "non_ascii": any(ord(ch) > 127 for ch in host),
        "psl_snapshot_date": PSL_SNAPSHOT_DATE,
    }


__all__ = ["PSL_SNAPSHOT_DATE", "domain_parts", "public_suffix", "registrable_domain"]
