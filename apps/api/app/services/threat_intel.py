"""Threat intelligence service with strict SSRF protection and honest defaults.

By default no indicator leaves the machine and no verdicts are invented:
``NotConfiguredThreatIntelAdapter`` returns ``verdict="unknown"`` with
``source="not_configured"``. Optional offline blocklists (via
``THREAT_INTEL_BLOCKLIST_PATH``) match only explicit operator-supplied entries.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import socket
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, Optional, Protocol
from urllib.parse import urlparse

from app.core.config import settings
from app.services.resilience import (
    CircuitBreaker,
    IndicatorCache,
    default_indicator_cache,
    run_with_resilience,
    threat_intel_breaker,
)

IndicatorType = Literal["ip", "domain", "url"]

_PRIVATE_DOMAIN_SUFFIXES = (
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".test",
    ".example",
    ".invalid",
    ".localhost",
    ".localdomain",
)


@dataclass
class ThreatIntelResult:
    """Normalized threat-intel lookup result."""

    indicator: str
    indicator_type: IndicatorType
    verdict: Literal["malicious", "suspicious", "benign", "unknown"]
    confidence: int  # 0-100
    source: str
    first_seen: str
    last_seen: str
    tags: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_safe_ip(ip: str) -> bool:
    """Return true only for globally routable, non-private, non-loopback IP addresses.

    Guards against:
    - 127.0.0.0/8 (loopback)
    - 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (private RFC 1918)
    - 169.254.0.0/16 (link-local, cloud metadata service like AWS/GCP 169.254.169.254)
    - 0.0.0.0/8 (unspecified)
    - IPv6 loopback (::1), link-local (fe80::/10), unique local (fc00::/7)
    - IPv4-mapped IPv6 (::ffff:127.0.0.1)
    """
    clean_ip = ip.strip()
    try:
        address = ipaddress.ip_address(clean_ip)
    except ValueError:
        return False

    # Check for IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped

    if address.is_private or address.is_loopback or address.is_reserved or address.is_link_local:
        return False
    if address.is_multicast or address.is_unspecified:
        return False

    # Explicit cloud metadata check (169.254.169.254, 100.100.100.200)
    str_addr = str(address)
    if str_addr in {"169.254.169.254", "100.100.100.200"}:
        return False

    return address.is_global


def is_safe_domain(domain: str) -> bool:
    """Return true only for safe, public domains that cannot trigger SSRF.

    Blocks:
    - localhost, loopback variations
    - private TLDs (.local, .internal, .lan, etc.)
    - numeric / decimal / hex IP representations disguised as domains
    """
    if not domain or not isinstance(domain, str):
        return False

    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return False

    _BLOCKED_HOSTNAMES = {"localhost", "instance-data", "metadata", "metadata.google.internal"}
    if clean in _BLOCKED_HOSTNAMES or clean.startswith("localhost.") or clean.endswith(_PRIVATE_DOMAIN_SUFFIXES):
        return False

    # Disallow IP addresses passed as domain strings if they resolve to non-global
    try:
        # Check if it parses as an IP address directly
        ipaddress.ip_address(clean)
        return is_safe_ip(clean)
    except ValueError:
        pass

    # Reject IP literals wrapped as hostnames or POSIX inet_aton variants (127.1, 0177.0.0.1, 0x7f.0.0.1, 2130706433)
    shorthand_ip = _parse_shorthand_ipv4(clean)
    if shorthand_ip is not None:
        return is_safe_ip(shorthand_ip)

    if any(ch in clean for ch in ("@", "\\", "[", "]")) or any(ch.isspace() or ord(ch) < 32 for ch in clean):
        return False

    # Ensure domain contains at least one dot and valid characters
    if "." not in clean:
        return False

    return True


def resolve_and_validate_addresses(hostname: str) -> tuple[str, ...]:
    """Resolve a hostname and return only globally routable addresses."""
    clean = hostname.strip().lower().rstrip(".")
    if not is_safe_domain(clean):
        return ()

    try:
        ipaddress.ip_address(clean)
        return (clean,) if is_safe_ip(clean) else ()
    except ValueError:
        pass

    try:
        results = socket.getaddrinfo(clean, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return ()

    resolved_ips = {str(result[4][0]).strip() for result in results if result[4] and result[4][0]}
    if not resolved_ips:
        return ()
    if not all(is_safe_ip(resolved_ip) for resolved_ip in resolved_ips):
        return ()
    return tuple(sorted(resolved_ips, key=lambda resolved_ip: ipaddress.ip_address(resolved_ip).version))


def resolve_and_validate_hostname(hostname: str) -> bool:
    """Return whether every resolved address for a hostname is globally routable."""
    return bool(resolve_and_validate_addresses(hostname))


def _parse_shorthand_ipv4(host: str) -> str | None:
    """Parse decimal/octal/hex and 1-4 part inet_aton IPv4 host representations."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith("0x"):
                if len(part) <= 2:
                    return None
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0"):
                val = int(part, 8)
            else:
                val = int(part, 10)
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)

    if len(nums) == 1:
        packed = nums[0]
        if packed > 0xFFFFFFFF:
            return None
    elif len(nums) == 2:
        if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
            return None
        packed = (nums[0] << 24) | nums[1]
    elif len(nums) == 3:
        if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
            return None
        packed = (nums[0] << 24) | (nums[1] << 16) | nums[2]
    else:
        if any(n > 0xFF for n in nums):
            return None
        packed = (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
    return str(ipaddress.IPv4Address(packed))


def is_safe_url(url: str, *, resolve_dns: bool = False) -> bool:
    """Return true only for external HTTP/HTTPS URLs targeting globally routable endpoints.

    Rejects:
    - javascript:, data:, file:, gopher:, dict:, ftp: schemes
    - URLs containing credentials (e.g. http://user:pass@host/)
    - URLs pointing to private/internal domains or non-global IPs
    """
    if not url or not isinstance(url, str):
        return False

    clean_url = url.strip()
    if not clean_url or any(ch.isspace() or ord(ch) < 32 for ch in clean_url):
        return False
    try:
        parsed = urlparse(clean_url)
    except Exception:
        return False

    if parsed.scheme.lower() not in {"http", "https"}:
        return False

    if parsed.username is not None or parsed.password is not None:
        return False

    hostname = parsed.hostname
    if not hostname:
        return False

    # Check if host is a raw IP or domain name
    try:
        ipaddress.ip_address(hostname)
        return is_safe_ip(hostname)
    except ValueError:
        if not is_safe_domain(hostname):
            return False
        return resolve_and_validate_hostname(hostname) if resolve_dns else True


# Backwards compatibility alias
is_safe_for_external_lookup = is_safe_ip


class ThreatIntelAdapter(Protocol):
    """Contract implemented by threat-intelligence backends."""

    source_name: str

    def lookup(
        self,
        indicator: str,
        normalized: str,
        indicator_type: IndicatorType,
    ) -> ThreatIntelResult: ...


class NotConfiguredThreatIntelAdapter:
    """Default honest adapter that never generates verdicts or performs network I/O."""

    source_name = "not_configured"

    def __init__(self, *, requested_provider: str = "") -> None:
        self._requested_provider = requested_provider.strip().lower()

    def lookup(
        self,
        indicator: str,
        normalized: str,
        indicator_type: IndicatorType,
    ) -> ThreatIntelResult:
        tags = ["not-configured"]
        if self._requested_provider and self._requested_provider not in {"", "not_configured", "none", "mock"}:
            tags.append(f"adapter-unavailable:{self._requested_provider}")
        return ThreatIntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            verdict="unknown",
            confidence=0,
            source=self.source_name,
            first_seen="",
            last_seen="",
            tags=tags,
            raw={"queried_at": datetime.now(timezone.utc).isoformat()},
        )


class OfflineBlocklistThreatIntelAdapter:
    """Offline indicator matcher backed by an operator-supplied local JSON or newline file."""

    source_name = "offline-blocklist"

    def __init__(self, blocklist_path: str | Path) -> None:
        self.blocklist_path = Path(blocklist_path)
        self._entries: set[str] = set()
        self._data_date = ""
        self._load()

    def _load(self) -> None:
        if not self.blocklist_path.is_file():
            return
        stat = self.blocklist_path.stat()
        self._data_date = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).date().isoformat()
        raw_text = self.blocklist_path.read_text(encoding="utf-8", errors="ignore").strip()
        if not raw_text:
            return
        if self.blocklist_path.suffix.lower() == ".json":
            payload = json.loads(raw_text)
            items = payload if isinstance(payload, list) else payload.get("indicators", [])
            self._entries = {str(x).strip().lower().rstrip(".") for x in items if str(x).strip()}
        else:
            self._entries = {
                line.strip().lower().rstrip(".")
                for line in raw_text.splitlines()
                if line.strip() and not line.strip().startswith("#")
            }

    def lookup(
        self,
        indicator: str,
        normalized: str,
        indicator_type: IndicatorType,
    ) -> ThreatIntelResult:
        now_iso = datetime.now(timezone.utc).isoformat()
        norm_key = normalized.strip().lower().rstrip(".")
        matched = norm_key in self._entries
        if not matched:
            return ThreatIntelResult(
                indicator=indicator,
                indicator_type=indicator_type,
                verdict="unknown",
                confidence=0,
                source=self.source_name,
                first_seen="",
                last_seen="",
                tags=["not-listed", "offline"],
                raw={"queried_at": now_iso, "data_date": self._data_date},
            )
        return ThreatIntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            verdict="malicious",
            confidence=90,
            source=self.source_name,
            first_seen=self._data_date,
            last_seen=self._data_date,
            tags=["blocklisted", "offline", indicator_type],
            categories=["blocklist"],
            raw={"queried_at": now_iso, "data_date": self._data_date},
        )


def _default_adapter() -> ThreatIntelAdapter:
    provider_name = (settings.THREAT_INTEL_PROVIDER or "").strip().lower()
    blocklist_path = (settings.THREAT_INTEL_BLOCKLIST_PATH or "").strip()
    if provider_name == "offline_blocklist" and blocklist_path:
        return OfflineBlocklistThreatIntelAdapter(blocklist_path)
    return NotConfiguredThreatIntelAdapter(requested_provider=provider_name)


class ThreatIntelProvider:
    """Threat-intel enrichment boundary with SSRF defense, TTL cache, circuit breaker, and honest defaults."""

    def __init__(
        self,
        *,
        adapter: Optional[ThreatIntelAdapter] = None,
        breaker: Optional[CircuitBreaker] = None,
        cache: Optional[IndicatorCache] = None,
        cache_ttl_seconds: Optional[int] = None,
    ) -> None:
        self.adapter: ThreatIntelAdapter = adapter if adapter is not None else _default_adapter()
        self.SOURCE_NAME = self.adapter.source_name
        self.breaker = breaker or threat_intel_breaker
        self.cache = cache or default_indicator_cache
        self.cache_ttl_seconds = (
            cache_ttl_seconds if cache_ttl_seconds is not None else settings.THREAT_INTEL_CACHE_TTL_SECONDS
        )
        self.cache_hits = 0
        self.cache_misses = 0

    def lookup_ip(self, ip: str) -> ThreatIntelResult:
        if not is_safe_ip(ip):
            return ThreatIntelResult(
                indicator=ip,
                indicator_type="ip",
                verdict="unknown",
                confidence=0,
                source="safety-gate",
                first_seen="",
                last_seen="",
                tags=["private-or-reserved", "not-queried"],
            )
        return self._lookup(ip, "ip")

    def lookup_domain(self, domain: str) -> ThreatIntelResult:
        if not is_safe_domain(domain):
            return ThreatIntelResult(
                indicator=domain,
                indicator_type="domain",
                verdict="unknown",
                confidence=0,
                source="safety-gate",
                first_seen="",
                last_seen="",
                tags=["internal-or-reserved", "not-queried"],
            )
        return self._lookup(domain, "domain")

    def lookup_url(self, url: str) -> ThreatIntelResult:
        if not is_safe_url(url):
            return ThreatIntelResult(
                indicator=url,
                indicator_type="url",
                verdict="unknown",
                confidence=0,
                source="safety-gate",
                first_seen="",
                last_seen="",
                tags=["unsafe-or-private-target", "not-queried"],
            )
        return self._lookup(url, "url")

    def lookup(self, indicator: str, indicator_type: IndicatorType) -> ThreatIntelResult:
        """Lookup a generic indicator by explicit type."""
        if indicator_type == "ip":
            return self.lookup_ip(indicator)
        if indicator_type == "domain":
            return self.lookup_domain(indicator)
        if indicator_type == "url":
            return self.lookup_url(indicator)
        return self._lookup(indicator, indicator_type)

    def _lookup(self, indicator: str, indicator_type: IndicatorType) -> ThreatIntelResult:
        if not indicator:
            raise ValueError("indicator must be a non-empty string")

        normalized = self._normalize(indicator, indicator_type)
        cache_key = IndicatorCache.build_key(self.SOURCE_NAME, indicator_type, normalized)
        cached = self.cache.get(cache_key)
        if cached is not None:
            self.cache_hits += 1
            return ThreatIntelResult(**cached)

        self.cache_misses += 1
        result = run_with_resilience(
            self.breaker,
            lambda: self._perform_lookup(indicator, normalized, indicator_type),
        )
        self.cache.set(cache_key, result.to_dict(), ttl_seconds=self.cache_ttl_seconds)
        return result

    def _perform_lookup(
        self,
        indicator: str,
        normalized: str,
        indicator_type: IndicatorType,
    ) -> ThreatIntelResult:
        return self.adapter.lookup(indicator, normalized, indicator_type)

    @staticmethod
    def _normalize(indicator: str, indicator_type: IndicatorType) -> str:
        value = indicator.strip().lower()
        if indicator_type == "url":
            return value
        if indicator_type == "domain":
            return value.rstrip(".")
        return value


__all__ = [
    "NotConfiguredThreatIntelAdapter",
    "OfflineBlocklistThreatIntelAdapter",
    "ThreatIntelAdapter",
    "ThreatIntelProvider",
    "ThreatIntelResult",
    "is_safe_ip",
    "is_safe_domain",
    "is_safe_url",
    "resolve_and_validate_addresses",
    "resolve_and_validate_hostname",
    "is_safe_for_external_lookup",
]
