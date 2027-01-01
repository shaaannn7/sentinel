"""
SENTINEL Brain — Threat Memory Store
=====================================
Lightweight persistent memory that:
  1. Records sender + domain fingerprints from past investigations
  2. Returns a recall boost when a new email matches a known-threat pattern
  3. Learns from user feedback (mark investigation as confirmed threat/benign)

Storage: JSON file (apps/api/app/brain/memory/threat_memory.json)
No external dependencies — stdlib only + numpy.
"""

from __future__ import annotations

from collections import OrderedDict
import copy
import hashlib
import json
import logging
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

MEMORY_PATH = Path(__file__).resolve().parent / "threat_memory.json"


_FREEMAIL_DOMAINS: frozenset[str] = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "outlook.com",
    "hotmail.com", "live.com", "msn.com", "aol.com", "icloud.com", "me.com",
    "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com", "zoho.com",
    "fastmail.com",
})


def _safe_tenant_slug(tenant_id: str) -> str:
    raw = (tenant_id or "default").strip() or "default"
    cleaned = re.sub(r"[^a-zA-Z0-9._\-]", "_", raw)[:48] or "default"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"{cleaned}_{digest}"


def _default_runtime_memory_path(tenant_id: str = "default") -> Path:
    from app.core.config import settings
    from app.models.tenant import DEFAULT_TENANT_ID

    safe_tenant = _safe_tenant_slug(tenant_id)
    is_default = tenant_id in (DEFAULT_TENANT_ID, "default") or not (tenant_id or "").strip()
    if settings.THREAT_MEMORY_PATH and settings.THREAT_MEMORY_PATH.strip():
        base = Path(settings.THREAT_MEMORY_PATH.strip())
        if is_default:
            return base
        return base.with_name(f"{base.stem}_{safe_tenant}{base.suffix or '.json'}")
    base_dir = Path(settings.UPLOAD_DIR)
    if is_default:
        return base_dir / "threat_memory.json"
    return base_dir / f"threat_memory_{safe_tenant}.json"


_DEFAULT_MEMORY: Dict[str, Any] = {
    "version": 2,
    "created_at": "",
    "total_records": 0,
    "threat_senders": {},      # fingerprint -> {count, last_seen, verdict}
    "threat_domains": {},      # non-freemail domain -> {count, last_seen, verdict}
    "threat_url_patterns": {}, # pattern hash -> {count, last_seen}
    "by_investigation": {},    # investigation_id -> {sender_fp, domain, url_keys}
    "confirmed_safe": set(),   # investigation IDs confirmed benign by user
    "confirmed_threat": set(), # investigation IDs confirmed threat by user
}


class MemoryStore:
    """Tenant-scoped persistent threat memory with analyst-confirmed recall and cleanup."""

    _MAX_CACHED_TENANTS = 128
    _instance: Optional["MemoryStore"] = None
    _instances: "OrderedDict[str, MemoryStore]" = OrderedDict()

    def __init__(self, path: Optional[Path] = None, tenant_id: str = "default") -> None:
        self._tenant_id = tenant_id or "default"
        self._path = path if path is not None else _default_runtime_memory_path(self._tenant_id)
        self._data: Dict[str, Any] = {}
        self._load()

    @classmethod
    def get(cls, tenant_id: str = "default") -> "MemoryStore":
        from app.models.tenant import DEFAULT_TENANT_ID

        key = tenant_id or DEFAULT_TENANT_ID
        expected_path = _default_runtime_memory_path(key)
        if key == DEFAULT_TENANT_ID and cls._instance is not None and cls._instance._path == expected_path:
            return cls._instance
        existing = cls._instances.get(key)
        if existing is not None and existing._path == expected_path:
            cls._instances.move_to_end(key)
            return existing
        store = cls(path=expected_path, tenant_id=key)
        cls._instances[key] = store
        cls._instances.move_to_end(key)
        while len(cls._instances) > cls._MAX_CACHED_TENANTS:
            cls._instances.popitem(last=False)
        if key == DEFAULT_TENANT_ID:
            cls._instance = store
        return store

    @classmethod
    def reset_cache(cls) -> None:
        cls._instance = None
        cls._instances.clear()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _load(self) -> None:
        if self._path.exists():
            try:
                with open(self._path) as f:
                    raw = json.load(f)
                # sets are serialised as lists
                raw["confirmed_safe"]   = set(raw.get("confirmed_safe", []))
                raw["confirmed_threat"] = set(raw.get("confirmed_threat", []))
                raw.setdefault("by_investigation", {})
                self._data = raw
                logger.debug("memory.store: loaded %d threat records", raw.get("total_records", 0))
                return
            except Exception as exc:
                logger.warning("memory.store: load failed (%s) — starting fresh", exc)
        self._data = copy.deepcopy(_DEFAULT_MEMORY)
        self._data["created_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._data["confirmed_safe"] = set()
        self._data["confirmed_threat"] = set()

    def save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        serialisable = {k: (list(v) if isinstance(v, set) else v) for k, v in self._data.items()}
        tmp_path = self._path.with_name(f".{self._path.name}.{secrets.token_hex(6)}.tmp")
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(serialisable, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self._path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    def _decrement_tracked(self, tracked: dict[str, Any]) -> None:
        sender_fp = tracked.get("sender_fp")
        if sender_fp and sender_fp in self._data["threat_senders"]:
            new_cnt = int(self._data["threat_senders"][sender_fp].get("count", 1)) - 1
            if new_cnt <= 0:
                del self._data["threat_senders"][sender_fp]
            else:
                self._data["threat_senders"][sender_fp]["count"] = new_cnt
        domain = tracked.get("domain")
        if domain and domain in self._data["threat_domains"]:
            new_cnt = int(self._data["threat_domains"][domain].get("count", 1)) - 1
            if new_cnt <= 0:
                del self._data["threat_domains"][domain]
            else:
                self._data["threat_domains"][domain]["count"] = new_cnt
        for url_key in tracked.get("url_keys", []) or []:
            if url_key in self._data["threat_url_patterns"]:
                new_cnt = int(self._data["threat_url_patterns"][url_key].get("count", 1)) - 1
                if new_cnt <= 0:
                    del self._data["threat_url_patterns"][url_key]
                else:
                    self._data["threat_url_patterns"][url_key]["count"] = new_cnt

    # ------------------------------------------------------------------
    # Recording
    # ------------------------------------------------------------------

    def record(
        self,
        parsed_email: Any,
        verdict: str,
        investigation_id: Optional[str] = None,
    ) -> None:
        """
        Persist sender + domain + URL fingerprints for this investigation (idempotent per investigation_id).
        """
        if verdict in ("BENIGN",):
            # Don't pollute threat memory with benign emails
            return

        if investigation_id:
            prev = self._data.setdefault("by_investigation", {}).pop(investigation_id, None)
            if isinstance(prev, dict):
                self._decrement_tracked(prev)

        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        # Sender fingerprint (do not persist raw plaintext email addresses)
        from_raw = getattr(parsed_email, "from_addr", "") or ""
        m = re.search(r"<([^>]+)>", from_raw)
        addr = m.group(1).strip().lower() if m else from_raw.strip().lower()
        fp = _fingerprint(addr)
        entry = self._data["threat_senders"].get(fp, {"count": 0, "last_seen": "", "verdict": verdict})
        entry["count"] += 1
        entry["last_seen"] = ts
        entry["verdict"] = verdict
        self._data["threat_senders"][fp] = entry

        # Domain — NEVER record shared free-mail providers (gmail.com, outlook.com, etc.)
        recorded_domain: Optional[str] = None
        parts = addr.rsplit("@", 1)
        if len(parts) == 2:
            domain = parts[1].lower().rstrip(".")
            if domain and domain not in _FREEMAIL_DOMAINS:
                recorded_domain = domain
                d_entry = self._data["threat_domains"].get(domain, {"count": 0, "last_seen": "", "verdict": verdict})
                d_entry["count"] += 1
                d_entry["last_seen"] = ts
                d_entry["verdict"] = verdict
                self._data["threat_domains"][domain] = d_entry

        # URL patterns
        recorded_urls: List[str] = []
        indicators = getattr(parsed_email, "indicators", []) or []
        for ind in indicators:
            if getattr(ind, "type", "") == "URL":
                raw_url = getattr(ind, "normalized_value", "") or getattr(ind, "raw_value", "") or ""
                # Store only the netloc+path prefix, not query tokens
                url_key = _url_pattern_key(raw_url)
                if url_key:
                    recorded_urls.append(url_key)
                    u_entry = self._data["threat_url_patterns"].get(url_key, {"count": 0, "last_seen": ""})
                    u_entry["count"] += 1
                    u_entry["last_seen"] = ts
                    self._data["threat_url_patterns"][url_key] = u_entry

        if investigation_id:
            self._data.setdefault("by_investigation", {})[investigation_id] = {
                "sender_fp": fp,
                "domain": recorded_domain,
                "url_keys": recorded_urls,
            }

        self._data["total_records"] = (
            len(self._data["threat_senders"]) +
            len(self._data["threat_domains"]) +
            len(self._data["threat_url_patterns"])
        )
        self.save()

    # ------------------------------------------------------------------
    # Recall
    # ------------------------------------------------------------------

    def threat_boost(self, parsed_email: Any) -> float:
        """
        Return a boost probability in [0, 1] based on pattern recall.
        0.0 = no memory hit, 1.0 = definite known threat pattern.
        """
        score = 0.0

        from_raw = getattr(parsed_email, "from_addr", "") or ""
        m = re.search(r"<([^>]+)>", from_raw)
        addr = m.group(1).strip().lower() if m else from_raw.strip().lower()
        fp = _fingerprint(addr)

        # Exact sender match
        if fp in self._data["threat_senders"]:
            count = self._data["threat_senders"][fp]["count"]
            score = min(1.0, 0.6 + count * 0.05)

        # Domain match (softer; ignore shared free-mail providers even in legacy files)
        if score < 0.6:
            parts = addr.rsplit("@", 1)
            if len(parts) == 2:
                domain = parts[1].lower().rstrip(".")
                if domain not in _FREEMAIL_DOMAINS and domain in self._data["threat_domains"]:
                    count = self._data["threat_domains"][domain]["count"]
                    score = max(score, min(0.8, 0.3 + count * 0.04))

        # URL pattern match
        indicators = getattr(parsed_email, "indicators", []) or []
        for ind in indicators:
            if getattr(ind, "type", "") == "URL":
                raw_url = getattr(ind, "normalized_value", "") or getattr(ind, "raw_value", "") or ""
                url_key = _url_pattern_key(raw_url)
                if url_key and url_key in self._data["threat_url_patterns"]:
                    count = self._data["threat_url_patterns"][url_key]["count"]
                    score = max(score, min(0.9, 0.5 + count * 0.04))

        return float(score)

    # ------------------------------------------------------------------
    # Feedback
    # ------------------------------------------------------------------

    def confirm_threat(self, investigation_id: str, parsed_email: Any, verdict: str = "PHISHING") -> None:
        """User confirms this investigation is a real threat — strengthen memory."""
        self._data["confirmed_threat"].add(investigation_id)
        self._data["confirmed_safe"].discard(investigation_id)
        self.record(parsed_email, verdict, investigation_id)

    def confirm_safe(self, investigation_id: str) -> None:
        """User confirms this investigation is benign — remove its recorded threat entries."""
        self._data["confirmed_safe"].add(investigation_id)
        self._data["confirmed_threat"].discard(investigation_id)
        tracked = self._data.get("by_investigation", {}).pop(investigation_id, None)
        if isinstance(tracked, dict):
            self._decrement_tracked(tracked)
            self._data["total_records"] = (
                len(self._data["threat_senders"]) +
                len(self._data["threat_domains"]) +
                len(self._data["threat_url_patterns"])
            )
        self.save()

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------

    def stats(self) -> Dict[str, Any]:
        return {
            "total_records":     self._data.get("total_records", 0),
            "threat_senders":    len(self._data.get("threat_senders", {})),
            "threat_domains":    len(self._data.get("threat_domains", {})),
            "threat_url_patterns": len(self._data.get("threat_url_patterns", {})),
            "confirmed_safe":    len(self._data.get("confirmed_safe", set())),
            "confirmed_threat":  len(self._data.get("confirmed_threat", set())),
            "created_at":        self._data.get("created_at", ""),
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fingerprint(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:16]


def _url_pattern_key(url: str) -> str:
    """Extract netloc+first-path-segment as a stable pattern key."""
    try:
        from urllib.parse import urlparse
        p = urlparse(url)
        host = (p.hostname or "").lower()
        path_seg = p.path.split("/")[1] if p.path.startswith("/") else ""
        key = f"{host}/{path_seg}" if path_seg else host
        return _fingerprint(key) if key else ""
    except Exception:
        return ""
