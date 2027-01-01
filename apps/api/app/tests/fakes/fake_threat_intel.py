"""Test-only fake threat-intel adapter (never imported by runtime code)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from app.services.threat_intel import IndicatorType, ThreatIntelResult


class FakeThreatIntelAdapter:
    """In-memory lookup adapter for deterministic unit tests only."""

    source_name = "test-fake-threat-intel"

    def __init__(
        self,
        verdicts: dict[str, tuple[Literal["malicious", "suspicious", "benign", "unknown"], int]] | None = None,
    ) -> None:
        self._verdicts = {k.strip().lower().rstrip("."): v for k, v in (verdicts or {}).items()}

    def lookup(
        self,
        indicator: str,
        normalized: str,
        indicator_type: IndicatorType,
    ) -> ThreatIntelResult:
        key = normalized.strip().lower().rstrip(".")
        verdict, confidence = self._verdicts.get(key, ("unknown", 0))
        return ThreatIntelResult(
            indicator=indicator,
            indicator_type=indicator_type,
            verdict=verdict,
            confidence=confidence,
            source=self.source_name,
            first_seen="",
            last_seen="",
            tags=["test-fake", verdict],
            raw={"queried_at": datetime.now(timezone.utc).isoformat()},
        )
