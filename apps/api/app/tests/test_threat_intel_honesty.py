"""Regression tests for SIH26106 Phase 1 Bug 3: no fake threat-intel verdicts in runtime."""

from __future__ import annotations

import json
from pathlib import Path

from app.core.config import settings
from app.services.resilience import CircuitBreaker, IndicatorCache
from app.services.threat_intel import OfflineBlocklistThreatIntelAdapter, ThreatIntelProvider
from app.tests.fakes.fake_threat_intel import FakeThreatIntelAdapter


def test_default_provider_returns_not_configured_for_gov_in(monkeypatch):
    """Phase 1 Bug 3: gov.in must never be labeled malicious by default."""
    monkeypatch.setattr(settings, "THREAT_INTEL_PROVIDER", "not_configured")
    monkeypatch.setattr(settings, "THREAT_INTEL_BLOCKLIST_PATH", "")
    provider = ThreatIntelProvider(
        breaker=CircuitBreaker("ti_honest", failure_threshold=2, reset_timeout_seconds=10.0),
        cache=IndicatorCache(),
    )
    res = provider.lookup_domain("gov.in")
    assert res.verdict == "unknown"
    assert res.confidence == 0
    assert res.source == "not_configured"
    assert "not-configured" in res.tags
    assert not res.categories


def test_unimplemented_external_provider_never_invents_verdict(monkeypatch):
    monkeypatch.setattr(settings, "THREAT_INTEL_PROVIDER", "virustotal")
    monkeypatch.setattr(settings, "THREAT_INTEL_BLOCKLIST_PATH", "")
    provider = ThreatIntelProvider(cache=IndicatorCache())
    res = provider.lookup_domain("gov.in")
    assert res.verdict == "unknown"
    assert res.source == "not_configured"
    assert "adapter-unavailable:virustotal" in res.tags


def test_offline_blocklist_adapter_matches_only_listed_entries(tmp_path: Path):
    bl_file = tmp_path / "blocklist.json"
    bl_file.write_text(json.dumps(["evil-c2.example.org", "198.51.100.77"]), encoding="utf-8")
    adapter = OfflineBlocklistThreatIntelAdapter(bl_file)
    provider = ThreatIntelProvider(adapter=adapter, cache=IndicatorCache())

    hit = provider.lookup_domain("evil-c2.example.org")
    assert hit.verdict == "malicious"
    assert hit.source == "offline-blocklist"

    miss = provider.lookup_domain("gov.in")
    assert miss.verdict == "unknown"
    assert miss.confidence == 0
    assert "not-listed" in miss.tags


def test_test_only_fake_adapter_works_when_explicitly_injected():
    fake = FakeThreatIntelAdapter({"phish.example.org": ("malicious", 95)})
    provider = ThreatIntelProvider(adapter=fake, cache=IndicatorCache())
    assert provider.lookup_domain("phish.example.org").verdict == "malicious"
    assert provider.lookup_domain("gov.in").verdict == "unknown"


def test_no_mock_threat_intel_literal_in_runtime_paths():
    api_root = Path(__file__).resolve().parents[1]
    for sub in ("api", "services", "integrations"):
        for py_file in (api_root / sub).rglob("*.py"):
            content = py_file.read_text(encoding="utf-8")
            assert "mock-threat-intel" not in content, str(py_file)
