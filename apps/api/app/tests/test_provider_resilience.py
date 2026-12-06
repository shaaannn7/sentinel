"""Regression tests for P4-03: circuit breakers, jittered retries, indicator TTL cache, and partial degradation."""

from __future__ import annotations

import fakeredis
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.api_key import ApiKeyRecord
from app.models.investigation import Investigation
from app.models.tenant import Organization
from app.services.artifact_storage import LocalArtifactStorage
from app.services.analysis.orchestrator import create_queued_investigation_records
from app.services.llm_provider import LLMUnavailableError, OpenAILLM
from app.services.queue import set_test_redis_client
from app.services.resilience import (
    CircuitBreaker,
    CircuitBreakerOpenError,
    IndicatorCache,
    run_with_resilience,
    threat_intel_breaker,
)
from app.services.threat_intel import ThreatIntelProvider
from app.services.worker_tasks import execute_investigation_pipeline


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def test_circuit_breaker_state_transitions_and_redis_cache():
    """Circuit breaker transitions closed -> open -> half_open -> closed and caches indicators with TTL."""
    fake_clock = [100.0]
    cb = CircuitBreaker(
        "test_ti",
        failure_threshold=2,
        reset_timeout_seconds=10.0,
        clock=lambda: fake_clock[0],
        wall_clock=lambda: 1_700_000_000.0 + fake_clock[0],
    )

    def _fail():
        raise TimeoutError("upstream timeout")

    with pytest.raises(TimeoutError):
        run_with_resilience(cb, _fail, max_retries=0)
    assert cb.snapshot()["state"] == "closed"

    with pytest.raises(TimeoutError):
        run_with_resilience(cb, _fail, max_retries=0)
    assert cb.snapshot()["state"] == "open"

    with pytest.raises(CircuitBreakerOpenError):
        run_with_resilience(cb, lambda: "ok", max_retries=0)

    # After cooldown -> half_open -> success closes circuit
    fake_clock[0] += 11.0
    assert cb.snapshot()["state"] == "half_open"
    assert run_with_resilience(cb, lambda: "recovered", max_retries=0) == "recovered"
    assert cb.snapshot()["state"] == "closed"

    # IndicatorCache honors TTL cleanly in memory and Redis
    cache = IndicatorCache(clock=lambda: fake_clock[0])
    key = IndicatorCache.build_key("mock", "domain", "example.com")
    cache.set(key, {"verdict": "benign"}, ttl_seconds=5)
    assert cache.get(key) == {"verdict": "benign"}
    fake_clock[0] += 6.0
    assert cache.get(key) is None

    fake_redis = fakeredis.FakeRedis()
    set_test_redis_client(fake_redis)
    try:
        cache.set(key, {"verdict": "suspicious"}, ttl_seconds=60)
        assert cache.get(key) == {"verdict": "suspicious"}
    finally:
        set_test_redis_client(None)


def test_threat_intel_caching_and_worker_partial_degradation(monkeypatch, tmp_path):
    """Repeated indicator queries hit TTL cache; worker preserves deterministic scores with status='partial' on enrichment fault."""
    fake_cache = IndicatorCache()
    local_cb = CircuitBreaker("ti_local", failure_threshold=2, reset_timeout_seconds=30.0)
    provider = ThreatIntelProvider(breaker=local_cb, cache=fake_cache, cache_ttl_seconds=60)

    orig_perform = provider._perform_lookup
    calls = 0

    def _counting_perform(indicator: str, normalized: str, indicator_type):
        nonlocal calls
        calls += 1
        return orig_perform(indicator, normalized, indicator_type)

    monkeypatch.setattr(provider, "_perform_lookup", _counting_perform)
    r1 = provider.lookup_domain("93.184.216.34.example.org")
    r2 = provider.lookup_domain("93.184.216.34.example.org")
    assert r1.verdict == r2.verdict
    assert calls == 1
    assert provider.cache_hits == 1
    assert provider.cache_misses == 1

    # Worker pipeline marks status='partial' when optional enrichment raises, keeping deterministic verdict
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "")
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "")
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "")
    monkeypatch.setattr(settings, "API_AUTH_KEY", "")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "inline")
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)
    threat_intel_breaker.reset()

    raw_analyst, pfx, key_hash = generate_api_key()
    with Session() as db:
        db.add(Organization(id="org-res", slug="res", name="Res", is_active=True))
        db.flush()
        db.add(ApiKeyRecord(tenant_id="org-res", name="res-analyst", role="analyst", key_prefix=pfx, key_hash=key_hash, is_active=True))
        eml_path, sha, size = LocalArtifactStorage(str(tmp_path)).store(
            "res.eml",
            (
                "From: notice@paypa1-example.test\r\n"
                "To: victim@res.test\r\n"
                "Subject: Urgent Verify\r\n"
                "Authentication-Results: mx.example; spf=fail\r\n\r\n"
                "Verify password at https://paypa1-example.test/login\r\n"
            ).encode("utf-8"),
            tenant_id="org-res",
        )
        create_queued_investigation_records(
            db,
            investigation_id="inv-partial-1",
            external_id="INV-PARTIAL1",
            filename="res.eml",
            file_path=eml_path,
            file_size=size,
            sha256=sha,
            tenant_id="org-res",
        )
        db.commit()

    def _boom_enrich(_inv):
        raise CircuitBreakerOpenError("threat_intel", retry_after_seconds=12)

    monkeypatch.setattr("app.services.worker_tasks.enrich_investigation_indicators", _boom_enrich)
    with Session() as db:
        outcome = execute_investigation_pipeline(
            db,
            investigation_id="inv-partial-1",
            tenant_id="org-res",
            raw_path=eml_path,
            run_enrichment=True,
        )
        assert outcome["status"] == "partial"
        inv_row = db.get(Investigation, "inv-partial-1")
        assert inv_row is not None
        assert inv_row.status == "partial"
        assert inv_row.verdict in {"suspicious", "phishing", "malicious"}
        assert inv_row.risk_score > 0
        assert inv_row.error_class == "CircuitBreakerOpenError"

    # Route /enrich returns 503 with Retry-After when circuit breaker is open
    monkeypatch.setattr("app.api.routes.investigations._enrich_investigation_indicators", _boom_enrich)
    try:
        with TestClient(app) as client:
            res = client.post("/api/v1/investigations/inv-partial-1/enrich", headers={"X-API-Key": raw_analyst})
            assert res.status_code == 503
            assert res.headers.get("Retry-After") == "12"
    finally:
        threat_intel_breaker.reset()
        app.dependency_overrides.clear()


def test_llm_provider_retries_records_usage_and_trips_circuit_breaker(monkeypatch):
    """OpenAILLM retries 429 with backoff, captures token usage telemetry, and trips open on sustained 503s."""
    monkeypatch.setattr(settings, "LLM_API_KEY", "sk-test-valid-key-2026")
    monkeypatch.setattr(settings, "LLM_API_URL", "https://llm.example.test/v1")
    monkeypatch.setattr(settings, "PROVIDER_RETRY_ATTEMPTS", 1)
    monkeypatch.setattr(settings, "PROVIDER_RETRY_BASE_SECONDS", 0.0)

    cb = CircuitBreaker("test_llm", failure_threshold=2, reset_timeout_seconds=60.0)
    client_llm = OpenAILLM(breaker=cb)

    call_count = 0

    def _flaky_post(url, headers=None, json=None, timeout=None):
        nonlocal call_count
        call_count += 1
        req = httpx.Request("POST", url)
        if call_count == 1:
            resp = httpx.Response(429, headers={"Retry-After": "0"}, request=req)
            raise httpx.HTTPStatusError("rate limited", request=req, response=resp)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"summary":"ok"}'}}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150},
            },
            request=req,
        )

    monkeypatch.setattr(httpx, "post", _flaky_post)
    out = client_llm.get_response("Analyze evidence")
    assert out == '{"summary":"ok"}'
    assert call_count == 2
    assert client_llm.last_usage["total_tokens"] == 150

    # Sustained 503 opens circuit breaker cleanly
    down_calls = 0

    def _always_503(url, headers=None, json=None, timeout=None):
        nonlocal down_calls
        down_calls += 1
        req = httpx.Request("POST", url)
        resp = httpx.Response(503, request=req)
        raise httpx.HTTPStatusError("service unavailable", request=req, response=resp)

    monkeypatch.setattr(httpx, "post", _always_503)
    with pytest.raises(LLMUnavailableError):
        client_llm.get_response("fail once -> retries once -> trips breaker")
    assert down_calls == 2
    assert cb.snapshot()["state"] == "open"

    # Open circuit prevents further outbound HTTP calls immediately
    with pytest.raises(LLMUnavailableError, match="circuit breaker open"):
        client_llm.get_response("blocked by open circuit")
    assert down_calls == 2
