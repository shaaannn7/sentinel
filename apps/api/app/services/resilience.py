"""Provider resilience primitives: circuit breakers, jittered retries, and bounded TTL caching."""

from __future__ import annotations

from collections import OrderedDict
import json
import logging
import random
import threading
import time
from typing import Any, Callable, Optional, TypeVar, cast

import httpx

from app.core.config import settings
from app.core.metrics import record_provider_attempt
from app.core.tracing import start_span

logger = logging.getLogger(__name__)
T = TypeVar("T")


class CircuitBreakerOpenError(RuntimeError):
    """Raised when an external provider circuit breaker is open."""

    def __init__(self, provider: str, retry_after_seconds: float = 30.0) -> None:
        self.provider = provider
        self.retry_after_seconds = max(1, int(round(retry_after_seconds)))
        super().__init__(f"Provider circuit breaker open for {provider!r}; retry after {self.retry_after_seconds}s")


def _try_get_redis():
    try:
        from app.services.queue import get_redis_connection
        return get_redis_connection()
    except Exception:
        return None


class CircuitBreaker:
    """Thread-safe / Redis-backed provider circuit breaker supporting CLOSED/OPEN/HALF_OPEN."""

    def __init__(
        self,
        name: str,
        *,
        failure_threshold: Optional[int] = None,
        reset_timeout_seconds: Optional[float] = None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.name = name
        self._failure_threshold_override = failure_threshold
        self._reset_timeout_override = reset_timeout_seconds
        self._clock = clock
        self._wall_clock = wall_clock
        self._lock = threading.Lock()
        self._state = "closed"
        self._failures = 0
        self._opened_until = 0.0

    @property
    def failure_threshold(self) -> int:
        val = (
            self._failure_threshold_override
            if self._failure_threshold_override is not None
            else settings.PROVIDER_CB_FAILURE_THRESHOLD
        )
        return max(1, int(val))

    @property
    def reset_timeout_seconds(self) -> float:
        val = (
            self._reset_timeout_override
            if self._reset_timeout_override is not None
            else settings.PROVIDER_CB_RESET_SECONDS
        )
        return max(0.1, float(val))

    def _redis_key(self) -> str:
        return f"sentinel:cb:{self.name}"

    def allow_request(self) -> None:
        conn = _try_get_redis()
        if conn is not None:
            try:
                raw = cast(bytes | str | None, conn.get(self._redis_key()))
                if raw:
                    data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
                    state = str(data.get("state", "closed"))
                    opened_until = float(data.get("opened_until", 0.0))
                    now_wall = self._wall_clock()
                    if state == "open":
                        if now_wall < opened_until:
                            raise CircuitBreakerOpenError(self.name, opened_until - now_wall)
                        data["state"] = "half_open"
                        conn.set(self._redis_key(), json.dumps(data), ex=max(60, int(self.reset_timeout_seconds * 4)))
                    return
            except CircuitBreakerOpenError:
                raise
            except Exception:
                logger.debug("Redis circuit breaker check fell back to local state", exc_info=True)

        with self._lock:
            if self._state == "open":
                now = self._clock()
                if now < self._opened_until:
                    raise CircuitBreakerOpenError(self.name, self._opened_until - now)
                self._state = "half_open"

    def record_success(self) -> None:
        conn = _try_get_redis()
        if conn is not None:
            try:
                conn.delete(self._redis_key())
            except Exception:
                logger.debug("Redis circuit breaker reset skipped", exc_info=True)
        with self._lock:
            self._state = "closed"
            self._failures = 0
            self._opened_until = 0.0

    def record_failure(self) -> None:
        threshold = self.failure_threshold
        reset_sec = self.reset_timeout_seconds
        conn = _try_get_redis()
        if conn is not None:
            try:
                raw = cast(bytes | str | None, conn.get(self._redis_key()))
                data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw) if raw else {}
                prev_state = str(data.get("state", "closed"))
                failures = int(data.get("failures", 0)) + 1
                state = "open" if (prev_state == "half_open" or failures >= threshold) else "closed"
                opened_until = (self._wall_clock() + reset_sec) if state == "open" else 0.0
                conn.set(
                    self._redis_key(),
                    json.dumps({"state": state, "failures": failures, "opened_until": opened_until}),
                    ex=max(60, int(reset_sec * 4)),
                )
            except Exception:
                logger.debug("Redis circuit breaker write skipped", exc_info=True)

        with self._lock:
            self._failures += 1
            if self._state == "half_open" or self._failures >= threshold:
                self._state = "open"
                self._opened_until = self._clock() + reset_sec

    def snapshot(self) -> dict[str, Any]:
        conn = _try_get_redis()
        if conn is not None:
            try:
                raw = cast(bytes | str | None, conn.get(self._redis_key()))
                if raw:
                    data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
                    return {
                        "name": self.name,
                        "state": str(data.get("state", "closed")),
                        "failures": int(data.get("failures", 0)),
                    }
            except Exception:
                logger.debug("Redis circuit breaker snapshot fell back", exc_info=True)
        with self._lock:
            state = self._state
            if state == "open" and self._clock() >= self._opened_until:
                state = "half_open"
            return {"name": self.name, "state": state, "failures": self._failures}

    def reset(self) -> None:
        self.record_success()


def _parse_retry_after(exc: Exception) -> float | None:
    if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None:
        header = exc.response.headers.get("Retry-After")
        if header:
            try:
                return min(10.0, max(0.0, float(header.strip())))
            except ValueError:
                return None
    return None


def _is_retryable_status(exc: Exception) -> bool:
    if isinstance(exc, httpx.HTTPStatusError) and exc.response is not None:
        return exc.response.status_code in {429, 500, 502, 503, 504}
    return isinstance(exc, (TimeoutError, ConnectionError, OSError, httpx.HTTPError))


def run_with_resilience(
    breaker: CircuitBreaker,
    operation: Callable[[], T],
    *,
    max_retries: Optional[int] = None,
    base_delay_seconds: Optional[float] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Execute operation with circuit breaker check, full-jitter exponential backoff, and Retry-After respect."""
    try:
        breaker.allow_request()
    except CircuitBreakerOpenError as exc:
        record_provider_attempt(breaker.name, "circuit_open", error_type=type(exc).__name__)
        raise
    retries = max(0, int(max_retries if max_retries is not None else settings.PROVIDER_RETRY_ATTEMPTS))
    base = max(0.0, float(base_delay_seconds if base_delay_seconds is not None else settings.PROVIDER_RETRY_BASE_SECONDS))

    last_exc: Exception | None = None
    with start_span(f"sentinel.provider.{breaker.name}", attributes={"sentinel.provider": breaker.name}):
        for attempt in range(retries + 1):
            try:
                result = operation()
                breaker.record_success()
                record_provider_attempt(breaker.name, "success")
                return result
            except Exception as exc:
                last_exc = exc
                breaker.record_failure()
                if attempt >= retries or not _is_retryable_status(exc):
                    record_provider_attempt(breaker.name, "failed", error_type=type(exc).__name__)
                    raise
                record_provider_attempt(breaker.name, "retry", error_type=type(exc).__name__)
                retry_after = _parse_retry_after(exc)
                # Full-jitter exponential backoff respects Retry-After floor when provided.
                backoff = random.uniform(0.0, base * (2**attempt))  # noqa: S311 - non-crypto jitter backoff
                delay = max(retry_after, backoff) if retry_after is not None else backoff
                if delay > 0:
                    sleep_fn(delay)
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("Provider resilience loop exited without result or exception")


class IndicatorCache:
    """Bounded TTL cache for normalized threat-intel indicator lookups (Redis or in-memory)."""

    def __init__(self, *, max_entries: int = 2048, clock: Callable[[], float] = time.monotonic) -> None:
        self._max_entries = max(32, int(max_entries))
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    @staticmethod
    def build_key(provider: str, indicator_type: str, normalized_value: str) -> str:
        return f"sentinel:ti_cache:{provider}:{indicator_type}:{normalized_value}"

    def get(self, key: str) -> Optional[dict[str, Any]]:
        conn = _try_get_redis()
        if conn is not None:
            try:
                raw = cast(bytes | str | None, conn.get(key))
                if raw:
                    decoded = raw.decode("utf-8") if isinstance(raw, bytes) else raw
                    payload = json.loads(decoded)
                    if isinstance(payload, dict):
                        return payload
            except Exception:
                logger.debug("Redis indicator cache read fell back to local", exc_info=True)

        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            expires_at, payload = entry
            if expires_at <= now:
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
            return dict(payload)

    def set(self, key: str, payload: dict[str, Any], ttl_seconds: Optional[int] = None) -> None:
        ttl = max(1, int(ttl_seconds if ttl_seconds is not None else settings.THREAT_INTEL_CACHE_TTL_SECONDS))
        conn = _try_get_redis()
        if conn is not None:
            try:
                conn.setex(key, ttl, json.dumps(payload))
            except Exception:
                logger.debug("Redis indicator cache write skipped", exc_info=True)

        expires_at = self._clock() + ttl
        with self._lock:
            self._entries[key] = (expires_at, dict(payload))
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


threat_intel_breaker = CircuitBreaker("threat_intel")
llm_breaker = CircuitBreaker("llm")
default_indicator_cache = IndicatorCache()
