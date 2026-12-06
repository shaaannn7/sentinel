"""Bounded LLM provider abstraction for evidence-only analysis."""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from typing import Any, Optional

import httpx

from app.core.config import settings
from app.services.resilience import CircuitBreaker, CircuitBreakerOpenError, llm_breaker, run_with_resilience


class LLMUnavailableError(RuntimeError):
    """Raised when AI enrichment is unavailable."""


class BaseLLM(ABC):
    @abstractmethod
    def get_response(self, prompt: str) -> str:
        """Return a response for a constructed evidence-only prompt."""


class MockLLM(BaseLLM):
    def get_response(self, prompt: str) -> str:
        agent = next(
            (name for name in ("header", "url", "content", "correlation", "report") if f"AGENT: {name}" in prompt),
            "unknown",
        )
        responses: dict[str, dict[str, Any]] = {
            "header": {"assessment": "Mock header assessment.", "findings": [], "confidence": 0},
            "url": {"assessment": "Mock URL assessment.", "findings": [], "confidence": 0},
            "content": {"assessment": "Mock content assessment.", "signals": [], "confidence": 0},
            "correlation": {"assessment": "Mock correlation assessment.", "relationships": [], "confidence": 0},
            "report": {"summary": "AI mock enrichment completed.", "recommendations": [], "confidence": 0},
            "unknown": {},
        }
        return json.dumps(responses[agent])


class OpenAILLM(BaseLLM):
    """OpenAI-compatible JSON client with no tools, circuit breaking, and cost telemetry."""

    def __init__(self, breaker: Optional[CircuitBreaker] = None) -> None:
        self.breaker = breaker or llm_breaker
        self.last_usage: dict[str, Any] = {}

    def get_response(self, prompt: str) -> str:
        if not settings.LLM_API_KEY:
            raise LLMUnavailableError("LLM API key is not configured")

        def _invoke() -> str:
            started = time.monotonic()
            response = httpx.post(
                settings.LLM_API_URL.rstrip("/") + "/chat/completions",
                headers={"Authorization": f"Bearer {settings.LLM_API_KEY}"},
                json={
                    "model": settings.LLM_MODEL,
                    "messages": [
                        {"role": "system", "content": "Return JSON only. Do not use tools."},
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0,
                    "tools": [],
                },
                timeout=settings.LLM_TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            data = response.json()
            usage = data.get("usage") if isinstance(data, dict) else None
            self.last_usage = {
                "model": settings.LLM_MODEL,
                "latency_ms": int((time.monotonic() - started) * 1000),
                "prompt_tokens": int(usage.get("prompt_tokens", 0)) if isinstance(usage, dict) else 0,
                "completion_tokens": int(usage.get("completion_tokens", 0)) if isinstance(usage, dict) else 0,
                "total_tokens": int(usage.get("total_tokens", 0)) if isinstance(usage, dict) else 0,
            }
            return str(data["choices"][0]["message"]["content"])

        try:
            return run_with_resilience(self.breaker, _invoke)
        except CircuitBreakerOpenError as exc:
            raise LLMUnavailableError(str(exc)) from exc
        except (httpx.HTTPError, KeyError, IndexError, TypeError, TimeoutError) as exc:
            raise LLMUnavailableError("LLM request failed or returned an invalid response") from exc


class LLMProvider:
    """Select a configured backend; never silently turn provider failure into AI output."""

    def __init__(self) -> None:
        provider = settings.LLM_PROVIDER.lower()
        if provider == "mock" and settings.LLM_MOCK_ENABLED:
            self.backend: BaseLLM = MockLLM()
            self.available = True
            self.is_external = False
        elif provider in {"openai", "openai-compatible"}:
            self.backend = OpenAILLM()
            self.available = bool(settings.LLM_API_KEY)
            self.is_external = True
        else:
            self.backend = MockLLM()
            self.available = False
            self.is_external = provider not in {"", "mock"}

    def get_response(self, prompt: str) -> str:
        if not self.available:
            raise LLMUnavailableError("AI enrichment unavailable")
        return self.backend.get_response(prompt)
