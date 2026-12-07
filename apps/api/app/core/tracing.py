"""Optional OpenTelemetry tracing and API-to-worker W3C trace context propagation."""

from __future__ import annotations

from contextlib import contextmanager
import logging
import threading
from typing import Any, Iterator

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

from app.core.config import settings

logger = logging.getLogger(__name__)
_PROPAGATOR = TraceContextTextMapPropagator()
_LOCK = threading.Lock()
_CONFIGURED_PROVIDER: TracerProvider | None = None
_ACTIVE_OVERRIDE_EXPORTER: SpanExporter | None = None


class _MutableSpanProcessor(SpanProcessor):
    """Thread-safe processor delegating completed spans to an active override or OTLP processor."""

    def __init__(self) -> None:
        self._otlp_processor: SpanProcessor | None = None

    def set_otlp_exporter(self, exporter: SpanExporter | None) -> None:
        if self._otlp_processor is not None:
            self._otlp_processor.shutdown()
            self._otlp_processor = None
        if exporter is not None:
            self._otlp_processor = BatchSpanProcessor(exporter)

    def on_end(self, span: ReadableSpan) -> None:
        override = _ACTIVE_OVERRIDE_EXPORTER
        if override is not None:
            override.export([span])
        if self._otlp_processor is not None:
            self._otlp_processor.on_end(span)

    def shutdown(self) -> None:
        if self._otlp_processor is not None:
            self._otlp_processor.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        if self._otlp_processor is not None:
            return self._otlp_processor.force_flush(timeout_millis)
        return True


_BRIDGE_PROCESSOR = _MutableSpanProcessor()


def configure_tracing(
    *,
    exporter: SpanExporter | None = None,
    force: bool = False,
) -> TracerProvider | None:
    """Configure the global OpenTelemetry TracerProvider when OTEL_ENABLED or an exporter is supplied."""
    global _ACTIVE_OVERRIDE_EXPORTER, _CONFIGURED_PROVIDER

    with _LOCK:
        _ACTIVE_OVERRIDE_EXPORTER = exporter
        if not force and _CONFIGURED_PROVIDER is not None and exporter is None:
            return _CONFIGURED_PROVIDER

        if not settings.OTEL_ENABLED and exporter is None and not force:
            return _CONFIGURED_PROVIDER

        if _CONFIGURED_PROVIDER is None:
            resource = Resource.create({"service.name": settings.OTEL_SERVICE_NAME})
            provider = TracerProvider(resource=resource)
            provider.add_span_processor(_BRIDGE_PROCESSOR)
            trace.set_tracer_provider(provider)
            _CONFIGURED_PROVIDER = provider

        if settings.OTEL_ENABLED and settings.OTEL_EXPORTER_OTLP_ENDPOINT.strip() and exporter is None:
            try:
                from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

                _BRIDGE_PROCESSOR.set_otlp_exporter(
                    OTLPSpanExporter(endpoint=settings.OTEL_EXPORTER_OTLP_ENDPOINT.strip())
                )
            except Exception as exc:  # pragma: no cover - defensive fallback if collector config invalid
                logger.warning("otel_exporter_init_failed err=%s", type(exc).__name__)
        elif not settings.OTEL_ENABLED and exporter is None:
            _BRIDGE_PROCESSOR.set_otlp_exporter(None)

        return _CONFIGURED_PROVIDER


def get_tracer(name: str = "sentinel.app"):
    """Return the active OpenTelemetry tracer."""
    return trace.get_tracer(name)


def current_trace_ids() -> tuple[str | None, str | None]:
    """Return active hex (trace_id, span_id) if inside a valid non-zero OpenTelemetry span."""
    span = trace.get_current_span()
    if span is None:
        return None, None
    ctx = span.get_span_context()
    if not ctx or not ctx.is_valid:
        return None, None
    return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"


def inject_trace_context() -> dict[str, str]:
    """Serialize active W3C trace context into a carrier dict safe for RQ job kwargs."""
    carrier: dict[str, str] = {}
    _PROPAGATOR.inject(carrier)
    return carrier


def extract_trace_context(carrier: dict[str, str] | None) -> Context | None:
    """Restore a W3C parent trace context from a serialized carrier dict."""
    if not carrier or not isinstance(carrier, dict):
        return None
    clean_carrier = {str(k): str(v) for k, v in carrier.items() if isinstance(k, str) and isinstance(v, str)}
    if not clean_carrier:
        return None
    return _PROPAGATOR.extract(carrier=clean_carrier)


@contextmanager
def start_span(
    name: str,
    *,
    tracer_name: str = "sentinel.app",
    attributes: dict[str, Any] | None = None,
    parent_context: Context | None = None,
) -> Iterator[trace.Span]:
    """Start an OpenTelemetry span safely, setting bounded scalar attributes only."""
    tracer = get_tracer(tracer_name)
    with tracer.start_as_current_span(name, context=parent_context) as span:
        if attributes and span.is_recording():
            for key, value in attributes.items():
                if value is not None and isinstance(value, (str, int, float, bool)):
                    span.set_attribute(key, value)
        yield span


__all__ = [
    "configure_tracing",
    "current_trace_ids",
    "extract_trace_context",
    "get_tracer",
    "inject_trace_context",
    "start_span",
]
