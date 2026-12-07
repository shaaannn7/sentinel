"""Regression tests for Prometheus /metrics, OpenTelemetry tracing, and deep /ready checks (P9-01)."""

from __future__ import annotations

import json
import logging

from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.core.logging import JSONFormatter, RequestIDFilter, SanitizingFilter
from app.core.tracing import configure_tracing
from app.db.base import Base
from app.db.session import get_db
from app.db.tenant import ensure_default_organization
from app.main import app
from app.models.connector import MailConnector
from app.models.outbound import OutboundIntegration
from app.models.tenant import DEFAULT_TENANT_ID, Membership, User
from app.services.analysis.orchestrator import create_investigation_records
from app.services.artifact_storage import LocalArtifactStorage
from app.services.connectors.base import record_connector_error
from app.services.email_parser.models import ParsedEmail
from app.services.identity import hash_password
from app.services.outbound.dispatcher import dispatch_for_integration
from app.services.queue import enqueue_analysis_job, set_test_redis_client
from app.services.resilience import CircuitBreaker, run_with_resilience
from app.services.worker_tasks import run_investigation_job, set_worker_session_factory


class _FakePipelineRedis:
    """Minimal in-memory Redis stub supporting RQ queue metrics & trace carrier tests."""

    def __init__(self) -> None:
        self._kv: dict[bytes, bytes] = {}
        self.enqueued: list[dict] = []

    def ping(self) -> bool:
        return True

    def incr(self, key: str | bytes, amount: int = 1) -> int:
        bkey = key.encode() if isinstance(key, str) else key
        cur = int(self._kv.get(bkey, b"0")) + amount
        self._kv[bkey] = str(cur).encode()
        return cur

    def decr(self, key: str | bytes, amount: int = 1) -> int:
        return self.incr(key, -amount)

    def expire(self, key: str | bytes, seconds: int) -> bool:
        return True

    def set(self, key: str | bytes, val: object, ex: int | None = None) -> bool:
        bkey = key.encode() if isinstance(key, str) else key
        self._kv[bkey] = str(val).encode()
        return True

    def get(self, key: str | bytes) -> bytes | None:
        bkey = key.encode() if isinstance(key, str) else key
        return self._kv.get(bkey)

    def llen(self, _key: str | bytes) -> int:
        return len(self.enqueued)

    def zcard(self, _key: str | bytes) -> int:
        return 0


def test_metrics_endpoint_exposes_api_pipeline_provider_connector_outbound_series(monkeypatch, tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "inline")

    with TestingSessionLocal() as db:
        ensure_default_organization(db)
        user = User(
            id="usr-metrics-1",
            email="metrics@example.org",
            display_name="Metrics Op",
            password_hash=hash_password("MetricsPass!2026"),
            is_active=True,
        )
        db.add(user)
        db.flush()
        db.add(Membership(organization_id=DEFAULT_TENANT_ID, user_id=user.id, role="owner"))

        conn = MailConnector(
            id="conn-m1",
            tenant_id=DEFAULT_TENANT_ID,
            name="IMAP Probe",
            connector_type="imap",
            config={},
            enabled=True,
        )
        record_connector_error(conn, RuntimeError("Bearer secret_token_should_redact timeout"))

        parsed = ParsedEmail(
            subject="Metrics check",
            from_addr="sender@example.org",
            to_addrs=["analyst@example.org"],
            plain_body="Hello",
        )
        inv, _art = create_investigation_records(
            db,
            investigation_id="inv-metrics-1",
            external_id="INV-M1",
            subject="Metrics check",
            sender="sender@example.org",
            filename="m.eml",
            file_path="",
            file_size=5,
            sha256="a" * 64,
            parsed=parsed,
            tenant_id=DEFAULT_TENANT_ID,
        )
        integ = OutboundIntegration(
            id="int-m1",
            tenant_id=DEFAULT_TENANT_ID,
            name="Bad Type",
            integration_type="unsupported-test",
            config={},
            enabled=True,
        )
        db.add_all([conn, integ])
        db.flush()
        dispatch_for_integration(db, integration=integ, inv=inv, event_type="investigation.completed")
        db.commit()

    breaker = CircuitBreaker("metrics_test_provider", failure_threshold=2)
    assert run_with_resilience(breaker, lambda: "ok") == "ok"

    def _override_db():
        with TestingSessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = _override_db
    try:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            res = client.get("/metrics")
            assert res.status_code == 200
            assert "text/plain" in res.headers["content-type"]
            body = res.text
            for metric_name in (
                "sentinel_http_requests_total",
                "sentinel_http_request_duration_seconds",
                "sentinel_investigations_total",
                "sentinel_investigation_stage_duration_seconds",
                "sentinel_queue_depth",
                "sentinel_provider_requests_total",
                "sentinel_connector_sync_total",
                "sentinel_outbound_delivery_total",
            ):
                assert metric_name in body
    finally:
        app.dependency_overrides.clear()


def test_otel_tracing_propagates_across_enqueue_and_worker_with_log_trace_ids(monkeypatch, tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "redis")
    monkeypatch.setattr(settings, "REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setattr(settings, "OTEL_ENABLED", True)

    fake_redis = _FakePipelineRedis()
    set_test_redis_client(fake_redis)  # type: ignore[arg-type]
    set_worker_session_factory(TestingSessionLocal)

    captured_kwargs: list[dict] = []

    class _FakeJob:
        id = "snt-job-otel-1"

    class _FakeQueue:
        def __init__(self, _name, connection=None):
            self.connection = connection

        def enqueue(self, _func, kwargs=None, **_meta):
            captured_kwargs.append(dict(kwargs or {}))
            fake_redis.enqueued.append(dict(kwargs or {}))
            return _FakeJob()

    monkeypatch.setattr("app.services.queue.Queue", _FakeQueue)

    with TestingSessionLocal() as db:
        ensure_default_organization(db)
        from app.services.analysis.orchestrator import create_queued_investigation_records

        inv, _art = create_queued_investigation_records(
            db,
            investigation_id="inv-otel-1",
            external_id="INV-OTEL-1",
            filename="otel.eml",
            file_path="",
            file_size=12,
            sha256="b" * 64,
            tenant_id=DEFAULT_TENANT_ID,
            job_id="snt-job-otel-1",
            request_id="req-otel-99",
        )
        db.commit()

    raw_path = tmp_path / "otel.eml"
    raw_path.write_bytes(b"From: sender@example.org\r\nSubject: OTel Test\r\n\r\nHello trace")

    mem_exporter = InMemorySpanExporter()
    configure_tracing(exporter=mem_exporter, force=True)

    import io

    log_stream = io.StringIO()
    handler = logging.StreamHandler(log_stream)
    handler.addFilter(RequestIDFilter())
    handler.addFilter(SanitizingFilter())
    handler.setFormatter(JSONFormatter())
    root = logging.getLogger()
    root.addHandler(handler)

    try:
        from app.core.tracing import start_span

        with start_span("api.enqueue.test") as api_span:
            enqueue_analysis_job(
                investigation_id="inv-otel-1",
                tenant_id=DEFAULT_TENANT_ID,
                staging_path=str(raw_path),
                ephemeral_raw=False,
                run_enrichment=False,
                request_id="req-otel-99",
                job_id="snt-job-otel-1",
            )
            api_trace_id = api_span.get_span_context().trace_id

        assert len(captured_kwargs) == 1
        trace_carrier = captured_kwargs[0]["trace_carrier"]
        assert "traceparent" in trace_carrier

        # Clear current context before simulating separate worker execution process
        result = run_investigation_job(
            investigation_id="inv-otel-1",
            tenant_id=DEFAULT_TENANT_ID,
            staging_path=str(raw_path),
            ephemeral_raw=False,
            run_enrichment=False,
            request_id="req-otel-99",
            job_id="snt-job-otel-1",
            trace_carrier=trace_carrier,
        )
        assert result["status"] == "completed"

        spans = mem_exporter.get_finished_spans()
        span_names = {s.name for s in spans}
        assert "api.enqueue.test" in span_names
        assert "sentinel.worker.investigation" in span_names
        assert "sentinel.analysis.stage" in span_names

        worker_span = next(s for s in spans if s.name == "sentinel.worker.investigation")
        assert worker_span.context.trace_id == api_trace_id

        log_entries = [json.loads(line) for line in log_stream.getvalue().splitlines() if line.strip()]
        assert any(entry.get("trace_id") == f"{api_trace_id:032x}" for entry in log_entries)
    finally:
        root.removeHandler(handler)
        configure_tracing(exporter=None, force=True)
        set_test_redis_client(None)
        set_worker_session_factory(None)


def test_ready_checks_db_migrations_and_redis(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.api.routes.health.engine", engine)
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", False)
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "inline")

    try:
        with TestClient(app) as client:
            # 1. SQLite without alembic_version in non-production is tolerated as uninitialized_schema
            r_init = client.get("/ready")
            assert r_init.status_code == 200
            assert r_init.json()["ready"] is True
            assert r_init.json()["db"] == "ok"

            # 2. Stale alembic_version row triggers 503 degraded readiness
            with engine.begin() as conn:
                conn.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(64) NOT NULL)"))
                conn.execute(text("INSERT INTO alembic_version (version_num) VALUES ('0000_stale_rev')"))
            r_stale = client.get("/ready")
            assert r_stale.status_code == 503
            assert r_stale.json()["ready"] is False
            assert r_stale.json()["migrations"] == "pending"

            # 3. Current Alembic head restores 200 ready
            from app.api.routes.health import _alembic_heads

            head_rev = next(iter(_alembic_heads()))
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM alembic_version"))
                conn.execute(text("INSERT INTO alembic_version (version_num) VALUES (:rev)"), {"rev": head_rev})
            r_head = client.get("/ready")
            assert r_head.status_code == 200
            assert r_head.json()["ready"] is True
            assert r_head.json()["migrations"] == "ok"

            # 4. Required redis mode with unreachable Redis returns 503 degraded
            monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "redis")
            monkeypatch.setattr(settings, "REDIS_URL", "redis://127.0.0.1:6399/9")
            set_test_redis_client(None)
            r_redis_down = client.get("/ready")
            assert r_redis_down.status_code == 503
            assert r_redis_down.json()["ready"] is False
            assert r_redis_down.json()["redis"] == "unavailable"

            # 5. Live Redis probe in redis mode reports ok + queue counts
            fake_redis = _FakePipelineRedis()
            set_test_redis_client(fake_redis)  # type: ignore[arg-type]
            r_redis_up = client.get("/ready")
            assert r_redis_up.status_code == 200
            payload = r_redis_up.json()
            assert payload["ready"] is True
            assert payload["redis"] == "ok"
            assert payload["queue"]["mode"] == "redis"
    finally:
        set_test_redis_client(None)
