"""Regression tests for P4-01: async state machine, schema columns, and Alembic migration."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import create_engine, inspect, text

from app.models.investigation import Investigation
from app.services.analysis.stages import (
    InvestigationStatus,
    normalize_investigation_status_filter,
    transition_investigation_status,
)


def test_async_state_migration_round_trip(tmp_path, monkeypatch):
    """Upgrading from 20261202_multitenancy adds async pipeline columns cleanly and downgrades cleanly."""
    from alembic import command
    from alembic.config import Config
    from app.models.tenant import DEFAULT_TENANT_ID

    monkeypatch.delenv("DATABASE_URL", raising=False)
    db_file = tmp_path / "async_state.db"
    db_url = f"sqlite:///{db_file}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "38907ae8a829")
    engine = create_engine(db_url)
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE investigations ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'"))
    command.stamp(cfg, "20261004_score_version")
    command.upgrade(cfg, "20261202_multitenancy")
    now_iso = datetime.now(timezone.utc).isoformat()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO investigations (id, tenant_id, external_id, status, verdict, risk_score, confidence, "
                "confidence_level, score_breakdown, score_version, analysis_warnings, created_at, updated_at) "
                "VALUES ('inv-p3', :tid, 'INV-P3LEGACY', 'completed', 'benign', 5.0, 90.0, 'HIGH', '{}', '2026.10', '[]', :ts, :ts)"
            ),
            {"tid": DEFAULT_TENANT_ID, "ts": now_iso},
        )

    command.upgrade(cfg, "head")
    inspector = inspect(engine)
    cols = {c["name"] for c in inspector.get_columns("investigations")}
    expected_cols = {
        "job_id",
        "attempt_count",
        "max_attempts",
        "error_class",
        "error_message",
        "request_id",
        "queued_at",
        "started_at",
        "completed_at",
        "dlq_at",
    }
    assert expected_cols.issubset(cols)
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT attempt_count, max_attempts, status FROM investigations WHERE id = 'inv-p3'")
        ).fetchone()
        assert row == (0, 3, "completed")

    command.downgrade(cfg, "20261202_multitenancy")
    cols_after = {c["name"] for c in inspect(engine).get_columns("investigations")}
    assert expected_cols.isdisjoint(cols_after)
    engine.dispose()


def test_ensure_local_schema_adds_async_columns(tmp_path):
    """ensure_local_schema_for_engine upgrades pre-Phase-4 local CLI SQLite databases cleanly."""
    from app.db.session import ensure_local_schema_for_engine

    db_file = tmp_path / "cli_p3.db"
    engine = create_engine(f"sqlite:///{db_file}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE investigations (id VARCHAR(36) PRIMARY KEY, external_id VARCHAR(64))"))

    ensure_local_schema_for_engine(engine)
    cols = {c["name"] for c in inspect(engine).get_columns("investigations")}
    assert {"job_id", "attempt_count", "max_attempts", "error_class", "dlq_at"}.issubset(cols)
    engine.dispose()


def test_investigation_state_machine_transitions_and_filter_alias():
    """Legal state transitions track timestamps cleanly and reject invalid jumps."""
    inv = Investigation(external_id="INV-SM01", status="pending", verdict="inconclusive")
    transition_investigation_status(inv, InvestigationStatus.QUEUED, request_id="req-1", job_id="job-1")
    assert inv.status == "queued"
    assert inv.queued_at is not None
    assert inv.job_id == "job-1"

    transition_investigation_status(inv, InvestigationStatus.PARSING)
    assert inv.status == "parsing"
    assert inv.started_at is not None

    transition_investigation_status(inv, InvestigationStatus.ANALYZING)
    transition_investigation_status(inv, InvestigationStatus.ENRICHING)
    transition_investigation_status(
        inv,
        InvestigationStatus.PARTIAL,
        error_class="TimeoutError",
        error_message="Threat intel timed out",
    )
    assert inv.status == "partial"
    assert inv.completed_at is not None
    assert inv.error_class == "TimeoutError"

    # Requeue clears error state and allows restart
    transition_investigation_status(inv, InvestigationStatus.QUEUED, job_id="job-2")
    assert inv.status == "queued"
    assert inv.error_class is None

    # Failed -> analyzing directly without requeue must fail closed
    transition_investigation_status(inv, InvestigationStatus.FAILED, error_class="RuntimeError", to_dlq=True)
    assert inv.dlq_at is not None
    with pytest.raises(ValueError, match="Illegal investigation state transition"):
        transition_investigation_status(inv, InvestigationStatus.ANALYZING)

    assert normalize_investigation_status_filter("complete") == "completed"
    assert normalize_investigation_status_filter("PARTIAL") == "partial"
