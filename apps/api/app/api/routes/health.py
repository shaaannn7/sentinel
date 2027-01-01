"""Health, deep dependency readiness, and Prometheus metrics endpoints."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any

from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi import APIRouter, Request, Response, status
from sqlalchemy import inspect as sa_inspect, text

from app.core.config import settings
from app.core.limiter import limiter
from app.core.metrics import refresh_queue_depth_metrics, render_prometheus_metrics
from app.db.session import engine as _default_engine
from app.services.queue import get_redis_connection, resolve_queue_mode

router = APIRouter(tags=["health"])
engine = _default_engine


def _resolve_engine():
    """Return active SQLAlchemy engine, honoring test overrides on health or app.main."""
    if engine is not _default_engine:
        return engine
    main_mod = sys.modules.get("app.main")
    if main_mod is not None and getattr(main_mod, "engine", None) is not None:
        return main_mod.engine
    return engine


def _alembic_heads() -> set[str]:
    """Load configured Alembic migration head revisions relative to the API root."""
    api_root = Path(__file__).resolve().parents[3]
    cfg = AlembicConfig(str(api_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(api_root / "alembic"))
    return set(ScriptDirectory.from_config(cfg).get_heads())


def _check_migrations(conn: Any, dialect_name: str) -> tuple[str, bool]:
    """Verify database Alembic revision matches expected heads when migration tracking is present."""
    try:
        heads = _alembic_heads()
    except Exception:
        return "unavailable", False

    try:
        table_names = set(sa_inspect(conn).get_table_names())
    except Exception:
        return "unavailable", False

    if "alembic_version" not in table_names:
        # PostgreSQL deployments must run Alembic migrations explicitly; ephemeral
        # in-memory SQLite test harnesses using Base.metadata.create_all tolerate absent table.
        required = dialect_name == "postgresql"
        return "uninitialized", (not required)

    try:
        rows = conn.execute(text("SELECT version_num FROM alembic_version")).fetchall()
        current_revs = {str(r[0]) for r in rows if r and r[0]}
    except Exception:
        return "unavailable", False

    if not current_revs:
        return "pending", False
    if current_revs != heads:
        return "pending", False
    return "ok", True


def _check_redis_and_queue() -> tuple[str, dict[str, Any], bool]:
    """Check Redis connectivity (when configured/required) and sample RQ queue/DLQ depths."""
    mode = resolve_queue_mode()
    redis_url = settings.REDIS_URL.strip()
    if mode != "redis" and not redis_url:
        return "not_configured", {"mode": mode, "queued": 0, "failed": 0}, True

    try:
        snapshot = refresh_queue_depth_metrics()
        if not snapshot.get("redis_ok"):
            get_redis_connection().ping()
        return (
            "ok",
            {
                "mode": mode,
                "queued": int(snapshot.get("queued", 0)),
                "failed": int(snapshot.get("failed", 0)),
            },
            True,
        )
    except Exception:
        return "unavailable", {"mode": mode, "queued": 0, "failed": 0}, (mode != "redis")


@router.get("/health")
@limiter.exempt
async def health_check(request: Request):
    """Liveness probe — confirms the API process is up."""
    return {"status": "ok"}


@router.get("/ready")
@limiter.exempt
async def readiness_check(request: Request, response: Response):
    """Deep readiness probe verifying database, Alembic migrations, Redis, and worker queue state."""
    db_status = "unavailable"
    migrations_status = "unknown"
    db_ok = False
    migrations_ok = False

    active_engine = _resolve_engine()
    try:
        with active_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            db_status = "ok"
            db_ok = True
            migrations_status, migrations_ok = _check_migrations(conn, active_engine.dialect.name)
    except Exception:
        db_status = "unavailable"
        migrations_status = "unavailable"

    redis_status, queue_info, redis_ok = _check_redis_and_queue()
    ready = db_ok and migrations_ok and redis_ok

    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return {
        "status": "ok" if ready else "degraded",
        "ready": ready,
        "db": db_status,
        "redis": redis_status,
        "migrations": migrations_status,
        "queue": queue_info,
        "checks": {
            "db": db_ok,
            "migrations": migrations_ok,
            "redis": redis_status == "ok" if resolve_queue_mode() == "redis" else redis_status,
        },
    }


@router.get("/metrics", include_in_schema=False)
@limiter.exempt
async def prometheus_metrics(request: Request) -> Response:
    """Expose Prometheus text exposition metrics for scrapers."""
    payload, content_type = render_prometheus_metrics()
    return Response(content=payload, media_type=content_type)
