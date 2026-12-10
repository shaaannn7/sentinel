"""Lazy database initialization helper for CLI commands."""

from __future__ import annotations


def ensure_cli_db() -> None:
    """Create local tables if absent and apply SQLite schema migrations."""
    import app.db.base  # noqa: F401
    from app.db.session import Base, engine, ensure_local_schema

    Base.metadata.create_all(bind=engine)
    ensure_local_schema()
