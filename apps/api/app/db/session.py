"""Database session management."""

from typing import Generator
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker, Session, DeclarativeBase

from app.core.config import settings


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""
    pass


is_sqlite = settings.DATABASE_URL.startswith("sqlite")
engine_options = {
    "pool_pre_ping": True,
    "echo": False,
    "connect_args": {"check_same_thread": False} if is_sqlite else {},
}
if not is_sqlite:
    engine_options.update(
        pool_size=10,
        max_overflow=20,
        pool_timeout=30,
        pool_recycle=1800,
    )

engine = create_engine(settings.DATABASE_URL, **engine_options)


def ensure_local_schema_for_engine(target_engine) -> None:
    """Apply safe local SQLite forward-compatibility upgrades for standalone CLI runs."""
    if not str(target_engine.url).startswith("sqlite"):
        return

    from app.db.tenant import TENANT_OWNED_TABLES
    from app.models.tenant import DEFAULT_TENANT_ID, DEFAULT_TENANT_NAME, DEFAULT_TENANT_SLUG

    inspector = inspect(target_engine)
    existing_tables = set(inspector.get_table_names())
    if not existing_tables:
        return

    if "organizations" not in existing_tables:
        from app.db.base import Base as AllBase  # noqa: F401
        AllBase.metadata.create_all(bind=target_engine)
        inspector = inspect(target_engine)
        existing_tables = set(inspector.get_table_names())

    with target_engine.begin() as connection:
        if "organizations" in existing_tables:
            org_cols = {c["name"] for c in inspector.get_columns("organizations")}
            if "allow_third_party_ai" not in org_cols:
                connection.execute(
                    text(
                        "ALTER TABLE organizations "
                        "ADD COLUMN allow_third_party_ai BOOLEAN NOT NULL DEFAULT 0"
                    )
                )
        connection.execute(
            text(
                "INSERT OR IGNORE INTO organizations "
                "(id, slug, name, store_raw_email, allow_third_party_ai, is_active, created_at, updated_at) "
                "VALUES (:id, :slug, :name, 1, 0, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            ),
            {
                "id": DEFAULT_TENANT_ID,
                "slug": DEFAULT_TENANT_SLUG,
                "name": DEFAULT_TENANT_NAME,
            },
        )
        if "investigations" in existing_tables:
            inv_cols = {c["name"] for c in inspector.get_columns("investigations")}
            if "score_version" not in inv_cols:
                connection.execute(
                    text(
                        "ALTER TABLE investigations "
                        "ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'"
                    )
                )
            for col_name, col_ddl in (
                ("job_id", "VARCHAR(128)"),
                ("attempt_count", "INTEGER NOT NULL DEFAULT 0"),
                ("max_attempts", "INTEGER NOT NULL DEFAULT 3"),
                ("error_class", "VARCHAR(128)"),
                ("error_message", "VARCHAR(256)"),
                ("request_id", "VARCHAR(64)"),
                ("queued_at", "DATETIME"),
                ("started_at", "DATETIME"),
                ("completed_at", "DATETIME"),
                ("dlq_at", "DATETIME"),
                ("source", "VARCHAR(32) NOT NULL DEFAULT 'upload'"),
                ("gmail_account_id", "VARCHAR(36)"),
                ("gmail_message_id", "VARCHAR(128)"),
                ("gmail_thread_id", "VARCHAR(128)"),
                ("gmail_label_ids", "JSON"),
                ("gmail_internal_date", "DATETIME"),
            ):
                if col_name not in inv_cols:
                    connection.execute(
                        text(f"ALTER TABLE investigations ADD COLUMN {col_name} {col_ddl}")
                    )
            connection.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_investigations_gmail_account_msg "
                    "ON investigations (gmail_account_id, gmail_message_id) "
                    "WHERE gmail_account_id IS NOT NULL AND gmail_message_id IS NOT NULL"
                )
            )
        for table in TENANT_OWNED_TABLES:
            if table not in existing_tables:
                continue
            cols = {c["name"] for c in inspector.get_columns(table)}
            if "tenant_id" not in cols:
                connection.execute(
                    text(
                        f"ALTER TABLE {table} "
                        f"ADD COLUMN tenant_id VARCHAR(36) NOT NULL DEFAULT '{DEFAULT_TENANT_ID}'"
                    )
                )
        if "api_keys" in existing_tables:
            key_cols = {c["name"] for c in inspector.get_columns("api_keys")}
            if "created_by_user_id" not in key_cols:
                connection.execute(
                    text("ALTER TABLE api_keys ADD COLUMN created_by_user_id VARCHAR(36)")
                )
        if "organizations" in existing_tables:
            org_cols = {c["name"] for c in inspector.get_columns("organizations")}
            if "allow_third_party_ai" not in org_cols:
                connection.execute(
                    text("ALTER TABLE organizations ADD COLUMN allow_third_party_ai BOOLEAN NOT NULL DEFAULT 0")
                )
        if "findings" in existing_tables:
            find_cols = {c["name"] for c in inspector.get_columns("findings")}
            if "rule_id" not in find_cols:
                connection.execute(text("ALTER TABLE findings ADD COLUMN rule_id VARCHAR(64)"))

    if any(
        tbl not in existing_tables
        for tbl in (
            "tenant_encryption_keys",
            "mail_connectors",
            "ingested_messages",
            "outbound_integrations",
            "outbound_delivery_logs",
            "analyst_feedback",
            "gmail_accounts",
        )
    ):
        from app.db.base import Base as AllBase  # noqa: F401

        AllBase.metadata.create_all(bind=target_engine, checkfirst=True)


def ensure_local_schema() -> None:
    """Apply tiny forward-compatible fixes for the standalone SQLite tool."""
    if not is_sqlite:
        return
    ensure_local_schema_for_engine(engine)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """Dependency that provides a SQLAlchemy database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
