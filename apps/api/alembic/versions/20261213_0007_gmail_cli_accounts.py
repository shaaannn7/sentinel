"""add gmail_accounts table and investigation gmail source metadata columns

Revision ID: 20261213_gmail_cli
Revises: 20261207_phase7
Create Date: 2026-12-13 10:00:00+00:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

from app.db.tenant import (
    GMAIL_TENANT_TABLES,
    build_postgres_rls_statements,
    drop_postgres_rls_statements,
)

revision = "20261213_gmail_cli"
down_revision = "20261207_phase7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "gmail_accounts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("granted_scope", sa.String(length=512), nullable=False),
        sa.Column("history_id", sa.String(length=64), nullable=True),
        sa.Column("last_scan_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "email", name="uq_gmail_accounts_tenant_email"),
    )
    with op.batch_alter_table("gmail_accounts", schema=None) as batch_op:
        batch_op.create_index("ix_gmail_accounts_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_index("ix_gmail_accounts_email", ["email"], unique=False)

    with op.batch_alter_table("investigations", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("source", sa.String(length=32), nullable=False, server_default=sa.text("'upload'"))
        )
        batch_op.add_column(sa.Column("gmail_account_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("gmail_message_id", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("gmail_thread_id", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("gmail_label_ids", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("gmail_internal_date", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_foreign_key(
            "fk_investigations_gmail_account_id",
            "gmail_accounts",
            ["gmail_account_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch_op.create_index("ix_investigations_source", ["source"], unique=False)
        batch_op.create_index("ix_investigations_gmail_account_id", ["gmail_account_id"], unique=False)
        batch_op.create_index("ix_investigations_gmail_message_id", ["gmail_message_id"], unique=False)
        batch_op.create_index("ix_investigations_gmail_thread_id", ["gmail_thread_id"], unique=False)

    op.create_index(
        "uq_investigations_gmail_account_msg",
        "investigations",
        ["gmail_account_id", "gmail_message_id"],
        unique=True,
        sqlite_where=sa.text("gmail_account_id IS NOT NULL AND gmail_message_id IS NOT NULL"),
        postgresql_where=sa.text("gmail_account_id IS NOT NULL AND gmail_message_id IS NOT NULL"),
    )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for stmt in build_postgres_rls_statements(GMAIL_TENANT_TABLES):
            op.execute(sa.text(stmt))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for stmt in drop_postgres_rls_statements(GMAIL_TENANT_TABLES):
            op.execute(sa.text(stmt))

    op.drop_index("uq_investigations_gmail_account_msg", table_name="investigations")
    with op.batch_alter_table("investigations", schema=None) as batch_op:
        batch_op.drop_index("ix_investigations_gmail_thread_id")
        batch_op.drop_index("ix_investigations_gmail_message_id")
        batch_op.drop_index("ix_investigations_gmail_account_id")
        batch_op.drop_index("ix_investigations_source")
        batch_op.drop_constraint("fk_investigations_gmail_account_id", type_="foreignkey")
        batch_op.drop_column("gmail_internal_date")
        batch_op.drop_column("gmail_label_ids")
        batch_op.drop_column("gmail_thread_id")
        batch_op.drop_column("gmail_message_id")
        batch_op.drop_column("gmail_account_id")
        batch_op.drop_column("source")

    with op.batch_alter_table("gmail_accounts", schema=None) as batch_op:
        batch_op.drop_index("ix_gmail_accounts_email")
        batch_op.drop_index("ix_gmail_accounts_tenant_id")
    op.drop_table("gmail_accounts")
