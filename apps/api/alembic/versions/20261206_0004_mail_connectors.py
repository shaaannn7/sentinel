"""add tenant encryption keys, mail connectors, and ingested messages tables with RLS

Revision ID: 20261206_connectors
Revises: 20261206_async_state
Create Date: 2026-12-06 18:00:00+00:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

from app.db.tenant import (
    CONNECTOR_TENANT_TABLES,
    build_postgres_rls_statements,
    drop_postgres_rls_statements,
)

revision = "20261206_connectors"
down_revision = "20261206_async_state"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        "tenant_encryption_keys",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("key_version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("wrapped_dek", sa.Text(), nullable=False),
        sa.Column("kek_version", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_tenant_encryption_keys_tenant_id", "tenant_encryption_keys", ["tenant_id"])
    op.create_index("ix_tenant_encryption_keys_is_active", "tenant_encryption_keys", ["is_active"])

    op.create_table(
        "mail_connectors",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("connector_type", sa.String(length=32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("read_only", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("encrypted_credentials", sa.Text(), nullable=True),
        sa.Column(
            "credentials_key_id",
            sa.String(length=36),
            sa.ForeignKey("tenant_encryption_keys.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("credentials_masked", sa.JSON(), nullable=False),
        sa.Column("sync_cursor", sa.String(length=512), nullable=True),
        sa.Column("health_status", sa.String(length=32), nullable=False, server_default="unknown"),
        sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=256), nullable=True),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_mail_connectors_tenant_id", "mail_connectors", ["tenant_id"])
    op.create_index("ix_mail_connectors_connector_type", "mail_connectors", ["connector_type"])
    op.create_index("ix_mail_connectors_enabled", "mail_connectors", ["enabled"])
    op.create_index("ix_mail_connectors_health_status", "mail_connectors", ["health_status"])

    op.create_table(
        "ingested_messages",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "connector_id",
            sa.String(length=36),
            sa.ForeignKey("mail_connectors.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "investigation_id",
            sa.String(length=36),
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("external_message_id", sa.String(length=256), nullable=False),
        sa.Column("internet_message_id", sa.String(length=512), nullable=True),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "tenant_id",
            "connector_id",
            "external_message_id",
            name="uq_ingested_conn_ext_msg",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "content_sha256",
            name="uq_ingested_tenant_sha256",
        ),
    )
    op.create_index("ix_ingested_messages_tenant_id", "ingested_messages", ["tenant_id"])
    op.create_index("ix_ingested_messages_connector_id", "ingested_messages", ["connector_id"])
    op.create_index("ix_ingested_messages_investigation_id", "ingested_messages", ["investigation_id"])
    op.create_index("ix_ingested_messages_internet_message_id", "ingested_messages", ["internet_message_id"])

    if bind.dialect.name == "postgresql":
        for stmt in build_postgres_rls_statements(CONNECTOR_TENANT_TABLES):
            op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for stmt in drop_postgres_rls_statements(CONNECTOR_TENANT_TABLES):
            op.execute(stmt)

    op.drop_index("ix_ingested_messages_internet_message_id", table_name="ingested_messages")
    op.drop_index("ix_ingested_messages_investigation_id", table_name="ingested_messages")
    op.drop_index("ix_ingested_messages_connector_id", table_name="ingested_messages")
    op.drop_index("ix_ingested_messages_tenant_id", table_name="ingested_messages")
    op.drop_table("ingested_messages")

    op.drop_index("ix_mail_connectors_health_status", table_name="mail_connectors")
    op.drop_index("ix_mail_connectors_enabled", table_name="mail_connectors")
    op.drop_index("ix_mail_connectors_connector_type", table_name="mail_connectors")
    op.drop_index("ix_mail_connectors_tenant_id", table_name="mail_connectors")
    op.drop_table("mail_connectors")

    op.drop_index("ix_tenant_encryption_keys_is_active", table_name="tenant_encryption_keys")
    op.drop_index("ix_tenant_encryption_keys_tenant_id", table_name="tenant_encryption_keys")
    op.drop_table("tenant_encryption_keys")
