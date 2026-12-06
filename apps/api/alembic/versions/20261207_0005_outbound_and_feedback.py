"""add outbound_integrations, outbound_delivery_logs, and analyst_feedback tables with RLS

Revision ID: 20261207_outbound
Revises: 20261206_connectors
Create Date: 2026-12-07 02:00:00+00:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

from app.db.tenant import (
    OUTBOUND_TENANT_TABLES,
    build_postgres_rls_statements,
    drop_postgres_rls_statements,
)

revision = "20261207_outbound"
down_revision = "20261206_connectors"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        "outbound_integrations",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("integration_type", sa.String(length=32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("rules", sa.JSON(), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("encrypted_credentials", sa.Text(), nullable=True),
        sa.Column(
            "credentials_key_id",
            sa.String(length=36),
            sa.ForeignKey("tenant_encryption_keys.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("credentials_masked", sa.JSON(), nullable=False),
        sa.Column("health_status", sa.String(length=32), nullable=False, server_default="unknown"),
        sa.Column("last_delivery_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_outbound_integrations_tenant_id", "outbound_integrations", ["tenant_id"])
    op.create_index("ix_outbound_integrations_integration_type", "outbound_integrations", ["integration_type"])
    op.create_index("ix_outbound_integrations_enabled", "outbound_integrations", ["enabled"])
    op.create_index("ix_outbound_integrations_health_status", "outbound_integrations", ["health_status"])

    op.create_table(
        "outbound_delivery_logs",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "integration_id",
            sa.String(length=36),
            sa.ForeignKey("outbound_integrations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "investigation_id",
            sa.String(length=36),
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("external_reference", sa.String(length=128), nullable=True),
        sa.Column("error_summary", sa.String(length=256), nullable=True),
        sa.Column("payload_digest", sa.String(length=64), nullable=True),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_outbound_delivery_logs_tenant_id", "outbound_delivery_logs", ["tenant_id"])
    op.create_index("ix_outbound_delivery_logs_integration_id", "outbound_delivery_logs", ["integration_id"])
    op.create_index("ix_outbound_delivery_logs_investigation_id", "outbound_delivery_logs", ["investigation_id"])
    op.create_index("ix_outbound_delivery_logs_event_type", "outbound_delivery_logs", ["event_type"])
    op.create_index("ix_outbound_delivery_logs_status", "outbound_delivery_logs", ["status"])
    op.create_index("ix_outbound_delivery_logs_external_reference", "outbound_delivery_logs", ["external_reference"])
    op.create_index("ix_outbound_delivery_logs_created_at", "outbound_delivery_logs", ["created_at"])

    op.create_table(
        "analyst_feedback",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "tenant_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "investigation_id",
            sa.String(length=36),
            sa.ForeignKey("investigations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("actor_name", sa.String(length=128), nullable=False),
        sa.Column("label", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.String(length=1000), nullable=True),
        sa.Column("verdict_at_feedback", sa.String(length=32), nullable=False),
        sa.Column("risk_score_at_feedback", sa.Float(), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=True),
        sa.Column("score_version", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "tenant_id",
            "investigation_id",
            "actor_name",
            name="uq_feedback_tenant_inv_actor",
        ),
    )
    op.create_index("ix_analyst_feedback_tenant_id", "analyst_feedback", ["tenant_id"])
    op.create_index("ix_analyst_feedback_investigation_id", "analyst_feedback", ["investigation_id"])
    op.create_index("ix_analyst_feedback_label", "analyst_feedback", ["label"])
    op.create_index("ix_analyst_feedback_model_version", "analyst_feedback", ["model_version"])
    op.create_index("ix_analyst_feedback_score_version", "analyst_feedback", ["score_version"])

    if bind.dialect.name == "postgresql":
        for stmt in build_postgres_rls_statements(OUTBOUND_TENANT_TABLES):
            op.execute(stmt)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for stmt in drop_postgres_rls_statements(OUTBOUND_TENANT_TABLES):
            op.execute(stmt)

    op.drop_index("ix_analyst_feedback_score_version", table_name="analyst_feedback")
    op.drop_index("ix_analyst_feedback_model_version", table_name="analyst_feedback")
    op.drop_index("ix_analyst_feedback_label", table_name="analyst_feedback")
    op.drop_index("ix_analyst_feedback_investigation_id", table_name="analyst_feedback")
    op.drop_index("ix_analyst_feedback_tenant_id", table_name="analyst_feedback")
    op.drop_table("analyst_feedback")

    op.drop_index("ix_outbound_delivery_logs_created_at", table_name="outbound_delivery_logs")
    op.drop_index("ix_outbound_delivery_logs_external_reference", table_name="outbound_delivery_logs")
    op.drop_index("ix_outbound_delivery_logs_status", table_name="outbound_delivery_logs")
    op.drop_index("ix_outbound_delivery_logs_event_type", table_name="outbound_delivery_logs")
    op.drop_index("ix_outbound_delivery_logs_investigation_id", table_name="outbound_delivery_logs")
    op.drop_index("ix_outbound_delivery_logs_integration_id", table_name="outbound_delivery_logs")
    op.drop_index("ix_outbound_delivery_logs_tenant_id", table_name="outbound_delivery_logs")
    op.drop_table("outbound_delivery_logs")

    op.drop_index("ix_outbound_integrations_health_status", table_name="outbound_integrations")
    op.drop_index("ix_outbound_integrations_enabled", table_name="outbound_integrations")
    op.drop_index("ix_outbound_integrations_integration_type", table_name="outbound_integrations")
    op.drop_index("ix_outbound_integrations_tenant_id", table_name="outbound_integrations")
    op.drop_table("outbound_integrations")
