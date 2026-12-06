"""add async pipeline state machine and job metadata columns to investigations

Revision ID: 20261206_async_state
Revises: 20261202_multitenancy
Create Date: 2026-12-06 12:00:00+00:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261206_async_state"
down_revision = "20261202_multitenancy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("investigations", schema=None) as batch_op:
        batch_op.add_column(sa.Column("job_id", sa.String(length=128), nullable=True))
        batch_op.add_column(
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default=sa.text("0"))
        )
        batch_op.add_column(
            sa.Column("max_attempts", sa.Integer(), nullable=False, server_default=sa.text("3"))
        )
        batch_op.add_column(sa.Column("error_class", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("error_message", sa.String(length=256), nullable=True))
        batch_op.add_column(sa.Column("request_id", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("queued_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("dlq_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index("ix_investigations_job_id", ["job_id"], unique=False)
        batch_op.create_index("ix_investigations_request_id", ["request_id"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("investigations", schema=None) as batch_op:
        batch_op.drop_index("ix_investigations_request_id")
        batch_op.drop_index("ix_investigations_job_id")
        batch_op.drop_column("dlq_at")
        batch_op.drop_column("completed_at")
        batch_op.drop_column("started_at")
        batch_op.drop_column("queued_at")
        batch_op.drop_column("request_id")
        batch_op.drop_column("error_message")
        batch_op.drop_column("error_class")
        batch_op.drop_column("max_attempts")
        batch_op.drop_column("attempt_count")
        batch_op.drop_column("job_id")
