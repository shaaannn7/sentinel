"""add findings.rule_id and organizations.allow_third_party_ai columns

Revision ID: 20261207_phase7
Revises: 20261207_outbound
Create Date: 2026-12-07 02:30:00+00:00
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "20261207_phase7"
down_revision = "20261207_outbound"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "organizations",
        sa.Column("allow_third_party_ai", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("findings", sa.Column("rule_id", sa.String(length=64), nullable=True))
    op.create_index("ix_findings_rule_id", "findings", ["rule_id"])


def downgrade() -> None:
    op.drop_index("ix_findings_rule_id", table_name="findings")
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_column("rule_id")
    with op.batch_alter_table("organizations") as batch_op:
        batch_op.drop_column("allow_third_party_ai")
