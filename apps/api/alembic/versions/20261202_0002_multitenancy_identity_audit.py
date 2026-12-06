"""add multi-tenancy, identity, refresh tokens, audit logs, and Postgres RLS

Revision ID: 20261202_multitenancy
Revises: 20261202_api_keys
Create Date: 2026-12-02 11:40:00+00:00
"""

from __future__ import annotations

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa

from app.db.tenant import (
    TENANT_OWNED_TABLES,
    build_postgres_rls_statements,
    drop_postgres_rls_statements,
)
from app.models.tenant import DEFAULT_TENANT_ID, DEFAULT_TENANT_NAME, DEFAULT_TENANT_SLUG


revision = "20261202_multitenancy"
down_revision = "20261202_api_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("store_raw_email", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("retention_days", sa.Integer(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("organizations", schema=None) as batch_op:
        batch_op.create_index("ix_organizations_slug", ["slug"], unique=True)
        batch_op.create_index("ix_organizations_is_active", ["is_active"], unique=False)

    now = datetime.now(timezone.utc)
    orgs_table = sa.table(
        "organizations",
        sa.column("id", sa.String),
        sa.column("slug", sa.String),
        sa.column("name", sa.String),
        sa.column("store_raw_email", sa.Boolean),
        sa.column("retention_days", sa.Integer),
        sa.column("is_active", sa.Boolean),
        sa.column("created_at", sa.DateTime),
        sa.column("updated_at", sa.DateTime),
    )
    op.bulk_insert(
        orgs_table,
        [
            {
                "id": DEFAULT_TENANT_ID,
                "slug": DEFAULT_TENANT_SLUG,
                "name": DEFAULT_TENANT_NAME,
                "store_raw_email": True,
                "retention_days": None,
                "is_active": True,
                "created_at": now,
                "updated_at": now,
            }
        ],
    )

    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("email", sa.String(length=256), nullable=False),
        sa.Column("display_name", sa.String(length=128), nullable=False),
        sa.Column("password_hash", sa.String(length=256), nullable=True),
        sa.Column("oidc_subject", sa.String(length=256), nullable=True),
        sa.Column("oidc_issuer", sa.String(length=256), nullable=True),
        sa.Column("totp_secret", sa.String(length=128), nullable=True),
        sa.Column("totp_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.create_index("ix_users_email", ["email"], unique=True)
        batch_op.create_index("ix_users_oidc_subject", ["oidc_subject"], unique=False)
        batch_op.create_index("ix_users_is_active", ["is_active"], unique=False)

    op.create_table(
        "memberships",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_membership_org_user"),
    )
    with op.batch_alter_table("memberships", schema=None) as batch_op:
        batch_op.create_index("ix_memberships_organization_id", ["organization_id"], unique=False)
        batch_op.create_index("ix_memberships_user_id", ["user_id"], unique=False)

    op.create_table(
        "refresh_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("replaced_by_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["replaced_by_id"], ["refresh_tokens.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("refresh_tokens", schema=None) as batch_op:
        batch_op.create_index("ix_refresh_tokens_token_hash", ["token_hash"], unique=True)
        batch_op.create_index("ix_refresh_tokens_user_id", ["user_id"], unique=False)
        batch_op.create_index("ix_refresh_tokens_organization_id", ["organization_id"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("actor_role", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.create_index("ix_audit_logs_tenant_id", ["tenant_id"], unique=False)
        batch_op.create_index("ix_audit_logs_actor_id", ["actor_id"], unique=False)
        batch_op.create_index("ix_audit_logs_action", ["action"], unique=False)
        batch_op.create_index("ix_audit_logs_request_id", ["request_id"], unique=False)
        batch_op.create_index("ix_audit_logs_created_at", ["created_at"], unique=False)

    for table in TENANT_OWNED_TABLES:
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.add_column(sa.Column("tenant_id", sa.String(length=36), nullable=True))
            if table == "api_keys":
                batch_op.add_column(sa.Column("created_by_user_id", sa.String(length=36), nullable=True))

        op.execute(
            sa.text(f"UPDATE {table} SET tenant_id = :tid WHERE tenant_id IS NULL").bindparams(
                tid=DEFAULT_TENANT_ID
            )
        )

        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.alter_column(
                "tenant_id",
                existing_type=sa.String(length=36),
                nullable=False,
                server_default=DEFAULT_TENANT_ID,
            )
            batch_op.create_index(f"ix_{table}_tenant_id", ["tenant_id"], unique=False)
            batch_op.create_foreign_key(
                f"fk_{table}_tenant_id",
                "organizations",
                ["tenant_id"],
                ["id"],
                ondelete="CASCADE",
            )
            if table == "api_keys":
                batch_op.create_foreign_key(
                    "fk_api_keys_created_by_user_id",
                    "users",
                    ["created_by_user_id"],
                    ["id"],
                    ondelete="SET NULL",
                )

    if op.get_bind().dialect.name == "postgresql":
        for stmt in build_postgres_rls_statements():
            op.execute(sa.text(stmt))


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for stmt in drop_postgres_rls_statements():
            op.execute(sa.text(stmt))

    for table in reversed(TENANT_OWNED_TABLES):
        with op.batch_alter_table(table, schema=None) as batch_op:
            if table == "api_keys":
                batch_op.drop_constraint("fk_api_keys_created_by_user_id", type_="foreignkey")
                batch_op.drop_column("created_by_user_id")
            batch_op.drop_constraint(f"fk_{table}_tenant_id", type_="foreignkey")
            batch_op.drop_index(f"ix_{table}_tenant_id")
            batch_op.drop_column("tenant_id")

    for index_name, table in (
        ("ix_audit_logs_created_at", "audit_logs"),
        ("ix_audit_logs_request_id", "audit_logs"),
        ("ix_audit_logs_action", "audit_logs"),
        ("ix_audit_logs_actor_id", "audit_logs"),
        ("ix_audit_logs_tenant_id", "audit_logs"),
    ):
        with op.batch_alter_table(table, schema=None) as batch_op:
            batch_op.drop_index(index_name)
    op.drop_table("audit_logs")

    for index_name in ("ix_refresh_tokens_organization_id", "ix_refresh_tokens_user_id", "ix_refresh_tokens_token_hash"):
        with op.batch_alter_table("refresh_tokens", schema=None) as batch_op:
            batch_op.drop_index(index_name)
    op.drop_table("refresh_tokens")

    for index_name in ("ix_memberships_user_id", "ix_memberships_organization_id"):
        with op.batch_alter_table("memberships", schema=None) as batch_op:
            batch_op.drop_index(index_name)
    op.drop_table("memberships")

    for index_name in ("ix_users_is_active", "ix_users_oidc_subject", "ix_users_email"):
        with op.batch_alter_table("users", schema=None) as batch_op:
            batch_op.drop_index(index_name)
    op.drop_table("users")

    for index_name in ("ix_organizations_is_active", "ix_organizations_slug"):
        with op.batch_alter_table("organizations", schema=None) as batch_op:
            batch_op.drop_index(index_name)
    op.drop_table("organizations")
