"""ORM models for tenant-scoped encryption keys, mail connectors, and deduplicated ingested mail."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models.tenant import DEFAULT_TENANT_ID


class TenantEncryptionKey(Base):
    """Per-tenant 256-bit data encryption key wrapped by the master KEK."""

    __tablename__ = "tenant_encryption_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        default=DEFAULT_TENANT_ID,
        nullable=False,
        index=True,
    )
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    wrapped_dek: Mapped[str] = mapped_column(Text, nullable=False)
    kek_version: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MailConnector(Base):
    """Tenant-scoped inbound mail connector configuration and encrypted credentials."""

    __tablename__ = "mail_connectors"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        default=DEFAULT_TENANT_ID,
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    connector_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    read_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    encrypted_credentials: Mapped[str | None] = mapped_column(Text, nullable=True)
    credentials_key_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("tenant_encryption_keys.id", ondelete="SET NULL"),
        nullable=True,
    )
    credentials_masked: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    sync_cursor: Mapped[str | None] = mapped_column(String(512), nullable=True)
    health_status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False, index=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(256), nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class IngestedMessage(Base):
    """Deduplication and provenance ledger tying ingested mailbox messages to investigations."""

    __tablename__ = "ingested_messages"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "connector_id",
            "external_message_id",
            name="uq_ingested_conn_ext_msg",
        ),
        UniqueConstraint(
            "tenant_id",
            "content_sha256",
            name="uq_ingested_tenant_sha256",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        default=DEFAULT_TENANT_ID,
        nullable=False,
        index=True,
    )
    connector_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("mail_connectors.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    external_message_id: Mapped[str] = mapped_column(String(256), nullable=False)
    internet_message_id: Mapped[str | None] = mapped_column(String(512), nullable=True, index=True)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
