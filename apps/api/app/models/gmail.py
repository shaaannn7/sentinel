"""SQLAlchemy ORM model for CLI/read-only Gmail account sync state (zero tokens stored)."""

from __future__ import annotations

from datetime import datetime, timezone
import uuid

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base
from app.models.tenant import DEFAULT_TENANT_ID


class GmailAccount(Base):
    """Stores connected Gmail mailbox metadata and history cursor; never stores OAuth tokens."""

    __tablename__ = "gmail_accounts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        default=DEFAULT_TENANT_ID,
        nullable=False,
        index=True,
    )
    email: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    granted_scope: Mapped[str] = mapped_column(String(512), nullable=False)
    history_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    __table_args__ = (
        UniqueConstraint("tenant_id", "email", name="uq_gmail_accounts_tenant_email"),
    )

    def __repr__(self) -> str:
        return f"GmailAccount(id={self.id!r}, email={self.email!r}, history_id={self.history_id!r})"
