"""SQLAlchemy model for Investigation."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING
from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base
from app.models.tenant import DEFAULT_TENANT_ID

if TYPE_CHECKING:
    from app.models.ai_audit import AIAudit
    from app.models.analysis import AnalysisStage, Evidence, Finding, TimelineEvent
    from app.models.email_artifact import (
        AuthenticationResult,
        EmailArtifact,
        Indicator,
        ReceivedHop,
    )


class Investigation(Base):
    """Investigation ORM model."""

    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    tenant_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        default=DEFAULT_TENANT_ID,
        nullable=False,
        index=True,
    )
    external_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True, nullable=False)
    subject: Mapped[str | None] = mapped_column(String(512), nullable=True)
    sender: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    verdict: Mapped[str] = mapped_column(String(32), default="unknown", index=True, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    confidence_level: Mapped[str] = mapped_column(String(16), default="LOW", nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=True)
    score_breakdown: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    score_version: Mapped[str] = mapped_column(String(32), default="2026.10", nullable=False)
    analysis_warnings: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    job_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    error_class: Mapped[str | None] = mapped_column(String(128), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(256), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    queued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dlq_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source: Mapped[str] = mapped_column(
        String(32), default="upload", server_default="upload", nullable=False, index=True
    )
    gmail_account_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("gmail_accounts.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    gmail_message_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    gmail_thread_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    gmail_label_ids: Mapped[list | None] = mapped_column(JSON, nullable=True)
    gmail_internal_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    # Relationships
    artifacts: Mapped[list["EmailArtifact"]] = relationship(
        "EmailArtifact", back_populates="investigation", cascade="all, delete-orphan"
    )
    indicators: Mapped[list["Indicator"]] = relationship(
        "Indicator", cascade="all, delete-orphan"
    )
    auth_results: Mapped[list["AuthenticationResult"]] = relationship(
        "AuthenticationResult", cascade="all, delete-orphan"
    )
    hops: Mapped[list["ReceivedHop"]] = relationship(
        "ReceivedHop", cascade="all, delete-orphan"
    )
    ai_audits: Mapped[list["AIAudit"]] = relationship(
        "AIAudit", cascade="all, delete-orphan"
    )
    evidence: Mapped[list["Evidence"]] = relationship(
        "Evidence", cascade="all, delete-orphan", order_by="Evidence.created_at"
    )
    findings: Mapped[list["Finding"]] = relationship(
        "Finding", cascade="all, delete-orphan", order_by="Finding.created_at"
    )
    timeline: Mapped[list["TimelineEvent"]] = relationship(
        "TimelineEvent", cascade="all, delete-orphan", order_by="TimelineEvent.timestamp"
    )
    analysis_stages: Mapped[list["AnalysisStage"]] = relationship(
        "AnalysisStage", cascade="all, delete-orphan", order_by="AnalysisStage.started_at"
    )

    __table_args__ = (
        Index(
            "uq_investigations_gmail_account_msg",
            "gmail_account_id",
            "gmail_message_id",
            unique=True,
            sqlite_where=text("gmail_account_id IS NOT NULL AND gmail_message_id IS NOT NULL"),
            postgresql_where=text("gmail_account_id IS NOT NULL AND gmail_message_id IS NOT NULL"),
        ),
    )
