"""Centralized tenant data-access layer and PostgreSQL RLS helpers."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Query, Session

from app.models.ai_audit import AIAudit
from app.models.api_key import ApiKeyRecord
from app.models.connector import IngestedMessage, MailConnector, TenantEncryptionKey
from app.models.outbound import AnalystFeedback, OutboundDeliveryLog, OutboundIntegration
from app.models.email_artifact import EmailArtifact
from app.models.investigation import Investigation
from app.models.tenant import (
    DEFAULT_TENANT_ID,
    DEFAULT_TENANT_NAME,
    DEFAULT_TENANT_SLUG,
    AuditLog,
    Membership,
    Organization,
    RefreshTokenRecord,
)

TENANT_OWNED_TABLES: tuple[str, ...] = (
    "investigations",
    "email_artifacts",
    "email_headers",
    "artifact_attachments",
    "indicators",
    "authentication_results",
    "received_hops",
    "evidence",
    "findings",
    "timeline_events",
    "analysis_stages",
    "ai_audits",
    "api_keys",
)

CONNECTOR_TENANT_TABLES: tuple[str, ...] = (
    "tenant_encryption_keys",
    "mail_connectors",
    "ingested_messages",
)

OUTBOUND_TENANT_TABLES: tuple[str, ...] = (
    "outbound_integrations",
    "outbound_delivery_logs",
    "analyst_feedback",
)

GMAIL_TENANT_TABLES: tuple[str, ...] = (
    "gmail_accounts",
)

ALL_TENANT_OWNED_TABLES: tuple[str, ...] = (
    TENANT_OWNED_TABLES + CONNECTOR_TENANT_TABLES + OUTBOUND_TENANT_TABLES + GMAIL_TENANT_TABLES
)


def build_postgres_rls_statements(tables: tuple[str, ...] = TENANT_OWNED_TABLES) -> list[str]:
    """Generate PostgreSQL Row-Level Security statements for every tenant-owned table."""
    statements: list[str] = []
    for table in tables:
        policy = f"{table}_tenant_isolation"
        statements.append(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        statements.append(f"DROP POLICY IF EXISTS {policy} ON {table}")
        statements.append(
            f"CREATE POLICY {policy} ON {table} "
            "USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')) "
            "WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))"
        )
    return statements


def drop_postgres_rls_statements(tables: tuple[str, ...] = TENANT_OWNED_TABLES) -> list[str]:
    """Generate reversible RLS teardown statements for Postgres downgrades."""
    statements: list[str] = []
    for table in reversed(tables):
        policy = f"{table}_tenant_isolation"
        statements.append(f"DROP POLICY IF EXISTS {policy} ON {table}")
        statements.append(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    return statements


def set_postgres_tenant_context(db: Session, tenant_id: str) -> None:
    """Bind transaction-local tenant_id GUC when connected to PostgreSQL."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"),
            {"tenant_id": tenant_id},
        )


def ensure_default_organization(db: Session) -> Organization:
    """Idempotently ensure the default organization row exists."""
    org = db.get(Organization, DEFAULT_TENANT_ID)
    if org is not None:
        return org
    org = (
        db.query(Organization)
        .filter(Organization.slug == DEFAULT_TENANT_SLUG)
        .first()
    )
    if org is not None:
        return org
    org = Organization(
        id=DEFAULT_TENANT_ID,
        slug=DEFAULT_TENANT_SLUG,
        name=DEFAULT_TENANT_NAME,
        store_raw_email=True,
        is_active=True,
    )
    db.add(org)
    db.flush()
    return org


class TenantRepository:
    """Single data-access gateway enforcing tenant_id scoping across all queries and writes."""

    def __init__(self, db: Session, tenant_id: str) -> None:
        if not tenant_id:
            raise ValueError("TenantRepository requires a non-empty tenant_id")
        self.db = db
        self.tenant_id = tenant_id
        set_postgres_tenant_context(db, tenant_id)

    def get_organization(self) -> Optional[Organization]:
        return self.db.get(Organization, self.tenant_id)

    def require_active_organization(self) -> Organization:
        org = self.get_organization()
        if org is None and self.tenant_id == DEFAULT_TENANT_ID:
            org = ensure_default_organization(self.db)
        if org is None or not org.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Organization is inactive or unavailable",
            )
        return org

    def query_investigations(self) -> Query[Investigation]:
        return self.db.query(Investigation).filter(Investigation.tenant_id == self.tenant_id)

    def get_investigation_or_404(self, investigation_id: str) -> Investigation:
        inv = (
            self.query_investigations()
            .filter(
                (Investigation.id == investigation_id)
                | (Investigation.external_id == investigation_id.upper())
            )
            .first()
        )
        if not inv:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
        return inv

    def query_api_keys(self) -> Query[ApiKeyRecord]:
        return self.db.query(ApiKeyRecord).filter(ApiKeyRecord.tenant_id == self.tenant_id)

    def get_api_key_or_404(self, key_id: str) -> ApiKeyRecord:
        record = (
            self.query_api_keys()
            .filter(ApiKeyRecord.id == key_id)
            .first()
        )
        if not record:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
        return record

    def query_audit_logs(self) -> Query[AuditLog]:
        return self.db.query(AuditLog).filter(AuditLog.tenant_id == self.tenant_id)

    def query_ai_audits(self, investigation_id: str) -> Query[AIAudit]:
        return self.db.query(AIAudit).filter(
            AIAudit.tenant_id == self.tenant_id,
            AIAudit.investigation_id == investigation_id,
        )

    def query_artifacts(self, investigation_id: str) -> Query[EmailArtifact]:
        return self.db.query(EmailArtifact).filter(
            EmailArtifact.tenant_id == self.tenant_id,
            EmailArtifact.investigation_id == investigation_id,
        )

    def query_connectors(self) -> Query[MailConnector]:
        return self.db.query(MailConnector).filter(MailConnector.tenant_id == self.tenant_id)

    def get_connector_or_404(self, connector_id: str) -> MailConnector:
        connector = (
            self.query_connectors()
            .filter(MailConnector.id == connector_id)
            .first()
        )
        if not connector:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector not found")
        return connector

    def query_ingested_messages(self) -> Query[IngestedMessage]:
        return self.db.query(IngestedMessage).filter(IngestedMessage.tenant_id == self.tenant_id)

    def query_encryption_keys(self) -> Query[TenantEncryptionKey]:
        return self.db.query(TenantEncryptionKey).filter(
            TenantEncryptionKey.tenant_id == self.tenant_id
        )

    def query_outbound_integrations(self) -> Query[OutboundIntegration]:
        return self.db.query(OutboundIntegration).filter(
            OutboundIntegration.tenant_id == self.tenant_id
        )

    def get_outbound_integration_or_404(self, integration_id: str) -> OutboundIntegration:
        integration = (
            self.query_outbound_integrations()
            .filter(OutboundIntegration.id == integration_id)
            .first()
        )
        if not integration:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Outbound integration not found"
            )
        return integration

    def query_delivery_logs(self) -> Query[OutboundDeliveryLog]:
        return self.db.query(OutboundDeliveryLog).filter(
            OutboundDeliveryLog.tenant_id == self.tenant_id
        )

    def query_feedback(self) -> Query[AnalystFeedback]:
        return self.db.query(AnalystFeedback).filter(AnalystFeedback.tenant_id == self.tenant_id)

    def delete_investigation(self, inv: Investigation) -> list[str]:
        """Stage deletion of one tenant-scoped investigation and return its stored artifact paths."""
        artifact_paths = [art.file_path for art in inv.artifacts if art.file_path]
        self.db.delete(inv)
        return artifact_paths

    def delete_expired_investigations(self, cutoff: datetime) -> tuple[int, list[str]]:
        """Stage deletion of investigations older than cutoff inside this tenant."""
        expired = (
            self.query_investigations()
            .filter(Investigation.created_at < cutoff)
            .all()
        )
        artifact_paths: list[str] = []
        for inv in expired:
            artifact_paths.extend(self.delete_investigation(inv))
        return len(expired), artifact_paths

    def delete_organization_data(self, org: Organization) -> tuple[int, list[str]]:
        """Stage full tenant offboarding across ORM tables cleanly on both SQLite and PostgreSQL."""
        investigations = self.query_investigations().all()
        artifact_paths: list[str] = []
        for inv in investigations:
            artifact_paths.extend(self.delete_investigation(inv))

        # Defensive cleanup of any residual tenant-owned records before deleting organization.
        orphan_artifacts = (
            self.db.query(EmailArtifact)
            .filter(EmailArtifact.tenant_id == self.tenant_id)
            .all()
        )
        for art in orphan_artifacts:
            if art.file_path and art.file_path not in artifact_paths:
                artifact_paths.append(art.file_path)

        self.db.flush()
        self.query_delivery_logs().delete(synchronize_session=False)
        self.query_feedback().delete(synchronize_session=False)
        self.query_outbound_integrations().delete(synchronize_session=False)
        self.query_ingested_messages().delete(synchronize_session=False)
        self.query_connectors().delete(synchronize_session=False)
        self.query_encryption_keys().delete(synchronize_session=False)
        self.query_api_keys().delete(synchronize_session=False)
        self.db.query(RefreshTokenRecord).filter(
            RefreshTokenRecord.organization_id == self.tenant_id
        ).delete(synchronize_session=False)
        self.db.query(Membership).filter(
            Membership.organization_id == self.tenant_id
        ).delete(synchronize_session=False)
        self.query_audit_logs().delete(synchronize_session=False)
        self.db.delete(org)
        return len(investigations), artifact_paths
